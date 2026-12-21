//! Packfile format: many objects' canonical encodings concatenated into one
//! self-delimiting `.pack` body, plus a sorted `.idx` mapping `ObjectId` to a
//! record offset for O(log n) random access.
//!
//! A `.pack` record is `u32_le(compressed_len) ++ zstd(canonical encode())`.
//! Because each record carries its own length, a `.pack` is parseable without
//! its index (used on transfer); the `.idx` is a read accelerator only.
//!
//! Nothing here touches the filesystem or the `Store`. Packing is a storage
//! layout change: every object read out of a pack is decompressed and
//! BLAKE3-verified against its id before decoding, so the content-addressing
//! invariant holds exactly as for loose objects.

use std::io::{Read, Write};

use crate::error::{Error, Result};
use crate::id::ObjectId;
use crate::object::Object;

const PACK_MAGIC: &[u8; 4] = b"SCPK";
const IDX_MAGIC: &[u8; 4] = b"SCIX";
const FORMAT_VERSION: u32 = 1;
/// zstd level for packed payloads (matches the loose-object level).
const COMPRESSION_LEVEL: i32 = 3;

/// One `.idx` row: an object id and where its record begins in the `.pack`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub id: ObjectId,
    /// Byte offset of the record's `u32` length prefix within the `.pack`.
    pub offset: u64,
    /// Length of the compressed payload (excludes the 4-byte length prefix).
    pub length: u64,
}

/// Build `(pack_bytes, idx_bytes)` from `(id, canonical encode())` pairs. The
/// index is sorted by id for binary search; the pack preserves input order.
pub fn build_pack(objects: &[(ObjectId, Vec<u8>)]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut pack = Vec::new();
    pack.extend_from_slice(PACK_MAGIC);
    pack.extend_from_slice(&FORMAT_VERSION.to_le_bytes());

    let mut entries: Vec<IndexEntry> = Vec::with_capacity(objects.len());
    for (id, canonical) in objects {
        let compressed = zstd::encode_all(std::io::Cursor::new(canonical), COMPRESSION_LEVEL)
            .map_err(Error::Io)?;
        // Each record: [id:32][compressed_len:4][compressed_data:N].
        // The index offset points to `compressed_len` so that `read_object_at`
        // (which reads the length at `offset`) requires no format-aware changes.
        pack.extend_from_slice(id.as_bytes());
        let offset = pack.len() as u64; // position of compressed_len
        pack.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        pack.extend_from_slice(&compressed);
        entries.push(IndexEntry {
            id: *id,
            offset,
            length: compressed.len() as u64,
        });
    }
    entries.sort_by_key(|e| e.id);

    let mut idx = Vec::new();
    idx.extend_from_slice(IDX_MAGIC);
    idx.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    idx.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for e in &entries {
        idx.extend_from_slice(e.id.as_bytes());
        idx.extend_from_slice(&e.offset.to_le_bytes());
        idx.extend_from_slice(&e.length.to_le_bytes());
    }
    Ok((pack, idx))
}

/// Incremental pack writer: appends objects one at a time to any `Write`,
/// accumulating only the (small) index in RAM instead of the whole pack
/// body. Writes the exact same header/record framing `build_pack` does, so
/// for the same objects in the same order the output is byte-identical
/// (pinned by `pack_writer_matches_build_pack_byte_for_byte` — packs are
/// content-addressed downstream, so a format drift would be a silent
/// correctness break, not just a style nit).
pub struct PackWriter<W: Write> {
    w: W,
    /// Running byte offset into the pack body written so far (starts after
    /// the 8-byte header), used to compute each record's index offset
    /// without buffering prior records.
    pos: u64,
    count_written: u32,
    expected_count: u32,
    entries: Vec<IndexEntry>,
}

impl<W: Write> PackWriter<W> {
    /// Start a pack for exactly `count` objects. Writes the pack header
    /// immediately; `count` itself is never serialized into the pack body
    /// (matching `build_pack`, whose header is magic+version only) — it is
    /// tracked in memory purely so `finish` can catch a short write.
    pub fn new(mut w: W, count: u32) -> Result<Self> {
        w.write_all(PACK_MAGIC).map_err(Error::Io)?;
        w.write_all(&FORMAT_VERSION.to_le_bytes())
            .map_err(Error::Io)?;
        Ok(PackWriter {
            w,
            pos: 8,
            count_written: 0,
            expected_count: count,
            entries: Vec::with_capacity(count as usize),
        })
    }

    /// Append one object's canonical bytes under `id`. The caller is
    /// responsible for `id == BLAKE3(bytes)` (ids come from the store, which
    /// already guarantees this); this only frames and compresses.
    pub fn write_object(&mut self, id: &ObjectId, bytes: &[u8]) -> Result<()> {
        let compressed =
            zstd::encode_all(std::io::Cursor::new(bytes), COMPRESSION_LEVEL).map_err(Error::Io)?;
        // Record layout: [id:32][compressed_len:4][compressed_data:N] — same
        // as build_pack. The index offset points at compressed_len, matching
        // read_object_at's expectations.
        self.w.write_all(id.as_bytes()).map_err(Error::Io)?;
        self.pos += 32;
        let offset = self.pos;
        let len = compressed.len() as u32;
        self.w.write_all(&len.to_le_bytes()).map_err(Error::Io)?;
        self.pos += 4;
        self.w.write_all(&compressed).map_err(Error::Io)?;
        self.pos += compressed.len() as u64;
        self.entries.push(IndexEntry {
            id: *id,
            offset,
            length: compressed.len() as u64,
        });
        self.count_written += 1;
        Ok(())
    }

    /// Finish the pack and return the `.idx` bytes (same layout
    /// `parse_index` expects: sorted by id). Errors if fewer than the
    /// promised `count` objects were written.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if self.count_written != self.expected_count {
            return Err(Error::PackCorrupt(format!(
                "PackWriter finished with {} of {} promised objects written",
                self.count_written, self.expected_count
            )));
        }
        self.w.flush().map_err(Error::Io)?;
        self.entries.sort_by_key(|e| e.id);
        let mut idx = Vec::new();
        idx.extend_from_slice(IDX_MAGIC);
        idx.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        idx.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for e in &self.entries {
            idx.extend_from_slice(e.id.as_bytes());
            idx.extend_from_slice(&e.offset.to_le_bytes());
            idx.extend_from_slice(&e.length.to_le_bytes());
        }
        Ok(idx)
    }
}

/// Parse a `.idx` into ascending-by-id entries. Rejects a bad magic/version,
/// truncation, or a non-ascending order (which would break binary search).
pub fn parse_index(idx: &[u8]) -> Result<Vec<IndexEntry>> {
    if idx.len() < 16 || &idx[..4] != IDX_MAGIC {
        return Err(Error::BadPackIndex("missing magic".into()));
    }
    let ver = u32::from_le_bytes(idx[4..8].try_into().unwrap());
    if ver != FORMAT_VERSION {
        return Err(Error::BadPackIndex(format!("unsupported version {ver}")));
    }
    let count = u64::from_le_bytes(idx[8..16].try_into().unwrap()) as usize;
    const ROW: usize = 32 + 8 + 8;
    let expected = count
        .checked_mul(ROW)
        .and_then(|n| n.checked_add(16))
        .ok_or_else(|| Error::BadPackIndex("entry count overflow".into()))?;
    if idx.len() != expected {
        return Err(Error::BadPackIndex("length does not match count".into()));
    }
    let mut out = Vec::with_capacity(count);
    let mut prev: Option<ObjectId> = None;
    for i in 0..count {
        let base = 16 + i * ROW;
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&idx[base..base + 32]);
        let id = ObjectId::from_bytes(id_bytes);
        if let Some(p) = prev {
            if p >= id {
                return Err(Error::BadPackIndex("entries not strictly ascending".into()));
            }
        }
        prev = Some(id);
        let offset = u64::from_le_bytes(idx[base + 32..base + 40].try_into().unwrap());
        let length = u64::from_le_bytes(idx[base + 40..base + 48].try_into().unwrap());
        out.push(IndexEntry { id, offset, length });
    }
    Ok(out)
}

/// Read the record at `offset` from `pack`, decompress, verify it hashes to
/// `id`, and decode it. **Trusted-path, unbounded by design** (ADR-0039's
/// explicit scoping: "the cap is transfer-path only, not a local-commit
/// limit... `read_object_at`'s local already-verified on-disk pack is
/// untouched"). `Store::read_pack_object` is this function's one caller
/// (`crates/core/src/store.rs`), reading packs `sc gc`'s own repack wrote to
/// this process's `.sc/objects/`: `write_pack` performs no size validation,
/// so a locally-committed blob legitimately larger than the object cap
/// ("committable but not transferable", per ADR-0039's final-review
/// addendum) must still round-trip through a repack, or `sc gc` would
/// silently make that blob permanently unreadable. Do **not** add a length
/// or decompressed-size cap here. Reading pack bytes from an UNTRUSTED
/// source (a bucket remote, a wire peer) must go through
/// [`read_object_at_bounded`] instead.
pub fn read_object_at(pack: &[u8], offset: u64, id: &ObjectId) -> Result<Object> {
    let (start, end) = record_bounds(pack, offset, None)?;
    decompress_and_decode(&pack[start..end], id, None)
}

/// Like [`read_object_at`], but for pack bytes read from an **untrusted**
/// source (P36a's bucket remotes are the one caller today,
/// `crates/repo/src/bucket_transport.rs`): caps both the compressed record
/// length and the decompressed output at `max`, mirroring
/// `parse_pack_reader`'s decode-WITH-LIMIT guard (ADR-0039) — a hostile pack
/// cannot claim an oversized record, nor mount a "zstd bomb" (a small
/// compressed payload that decompresses to gigabytes), against a caller that
/// has no other reason to trust the bytes it was handed. Callers reading a
/// pack this process wrote and already verified itself (a local on-disk
/// repack) should use [`read_object_at`] instead — capping that path too
/// would make a legitimately-committed `>max` blob permanently unreadable
/// after `sc gc` (see that function's doc comment).
pub fn read_object_at_bounded(
    pack: &[u8],
    offset: u64,
    id: &ObjectId,
    max: usize,
) -> Result<Object> {
    let (start, end) = record_bounds(pack, offset, Some(max))?;
    decompress_and_decode(&pack[start..end], id, Some(max))
}

/// Shared bounds-check for one record's `[compressed_len:4][data:N]` framing.
/// `max`, when `Some`, rejects a compressed length prefix over the cap
/// before it's ever used to slice `pack` — shared by [`read_object_at`]
/// (`max = None`) and [`read_object_at_bounded`] (`max = Some(cap)`).
fn record_bounds(pack: &[u8], offset: u64, max: Option<usize>) -> Result<(usize, usize)> {
    // Offset and length come from an untrusted index or record: no unchecked
    // addition on either.
    let past_end = || Error::PackCorrupt(format!("offset {offset} past end"));
    let off = usize::try_from(offset).map_err(|_| past_end())?;
    let start = off
        .checked_add(4)
        .filter(|&s| s <= pack.len())
        .ok_or_else(past_end)?;
    let len = u32::from_le_bytes(pack[off..start].try_into().unwrap()) as usize;
    if let Some(max) = max {
        if len > max {
            return Err(Error::PackCorrupt(format!(
                "record compressed length {len} exceeds the {max}-byte object size limit ({})",
                crate::OBJECT_SIZE_HINT
            )));
        }
    }
    let end = start
        .checked_add(len)
        .filter(|&e| e <= pack.len())
        .ok_or_else(|| Error::PackCorrupt(format!("record at {offset} runs past end")))?;
    Ok((start, end))
}

/// Decompress one record payload, verify against `id`, decode. `max`, when
/// `Some`, bounds the decompressed output: a small compressed payload can
/// still decompress to an enormous plaintext (a "zstd bomb"), so this reads
/// at most `max + 1` bytes from the decoder — enough to detect and reject an
/// over-cap output without ever materializing it in full (same
/// `take`-bounded pattern as `parse_pack_reader`). `max = None` (the
/// trusted [`read_object_at`] path) decompresses in one unbounded shot, by
/// design — see that function's doc comment.
fn decompress_and_decode(payload: &[u8], id: &ObjectId, max: Option<usize>) -> Result<Object> {
    let canonical = match max {
        None => zstd::decode_all(std::io::Cursor::new(payload))
            .map_err(|e| Error::PackCorrupt(format!("zstd decode failed: {e}")))?,
        Some(max) => {
            let mut decoder = zstd::stream::read::Decoder::new(std::io::Cursor::new(payload))
                .map_err(|e| Error::PackCorrupt(format!("zstd decode failed: {e}")))?;
            let canonical = crate::read_limited(
                &mut decoder,
                max.saturating_add(1),
                payload.len().saturating_mul(4),
            )
            .map_err(|e| Error::PackCorrupt(format!("zstd decode failed: {e}")))?;
            if canonical.len() > max {
                return Err(Error::PackCorrupt(format!(
                    "decompressed object exceeds the {max}-byte object size limit ({})",
                    crate::OBJECT_SIZE_HINT
                )));
            }
            canonical
        }
    };
    if ObjectId::of(&canonical) != *id {
        return Err(Error::Malformed(format!(
            "packed object {id} failed hash verification"
        )));
    }
    Object::decode(&canonical)
}

/// Parse a standalone `.pack` (no index) into `(id, Object)` pairs, verifying
/// every record. Test-convenience whole-pack helper only — its
/// `zstd::decode_all` is UNBOUNDED, and every caller in this codebase is
/// `#[cfg(test)]`. Untrusted or transport-received input MUST go through
/// [`parse_pack_reader`] instead, which enforces the [`crate::max_object_size`] cap
/// on both compressed length and decompressed output.
pub fn parse_pack(pack: &[u8]) -> Result<Vec<(ObjectId, Object)>> {
    if pack.len() < 8 || &pack[..4] != PACK_MAGIC {
        return Err(Error::PackCorrupt("missing magic".into()));
    }
    let ver = u32::from_le_bytes(pack[4..8].try_into().unwrap());
    if ver != FORMAT_VERSION {
        return Err(Error::PackCorrupt(format!("unsupported version {ver}")));
    }
    let mut out = Vec::new();
    let mut pos = 8usize;
    while pos < pack.len() {
        // Record layout: [id:32][compressed_len:4][compressed_data:N].
        if pos + 32 > pack.len() {
            return Err(Error::PackCorrupt("truncated record id".into()));
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&pack[pos..pos + 32]);
        let expected_id = ObjectId::from_bytes(id_bytes);
        pos += 32;

        if pos + 4 > pack.len() {
            return Err(Error::PackCorrupt("truncated record length".into()));
        }
        let len = u32::from_le_bytes(pack[pos..pos + 4].try_into().unwrap()) as usize;
        let start = pos + 4;
        let end = start + len;
        if end > pack.len() {
            return Err(Error::PackCorrupt("record runs past end".into()));
        }
        let canonical = zstd::decode_all(std::io::Cursor::new(&pack[start..end]))
            .map_err(|e| Error::PackCorrupt(format!("zstd decode failed: {e}")))?;
        let actual_id = ObjectId::of(&canonical);
        if actual_id != expected_id {
            return Err(Error::PackCorrupt(format!(
                "hash mismatch: expected {expected_id}, got {actual_id}"
            )));
        }
        let obj = Object::decode(&canonical)?;
        out.push((actual_id, obj));
        pos = end;
    }
    Ok(out)
}

/// Fill `buf` from `r`, tolerating a clean EOF at the very start (0 bytes
/// read). Returns the number of bytes actually read: `0` means "stream
/// ended exactly at a record boundary" (the normal end-of-pack case);
/// `1..buf.len()` means a mid-record EOF (truncation, an error case);
/// `buf.len()` means a full read.
fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

/// Stream a pack from a reader, calling `f` with each `(id, Object)` after
/// verifying its hash, without holding the whole pack body in memory (peak
/// RAM is one record's compressed + decompressed bytes). Reads the 8-byte
/// header, then loops reading records until a clean EOF falls exactly on a
/// record boundary — the same termination `parse_pack` gets from `pos <
/// pack.len()`, generalized to a reader that has no total length to check
/// against.
pub fn parse_pack_reader<R: Read>(
    r: R,
    f: impl FnMut(ObjectId, Object) -> Result<()>,
) -> Result<()> {
    parse_pack_reader_max(r, crate::max_object_size(), f)
}

/// [`parse_pack_reader`] with an explicit per-object cap `max` (the live
/// [`crate::max_object_size`] in production).
pub fn parse_pack_reader_max<R: Read>(
    r: R,
    max: usize,
    mut f: impl FnMut(ObjectId, Object) -> Result<()>,
) -> Result<()> {
    parse_records(r, max, |row, obj| f(row.id, obj))
}

/// Verify that every physical record has exactly one matching index row.
/// Return the canonical byte count for planning bounded in-memory merges.
pub fn verify_indexed_pack(body: &[u8], index: &[u8]) -> Result<u64> {
    let mut rows = parse_index(index)?;
    rows.sort_unstable_by_key(|r| r.offset);
    let mut rows = rows.into_iter();
    let mut decoded = 0u64;
    parse_records(body, crate::max_object_size(), |row, object| {
        if rows.next() != Some(row) {
            return Err(Error::BadPackIndex("record mismatch".into()));
        }
        let bytes = object.encode();
        if ObjectId::of(&bytes) != row.id {
            return Err(Error::PackCorrupt("noncanonical object".into()));
        }
        decoded += bytes.len() as u64;
        Ok(())
    })?;
    if rows.next().is_some() {
        return Err(Error::BadPackIndex("extra rows".into()));
    }
    Ok(decoded)
}

fn parse_records<R: Read>(
    mut r: R,
    max: usize,
    mut f: impl FnMut(IndexEntry, Object) -> Result<()>,
) -> Result<()> {
    let mut offset = 8u64;
    let mut header = [0u8; 8];
    r.read_exact(&mut header)
        .map_err(|e| Error::PackCorrupt(format!("truncated header: {e}")))?;
    if &header[..4] != PACK_MAGIC {
        return Err(Error::PackCorrupt("missing magic".into()));
    }
    let ver = u32::from_le_bytes(header[4..8].try_into().unwrap());
    if ver != FORMAT_VERSION {
        return Err(Error::PackCorrupt(format!("unsupported version {ver}")));
    }

    loop {
        let mut id_bytes = [0u8; 32];
        let n = read_up_to(&mut r, &mut id_bytes).map_err(Error::Io)?;
        if n == 0 {
            return Ok(()); // clean end of pack
        }
        if n != 32 {
            return Err(Error::PackCorrupt("truncated record id".into()));
        }
        let expected_id = ObjectId::from_bytes(id_bytes);

        let mut len_bytes = [0u8; 4];
        r.read_exact(&mut len_bytes)
            .map_err(|e| Error::PackCorrupt(format!("truncated record length: {e}")))?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len > max {
            return Err(Error::PackCorrupt(format!(
                "record compressed length {len} exceeds the {max}-byte object size limit ({})",
                crate::OBJECT_SIZE_HINT
            )));
        }

        let payload = crate::read_exact_vec(&mut r, len)
            .map_err(|e| Error::PackCorrupt(format!("truncated record payload: {e}")))?;

        // Bound the decompressed output too: a small compressed payload can
        // still decompress to an enormous plaintext (a "zstd bomb"). Read at
        // most max + 1 bytes so we can detect and reject an
        // over-cap output without ever materializing it in full.
        let canonical = {
            let mut decoder = zstd::stream::read::Decoder::new(std::io::Cursor::new(&payload))
                .map_err(|e| Error::PackCorrupt(format!("zstd decode failed: {e}")))?;
            crate::read_limited(
                &mut decoder,
                max.saturating_add(1),
                payload.len().saturating_mul(4),
            )
            .map_err(|e| Error::PackCorrupt(format!("zstd decode failed: {e}")))?
        };
        // Release the compressed copy before decoding, so peak per record is
        // decompressed + decoded (about 2 x cap), not three copies.
        drop(payload);
        if canonical.len() > max {
            return Err(Error::PackCorrupt(format!(
                "decompressed object exceeds the {max}-byte object size limit ({})",
                crate::OBJECT_SIZE_HINT
            )));
        }
        let actual_id = ObjectId::of(&canonical);
        if actual_id != expected_id {
            return Err(Error::PackCorrupt(format!(
                "hash mismatch: expected {expected_id}, got {actual_id}"
            )));
        }
        let obj = Object::decode(&canonical)?;
        drop(canonical);
        offset += 32;
        f(
            IndexEntry {
                id: actual_id,
                offset,
                length: len as u64,
            },
            obj,
        )?;
        offset += 4 + len as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::Object;

    fn enc(o: &Object) -> (crate::id::ObjectId, Vec<u8>) {
        (o.id(), o.encode())
    }

    /// A hostile index offset or record length near the integer limits must
    /// be a corrupt-pack error, never an overflow panic (debug) or wrap
    /// (release).
    #[test]
    fn record_bounds_rejects_overflowing_offsets_and_lengths() {
        let id = crate::id::ObjectId::from_bytes([0u8; 32]);
        let pack = [0u8; 48];
        for offset in [u64::MAX, u64::MAX - 3, usize::MAX as u64 - 3, 45, 48] {
            for max in [None, Some(1 << 20)] {
                let err = record_bounds(&pack, offset, max).unwrap_err();
                assert!(matches!(err, Error::PackCorrupt(_)), "{offset}: {err:?}");
            }
            assert!(read_object_at(&pack, offset, &id).is_err());
            assert!(read_object_at_bounded(&pack, offset, &id, 1 << 20).is_err());
        }
        // Length prefix claims u32::MAX bytes from a valid offset.
        let mut long = vec![0u8; 16];
        long[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            record_bounds(&long, 0, None).unwrap_err(),
            Error::PackCorrupt(_)
        ));
    }

    #[test]
    fn build_then_read_each_object_back() {
        let a = Object::blob(b"alpha".to_vec());
        let b = Object::blob(b"bravo bravo".to_vec());
        let objs = vec![enc(&a), enc(&b)];
        let (pack, idx) = build_pack(&objs).unwrap();
        let entries = parse_index(&idx).unwrap();
        assert_eq!(entries.len(), 2);
        // Index is sorted by id; binary-searchable.
        assert!(entries.windows(2).all(|w| w[0].id < w[1].id));
        for (id, want) in [enc(&a), enc(&b)] {
            let e = entries.iter().find(|e| e.id == id).unwrap();
            let got = read_object_at(&pack, e.offset, &id).unwrap();
            assert_eq!(got.encode(), want);
        }
        assert_eq!(
            verify_indexed_pack(&pack, &idx).unwrap(),
            (a.encode().len() + b.encode().len()) as u64
        );
        let mut bad = idx;
        *bad.last_mut().unwrap() ^= 1;
        assert!(verify_indexed_pack(&pack, &bad).is_err());
        // parse_pack recovers every object standalone (no idx).
        let all = parse_pack(&pack).unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn flipped_pack_byte_fails_verification() {
        let a = Object::blob(b"alpha".to_vec());
        let (mut pack, idx) = build_pack(&[enc(&a)]).unwrap();
        let last = pack.len() - 1;
        pack[last] ^= 0xFF; // corrupt the compressed payload
        let e = parse_index(&idx).unwrap().pop().unwrap();
        let err = read_object_at(&pack, e.offset, &e.id).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Error::Malformed(_) | crate::error::Error::PackCorrupt(_)
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn bad_index_magic_rejected() {
        let err = parse_index(b"XXXXnot an index").unwrap_err();
        assert!(
            matches!(err, crate::error::Error::BadPackIndex(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn pack_writer_matches_build_pack_byte_for_byte() {
        let a = Object::blob(b"alpha".to_vec());
        let b = Object::blob(b"bravo bravo".to_vec());
        let c = Object::blob(b"charlie charlie charlie".to_vec());
        let objs = vec![enc(&a), enc(&b), enc(&c)];

        let (want_pack, want_idx) = build_pack(&objs).unwrap();

        let mut got_pack = Vec::new();
        let mut writer = PackWriter::new(&mut got_pack, objs.len() as u32).unwrap();
        for (id, bytes) in &objs {
            writer.write_object(id, bytes).unwrap();
        }
        let got_idx = writer.finish().unwrap();

        assert_eq!(got_pack, want_pack);
        assert_eq!(got_idx, want_idx);
    }

    #[test]
    fn parse_pack_reader_round_trips_and_verifies() {
        let a = Object::blob(b"alpha".to_vec());
        let b = Object::blob(b"bravo bravo".to_vec());
        let c = Object::blob(b"charlie charlie charlie".to_vec());
        let objs = vec![enc(&a), enc(&b), enc(&c)];
        let (pack, _idx) = build_pack(&objs).unwrap();

        let mut streamed = Vec::new();
        parse_pack_reader(&pack[..], |id, obj| {
            streamed.push((id, obj));
            Ok(())
        })
        .unwrap();

        let want = parse_pack(&pack).unwrap();
        assert_eq!(streamed.len(), want.len());
        for ((got_id, got_obj), (want_id, want_obj)) in streamed.iter().zip(want.iter()) {
            assert_eq!(got_id, want_id);
            assert_eq!(got_obj.encode(), want_obj.encode());
        }

        // Corrupt one byte of the last record's compressed payload; the
        // reader must surface a hash-mismatch error at that record instead
        // of silently yielding wrong content.
        let mut corrupt = pack.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        let err = parse_pack_reader(&corrupt[..], |_id, _obj| Ok(())).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Error::PackCorrupt(_) | crate::error::Error::Malformed(_)
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn pack_writer_finish_short_count_errors() {
        let a = Object::blob(b"alpha".to_vec());
        let b = Object::blob(b"bravo".to_vec());
        let objs = vec![enc(&a), enc(&b)];

        let mut buf = Vec::new();
        let mut writer = PackWriter::new(&mut buf, 3).unwrap();
        for (id, bytes) in &objs {
            writer.write_object(id, bytes).unwrap();
        }
        let err = writer.finish().unwrap_err();
        assert!(
            matches!(err, crate::error::Error::PackCorrupt(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn pack_record_over_cap_rejected() {
        // A well-formed header, then one record whose id is arbitrary and
        // whose compressed_len claims cap + 1 — parse_pack_reader must
        // reject this before allocating a buffer for a length that was never
        // actually sent.
        let mut buf = Vec::new();
        buf.extend_from_slice(PACK_MAGIC);
        buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf.extend_from_slice(&[0u8; 32]); // arbitrary id
        let cap = crate::MIN_MAX_OBJECT_SIZE;
        let over = (cap + 1) as u32;
        buf.extend_from_slice(&over.to_le_bytes());
        // No payload bytes follow — if the implementation allocated first it
        // would then fail on read_exact anyway, but we want the cap check to
        // fire first (see zstd_bomb_rejected for the case where a payload
        // IS present but must still be rejected on the length check alone).
        let err = parse_pack_reader_max(&buf[..], cap, |_id, _obj| Ok(())).unwrap_err();
        assert!(matches!(err, Error::PackCorrupt(_)), "got {err:?}");
        // The same claim is not a length-cap error at a raised cap: it only
        // fails later, on the (absent) payload bytes.
        let err = parse_pack_reader_max(&buf[..], cap * 2, |_id, _obj| Ok(())).unwrap_err();
        assert!(
            format!("{err}").contains("truncated record payload"),
            "got {err:?}"
        );
    }

    #[test]
    fn a_legitimate_object_is_rejected_below_its_size_and_accepted_at_a_raised_cap() {
        // Incompressible so the compressed record is also > 1 MiB.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let payload: Vec<u8> = (0..crate::MIN_MAX_OBJECT_SIZE + 4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let obj = Object::blob(payload);
        let (pack, _idx) = build_pack(&[enc(&obj)]).unwrap();
        let low = crate::MIN_MAX_OBJECT_SIZE;
        assert!(parse_pack_reader_max(&pack[..], low, |_, _| Ok(())).is_err());
        let mut n = 0;
        parse_pack_reader_max(&pack[..], low * 4, |_, _| {
            n += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn zstd_bomb_rejected() {
        // A small compressed payload that decompresses to well beyond
        // the cap. parse_pack_reader must bound the zstd output
        // (decode-with-limit), not decode_all-then-check, or this test
        // would itself OOM the test process.
        let cap = crate::MIN_MAX_OBJECT_SIZE;
        let bomb_plain = vec![0u8; cap + 1024];
        let compressed =
            zstd::encode_all(std::io::Cursor::new(&bomb_plain[..]), COMPRESSION_LEVEL).unwrap();
        assert!(
            compressed.len() < bomb_plain.len() / 10,
            "expected the all-zero payload to compress small"
        );

        let mut buf = Vec::new();
        buf.extend_from_slice(PACK_MAGIC);
        buf.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf.extend_from_slice(&[0u8; 32]); // arbitrary id
        buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        buf.extend_from_slice(&compressed);

        let err = parse_pack_reader_max(&buf[..], cap, |_id, _obj| Ok(())).unwrap_err();
        assert!(
            format!("{err}").contains("decompressed object exceeds"),
            "got {err:?}"
        );
        // A raised cap lets the same record through the size guard (the
        // all-zero payload then fails id verification, not the cap).
        let err = parse_pack_reader_max(&buf[..], cap * 2, |_id, _obj| Ok(())).unwrap_err();
        assert!(format!("{err}").contains("hash mismatch"), "got {err:?}");
    }

    #[test]
    fn read_object_at_bounded_rejects_over_cap_compressed_length() {
        // `read_object_at_bounded` is the random-access counterpart to
        // `pack_record_over_cap_rejected` above: its own compressed-length
        // prefix must be capped too, since `BucketTransport::object_bytes`
        // (P36a) feeds it bytes fetched straight from a remote bucket —
        // untrusted input, unlike `read_object_at`'s one caller (`Store`'s
        // own self-written packs, ADR-0039's explicit unbounded carve-out).
        let id = ObjectId::of(b"whatever");
        let cap = crate::MIN_MAX_OBJECT_SIZE;
        let over = (cap + 1) as u32;
        let mut pack = Vec::new();
        pack.extend_from_slice(&over.to_le_bytes()); // the length prefix read at offset 0
        let err = read_object_at_bounded(&pack, 0, &id, cap).unwrap_err();
        assert!(matches!(err, Error::PackCorrupt(_)), "got {err:?}");
    }

    #[test]
    fn read_object_at_bounded_zstd_bomb_rejected() {
        // Mirrors `zstd_bomb_rejected`, but through `read_object_at_bounded`'s
        // decode path — the bounded sibling `BucketTransport::object_bytes`
        // (P36a) calls, since a hostile bucket-served pack could otherwise
        // OOM it on a single `get_object` call. `read_object_at` itself (the
        // trusted, unbounded path) deliberately does NOT get this guard —
        // see `read_object_at_reads_a_legitimately_oversized_local_record`
        // below for the regression that pins the other side of that split.
        let cap = crate::MIN_MAX_OBJECT_SIZE;
        let bomb_plain = vec![0u8; cap + 1024];
        let compressed =
            zstd::encode_all(std::io::Cursor::new(&bomb_plain[..]), COMPRESSION_LEVEL).unwrap();
        assert!(
            compressed.len() < bomb_plain.len() / 10,
            "expected the all-zero payload to compress small"
        );

        // A wrong id is fine here — the size cap must fire before hash
        // verification ever runs.
        let id = ObjectId::of(b"whatever");
        let mut pack = Vec::new();
        pack.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        pack.extend_from_slice(&compressed);

        let err = read_object_at_bounded(&pack, 0, &id, cap).unwrap_err();
        assert!(
            format!("{err}").contains("decompressed object exceeds"),
            "got {err:?}"
        );
    }

    #[test]
    fn read_object_at_reads_a_legitimately_oversized_local_record() {
        // ADR-0039's explicit scope: "the cap is transfer-path only, not a
        // local-commit limit... read_object_at's local already-verified
        // on-disk pack is untouched" — a locally-committed blob legitimately
        // larger than the object cap ("committable but not transferable")
        // must still round-trip through `sc gc`'s repack, since `write_pack`
        // performs no size validation and a cap here would surface as
        // silent, permanent unreadability on the next read. This is the
        // regression pin: if `read_object_at` ever regains a cap (as it
        // briefly did in an earlier, incorrect fix for the zstd-bomb
        // finding), this test catches it directly, without relying only on
        // the doc-comment contract.
        let big = Object::blob(vec![7u8; crate::DEFAULT_MAX_OBJECT_SIZE + 4096]);
        let (id, bytes) = enc(&big);
        let (pack, idx) = build_pack(&[(id, bytes.clone())]).unwrap();
        let e = parse_index(&idx).unwrap().pop().unwrap();
        let got = read_object_at(&pack, e.offset, &id).unwrap();
        assert_eq!(got.encode(), bytes);
    }

    #[test]
    fn parse_index_rejects_overflowing_count() {
        // Magic b"SCIX", version 1 LE, count = 2^60 — count * 48 wraps to 0 on u64,
        // so unchecked arithmetic would pass the length check then panic.
        let mut bytes = Vec::with_capacity(16);
        bytes.extend_from_slice(b"SCIX");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0x1000_0000_0000_0000u64.to_le_bytes());
        let err = parse_index(&bytes).unwrap_err();
        assert!(
            matches!(err, crate::error::Error::BadPackIndex(_)),
            "got {err:?}"
        );
    }
}
