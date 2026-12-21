# ADR-0070 — Client-pinned native forge history

Accepted for P52. Extends [0068](0068-native-forge.md) and [0069](0069-native-storage.md).

An old WAL can be internally valid. Sequence numbers are storage claims and
the host controls them. Snapshot signatures alone do not bind branch names
or private manifest IDs. For new stores, offer an independently enrolled
publisher policy per exact repository URL on each client.

## Format

Keep unsigned SCWM unchanged. SCWT v1 uses the same fields followed by the
32-byte BLAKE3 ID of an immutable `attest/<lowercase hex ID>` object.
Old clients reject the new magic. The 160-byte object contains, in order,

* the previous attestation ID (32 zero bytes at genesis),
* the BLAKE3 digest of HEAD and the ordered branch map,
* the publisher's 32-byte Ed25519 public key,
* the 64-byte signature over the BLAKE3 digest of the exact UTF-8 repository
  URL without `sc+forge::` followed by the first 96 bytes, using the
  `sc-forge-refs-v1` signing domain.

Encode HEAD as a string, then each branch name and its raw 32-byte tip ID
in ascending UTF-8 name order. Prefix every string with its byte length
as a little-endian u64. Private tips bind the manifest, including recipient
wraps. No decryption is required. Checkpoint folding and offline compaction
preserve the pointer and all attestations. Storage layout and pack contents
remain subject to the existing WAL and object checks.

## Client contract

Hold a local exclusive lock per URL during enrollment and enrolled access.
Serialize first publication with enrollment in the same writable profile.
Ordinary unsigned reads and updates need no configuration writes.
Pause other publishers during setup, including clients in other profiles.
Require an exact operator-supplied
anchor at enrollment or recovery. On reads, verify the current state and
follow signed, content-addressed links back to the saved pin, inclusive
(up to 4096 records). Persist the new pin atomically before exposing refs.
On push, sign after the normal ref checks, store the immutable record,
then compare and swap the manifest. Retry from verified state on contention.
Advance the pin on acknowledged success. After an ambiguous write or local
I/O failure, compare pins and check the remote before retrying.

Every authorized publisher can approve the entire map. A signed proposal
can survive a lost race and be presented to a client that has not advanced
past its parent. Signatures establish authorization and local continuity,
not proof of CAS success, a global order or freshness. Clients on different
forks need to compare pins independently. The operator must protect local
configuration from replacement and rollback. See the
[operations guide](../FORGE-OPERATIONS.md#trusted-native-history) for recovery.
