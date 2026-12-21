//! On-disk key grammar shared by the forge and offline maintenance.
pub const MAX_BYTES: usize = 64 << 20;

pub fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// Keep the encoded name on disk. Neither a decoded slash nor a user path reaches Git.
pub fn decode_key(encoded: &str) -> Option<String> {
    if encoded.len() > 2 * ("packs/".len() + 64 + ".pack".len())
        || encoded.bytes().any(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let key = String::from_utf8(hex::decode(encoded).ok()?).ok()?;
    let valid = match key.split_once('/') {
        None => key == "manifest",
        Some(("log" | "checkpoints", seq)) => {
            seq.len() == 20 && seq.bytes().all(|b| b.is_ascii_digit()) && seq.parse::<u64>().is_ok()
        }
        Some(("attest", hash)) => digest(hash),
        Some(("packs", file)) => {
            matches!(file.split_once('.'), Some((hash, "pack" | "idx")) if digest(hash))
        }
        _ => false,
    };
    valid.then_some(key)
}
