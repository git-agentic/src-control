//! Rehearse approvals on a disposable forge with a key in software (docs/FORGE-OPERATIONS.md, "Require a
//! person's approval"). It signs like a security key and proves nothing about a person: whoever
//! can read its file can approve. Never list such a key on a rule that matters.

#[cfg(unix)]
#[path = "../tests/common/approver.rs"]
mod approver;

#[cfg(unix)]
fn main() -> anyhow::Result<()> {
    use anyhow::Context;
    use scl_crypto::webauthn::SoftKey;
    use std::io::Write;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = match args[..] {
        ["new-key", file, login] => {
            let seed = scl_crypto::random_hex(32);
            let key = SoftKey::from_seed(&hex::decode(&seed)?).context("try again")?;
            scl_core::owner_only::create_new_owner_only(std::path::Path::new(file))?
                .write_all(seed.as_bytes())?;
            serde_json::json!({"login": login, "key": key.public().to_key_string(), "credential": "00"})
        }
        ["sign", file, login, verdict @ ("approve" | "reject"), public_url] => {
            let seed = hex::decode(std::fs::read_to_string(file)?)?;
            let key = SoftKey::from_seed(&seed).context("not a key file")?;
            let candidate = serde_json::from_reader(std::io::stdin().lock())?;
            let url = url::Url::parse(public_url)?;
            let now = scl_forge::timefmt::now();
            let act = approver::Act {
                login,
                verdict,
                issued: now,
                counter: u32::try_from(now)?,
                flags: approver::TOUCH_AND_PIN,
            };
            let origin = url.origin().ascii_serialization();
            let site = url.host_str().context("the public URL has no host")?;
            approver::approval(&key, &candidate, &origin, site, &act)
        }
        _ => anyhow::bail!(
            "usage: rehearse_approval new-key FILE LOGIN\n       \
             rehearse_approval sign FILE LOGIN approve|reject PUBLIC_URL < candidate.json"
        ),
    };
    println!("{out}");
    Ok(())
}

#[cfg(not(unix))]
fn main() {}
