//! Makes approvals the way a page with a security key would, with a key in software (ADR-0081). Shared
//! by the tests and `examples/rehearse_approval.rs`. It builds the signed bytes on its own, not with
//! the forge's code.

use scl_crypto::webauthn::{sha256, SoftKey};
use serde_json::{json, Value};

/// A touch with a PIN on a key that cannot be copied.
pub const TOUCH_AND_PIN: u8 = 0x05;

/// What the key's owner does and when. `counter` has to grow with every signature.
pub struct Act<'a> {
    pub login: &'a str,
    pub verdict: &'a str,
    pub issued: i64,
    pub counter: u32,
    pub flags: u8,
}

/// The body of `POST /sc/approvals` for `candidate`, the answer of `GET /sc/approvals?pull=N`, made on a
/// page of the forge at `origin`, whose host name is `site`.
pub fn approval(key: &SoftKey, candidate: &Value, origin: &str, site: &str, act: &Act) -> Value {
    let decision = candidate["decision"]["digest"].clone();
    let fields = json!([
        "sc-forge-approval-v1",
        candidate["repo_id"],
        candidate["repo"],
        candidate["pull"],
        candidate["target"],
        act.login,
        candidate["head"],
        candidate["base"],
        candidate["tree"],
        decision,
        act.verdict,
        act.issued
    ]);
    let challenge = scl_forge::b64::encode(&sha256(fields.to_string().as_bytes()))
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    // In the order and with the fields Safari uses.
    let client_data =
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}"}}"#);
    let (data, signature) = key.sign(site, act.flags, act.counter, client_data.as_bytes());
    json!({
        "pull": candidate["pull"], "login": act.login, "key": key.public().to_key_string(),
        "target": candidate["target"], "head": candidate["head"], "base": candidate["base"],
        "tree": candidate["tree"], "decision": decision, "verdict": act.verdict,
        "issued": act.issued, "authenticator_data": hex::encode(data),
        "client_data": hex::encode(client_data), "signature": hex::encode(signature),
    })
}
