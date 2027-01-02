//! CLI and MCP share a fixed set of operations on one operator-selected repository.
use anyhow::{bail, ensure, Context, Result};
use scl_repo::bucket_transport::{self, TrustBundle};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_BUNDLE: usize = 65536;

pub(super) fn export_bundle(path: &Path) -> Result<()> {
    let status = bucket_transport::trust_status()?;
    ensure!(
        status.local.pin != "empty" && status.local.pin == status.remote,
        "fetch and confirm a nonempty matching pin before export"
    );
    let bytes = serde_json::to_vec_pretty(&status.local)?;
    ensure!(bytes.len() <= MAX_BUNDLE, "bundle too large");
    scl_core::owner_only::create_new_owner_only(path)?.write_all(&bytes)?;
    println!("{}", scl_core::ObjectId::of(&bytes).to_hex());
    Ok(())
}

fn read_bundle(path: &Path) -> Result<(TrustBundle, String)> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_BUNDLE as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_BUNDLE, "bundle too large");
    Ok((
        serde_json::from_slice(&bytes)?,
        scl_core::ObjectId::of(&bytes).to_hex(),
    ))
}

pub(super) fn compare_bundle(path: &Path) -> Result<()> {
    let (bundle, fingerprint) = read_bundle(path)?;
    println!(
        "fingerprint {fingerprint}\n{}",
        bucket_transport::compare_trust(&bundle)?
    );
    Ok(())
}

pub(super) fn import_bundles(paths: &[PathBuf], confirm: &[String]) -> Result<()> {
    ensure!(
        paths.len() == confirm.len() && paths.len() <= 32,
        "supply one --confirm for each --import, up to 32 checkpoints"
    );
    let mut bundles = Vec::new();
    for (path, expected) in paths.iter().zip(confirm) {
        let (bundle, fingerprint) = read_bundle(path)?;
        ensure!(&fingerprint == expected, "bundle fingerprint mismatch");
        bundles.push(bundle);
    }
    println!("{}", bucket_transport::import_trust(&bundles)?);
    Ok(())
}

pub(super) fn request(path: &str, body: Option<Value>) -> Result<Value> {
    let repo =
        std::env::var("SC_FORGE_REPO").context("set SC_FORGE_REPO to https://host/owner/repo")?;
    let token = std::env::var("SC_FORGE_TOKEN").context("set SC_FORGE_TOKEN")?;
    ensure!(
        token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid forge token"
    );
    let api = scl_repo::forge_api(&repo)?;
    let local = api.starts_with("http://");
    // No curlrc, redirect following, URL globbing or credentials in argv.
    let mut cmd = Command::new("curl");
    cmd.env_remove("SC_FORGE_TOKEN").args([
        "--disable",
        "--globoff",
        "--proto",
        if local { "=http" } else { "=https" },
        "--silent",
        "--show-error",
        "--max-time",
        "35",
        "--max-filesize",
        "8388608",
        "--header",
        "@-",
        "--write-out",
        "\n%{http_code}",
    ]);
    if local {
        cmd.args(["--noproxy", "*"]);
    }
    if let Some(data) = body {
        cmd.args([
            "--header",
            "Content-Type: application/json",
            "--data-raw",
            &data.to_string(),
        ]);
    }
    let mut child = cmd
        .arg(format!("{api}/{path}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("starting curl")?;
    let sent = writeln!(child.stdin.take().unwrap(), "Authorization: token {token}");
    let out = child.wait_with_output()?;
    sent?;
    ensure!(out.status.success(), "forge transport failed");
    let raw = std::str::from_utf8(&out.stdout)?;
    let (payload, status) = raw.rsplit_once('\n').context("missing HTTP status")?;
    ensure!(status.starts_with('2'), "forge HTTP {status}");
    Ok(serde_json::from_str(payload)?)
}

pub fn watch(mut after: u64, once: bool) -> Result<()> {
    loop {
        let events = request(
            &format!("sc/events?after={after}&wait={}", u8::from(!once)),
            None,
        )?;
        for event in events.as_array().context("expected events")? {
            after = event["id"]
                .as_u64()
                .filter(|v| *v > after)
                .context("invalid cursor")?;
            super::print_line(&event.to_string());
        }
        if once {
            return Ok(());
        }
    }
}

fn tools(write: bool, private: bool, checks: bool) -> Vec<Value> {
    let tool = |name: &str, description: &str, properties: Value, required: Value| {
        json!({
            "name":name,"description":description,
            "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}
        })
    };
    let sha = json!({"type":"string","pattern":"^[0-9a-f]{40}$"});
    let mut list = vec![
        tool(
            "events",
            "Read up to 100 events after a repository cursor",
            json!({"after":{"type":"integer","minimum":0},"wait":{"type":"boolean"}}),
            json!([]),
        ),
        tool(
            "pulls",
            "List open pull requests",
            json!({"page":{"type":"integer","minimum":1}}),
            json!([]),
        ),
        tool(
            "pull",
            "Get a pull request",
            json!({"number":{"type":"integer","minimum":1}}),
            json!(["number"]),
        ),
        tool(
            "status",
            "Read combined commit status",
            json!({"sha":sha}),
            json!(["sha"]),
        ),
        tool(
            "trust_status",
            "Read local publisher keys and verify native forge history without advancing trust",
            json!({}),
            json!([]),
        ),
        tool(
            "private_tip",
            "Return the sealed manifest ID of the local private branch",
            json!({}),
            json!([]),
        ),
    ];
    if write {
        list.push(tool(
            "private_review",
            "Post a verdict for the exact local sealed tip",
            json!({"tip":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                   "state":{"type":"string","enum":["approve","request_changes"]}}),
            json!(["tip", "state"]),
        ));
        list.push(tool(
            "set_status",
            "Post a commit status",
            json!({"sha":sha,"state":{"type":"string","enum":["pending","success","failure","error"]},
                   "context":{"type":"string","minLength":1,"maxLength":1024}}),
            json!(["sha","state","context"]),
        ));
    }
    if private {
        let text = json!({"type":"string","minLength":1,"maxLength":1024});
        list.push(tool(
            "private_pulls",
            "List verified encrypted pulls for the configured members",
            json!({}),
            json!([]),
        ));
        list.push(tool(
            "private_report",
            "Decrypt every open private pull with its history and local diff",
            json!({}),
            json!([]),
        ));
        list.push(tool(
            "private_pull",
            "Decrypt signed history and render the reviewed diff locally",
            json!({"id":text}),
            json!(["id"]),
        ));
        if write {
            list.push(tool(
                "private_open",
                "Open a private pull",
                json!({"source":text,"target":text,"title":text}),
                json!(["source", "target", "title"]),
            ));
            for (name, description) in [
                (
                    "private_check",
                    "Run the locally pinned check on the encrypted pull's proposed squash",
                ),
                ("private_update", "Refresh both tips and clear verdict"),
                ("private_comment", "Append an encrypted comment"),
                (
                    "private_verdict",
                    "Sign a verdict for the reviewed revision",
                ),
                ("private_close", "Close a private pull"),
                (
                    "private_merge",
                    "Squash approved changes into the private target",
                ),
            ] {
                if name == "private_check" && !checks {
                    continue;
                }
                let mut fields = json!({"id":text,"revision":text});
                if name == "private_comment" {
                    fields["text"] = text.clone();
                }
                if name == "private_verdict" {
                    fields["verdict"] =
                        json!({"type":"string","enum":["approve","request_changes"]});
                }
                let required = json!(fields.as_object().unwrap().keys().collect::<Vec<_>>());
                list.push(tool(name, description, fields, required));
            }
        }
    }
    list
}

fn private_tip() -> Result<String> {
    let repo = super::open_repo()?;
    let identity = super::resolve_identity_opt(None)?;
    let (name, tip, _) = repo.head_private()?.context("expected private branch")?;
    ensure!(
        repo.can_open_private(&name, identity.as_ref())?
            && repo.head_private()?.is_some_and(|(_, id, _)| id == tip),
        "private branch unavailable or changed"
    );
    Ok(tip.to_hex())
}

fn run_check(
    dir: &Path,
    spec: &bucket_transport::PrivateCheck,
    identity: &scl_crypto::Identity,
) -> Result<bucket_transport::CheckOutput> {
    use super::sandbox;
    sandbox::validate_image(&spec.image)?;
    let signing = identity
        .signing
        .as_ref()
        .context("check needs a signing key")?;
    let archive = sandbox::archive(dir, true)?;
    let receipt = sandbox::execute(
        &archive,
        &[],
        signing,
        &spec.image,
        spec.seconds,
        sandbox::Profile::Standard,
        &spec.command,
        &[],
        None,
        false,
    )?;
    receipt.check(&signing.public().to_key_string())?;
    Ok(bucket_transport::CheckOutput {
        archive: scl_core::ObjectId::of(&archive),
        exit: receipt.execution().exit,
        output: hex::decode(&receipt.execution().output_hex)?,
    })
}

fn call(name: &str, args: &Value, write: bool, private: bool, checks: bool) -> Result<Value> {
    let tool = tools(write, private, checks)
        .into_iter()
        .find(|t| t["name"] == name)
        .context("unknown or disabled tool")?;
    let schema = &tool["inputSchema"];
    for field in schema["required"].as_array().unwrap() {
        ensure!(
            args.get(field.as_str().unwrap()).is_some(),
            "missing {field}"
        );
    }
    for (key, value) in args.as_object().context("expected object")? {
        let spec = &schema["properties"][key];
        ensure!(!spec.is_null(), "unknown argument");
        if let Some(options) = spec["enum"].as_array() {
            ensure!(options.contains(value), "invalid {key}");
        } else if spec["type"] == "boolean" {
            ensure!(value.is_boolean(), "invalid {key}");
        } else if spec["type"] == "integer" {
            ensure!(
                value
                    .as_i64()
                    .is_some_and(|v| v >= spec["minimum"].as_i64().unwrap()),
                "invalid {key}"
            );
        } else {
            let text = value.as_str().context("expected string")?;
            ensure!(!text.is_empty() && text.len() <= 1024, "invalid {key}");
            if key == "sha" {
                ensure!(
                    text.len() == 40
                        && text
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "invalid sha"
                );
            }
        }
    }
    let sha = args["sha"].as_str().unwrap_or_default();
    match name {
        "events" => request(
            &format!(
                "sc/events?after={}&wait={}",
                args["after"].as_u64().unwrap_or(0),
                u8::from(args["wait"] == true)
            ),
            None,
        ),
        "pulls" => request(
            &format!(
                "pulls?state=open&page={}",
                args["page"].as_u64().unwrap_or(1)
            ),
            None,
        ),
        "pull" => request(&format!("pulls/{}", args["number"]), None),
        "status" => request(&format!("commits/{sha}/status"), None),
        "set_status" => request(
            &format!("statuses/{sha}"),
            Some(json!({"context":args["context"],"state":args["state"]})),
        ),
        "trust_status" => Ok(serde_json::to_value(bucket_transport::trust_status()?)?),
        "private_tip" => Ok(json!({"tip":private_tip().context("cannot open local private tip")?})),
        "private_review" => {
            ensure!(
                args["tip"] == private_tip().context("cannot open local private tip")?,
                "reviewed tip differs from local private branch"
            );
            request("sc/reviews", Some(args.clone()))
        }
        _ if name.starts_with("private_") => {
            let path =
                PathBuf::from(std::env::var_os("SC_FORGE_REVIEW").context("set SC_FORGE_REVIEW")?);
            ensure!(path.is_absolute(), "use an absolute review policy path");
            let policy = std::fs::read(path)?;
            let identity = super::load_identity_full(None)?;
            Ok(super::open_repo()?.private_review_tool(
                &identity,
                &policy,
                name,
                args,
                &|dir, spec| {
                    run_check(dir, spec, &identity).map_err(|e| {
                        scl_repo::Error::InvalidArgument(format!("check did not complete: {e}"))
                    })
                },
            )?)
        }
        _ => bail!("unknown tool"),
    }
}

/// Run the pinned check for every open pull that still needs one.
///
/// A signed start is the claim. The forge accepts only one successor per
/// revision, so workers need no other coordination. A claim still waiting
/// after `takeover` is treated as abandoned. Discussion does not renew it.
pub fn worker(once: bool, interval: Duration, takeover: Duration) -> Result<()> {
    let list = || call("private_pulls", &json!({}), true, true, true);
    let mut claims: HashMap<String, (Value, Instant)> = HashMap::new();
    loop {
        let pulls = match list() {
            Ok(pulls) => pulls,
            Err(e) if once => return Err(e),
            Err(e) => {
                eprintln!("warning: cannot list pulls: {e:#}");
                json!([])
            }
        };
        let mut failed = false;
        for pull in pulls.as_array().context("expected pulls")? {
            let id = pull["id"].as_str().context("expected pull id")?;
            let due = pull["state"] == "open"
                && match pull["check"].as_str() {
                    Some("required") => true,
                    Some("pending") => {
                        let claim = &pull["check_start"];
                        let seen = claims
                            .entry(id.into())
                            .and_modify(|seen| {
                                if seen.0 != *claim {
                                    *seen = (claim.clone(), Instant::now());
                                }
                            })
                            .or_insert_with(|| (claim.clone(), Instant::now()));
                        seen.1.elapsed() >= takeover
                    }
                    _ => false,
                };
            if !due {
                continue;
            }
            // A comment can move the revision without claiming the job, so look again.
            let mut current = pull.clone();
            for attempt in 1.. {
                let args = json!({"id":id,"revision":current["revision"]});
                let e = match call("private_check", &args, true, true, true) {
                    Ok(done) => {
                        super::print_line(&json!({"id":id,"check":done["check"]}).to_string());
                        break;
                    }
                    Err(e) => e,
                };
                let unconfirmed = matches!(
                    e.downcast_ref::<scl_repo::Error>(),
                    Some(scl_repo::Error::Unconfirmed(_))
                );
                let now = list()
                    .ok()
                    .and_then(|all| all.as_array()?.iter().find(|p| p["id"] == id).cloned());
                match now {
                    Some(now) if !unconfirmed && now["revision"] != current["revision"] => {
                        if (&now["check"], &now["check_start"])
                            != (&current["check"], &current["check_start"])
                        {
                            // Another worker holds or finished the job.
                            break;
                        }
                        if attempt == 3 {
                            failed = true;
                            eprintln!("warning: {id}: {e:#}");
                            break;
                        }
                        current = now;
                    }
                    _ => {
                        failed = true;
                        eprintln!("warning: {id}: {e:#}");
                        break;
                    }
                }
            }
        }
        if once {
            ensure!(!failed, "a check did not complete");
            return Ok(());
        }
        std::thread::sleep(interval);
    }
}

pub fn run(name: &str, args: &str) -> Result<()> {
    let result = if name == "list" {
        json!(tools(true, true, true))
    } else {
        let input = if args == "-" {
            serde_json::from_reader(std::io::stdin().lock().take(65536))?
        } else {
            serde_json::from_str(args)?
        };
        call(name, &input, true, true, true)?
    };
    super::print_line(&result.to_string());
    Ok(())
}

type Handler<'a> = dyn Fn(&str, &Value, Option<&Value>) -> Result<Value> + 'a;

fn rpc(msg: Value, available: &[Value], handler: &Handler) -> Option<Value> {
    let id = &msg["id"];
    let error = |code: i32, message: &str| {
        Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
    };
    if msg["jsonrpc"] != "2.0" || !msg["method"].is_string() {
        return error(-32600, "Invalid request");
    }
    msg.get("id")?;
    let params = &msg["params"];
    let result = match msg["method"].as_str()? {
        "initialize" => {
            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"sc","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools":available}),
        "tools/call" => {
            let Some(name) = params["name"].as_str() else {
                return error(-32602, "Missing tool name");
            };
            let (failed, text) = match handler(
                name,
                params.get("arguments").unwrap_or(&json!({})),
                params["_meta"]
                    .get("progressToken")
                    .filter(|v| v.is_string() || v.is_number()),
            ) {
                Ok(v) => (false, v.to_string()),
                Err(e) => (true, e.to_string()),
            };
            json!({"isError":failed,"content":[{"type":"text","text":text}]})
        }
        _ => return error(-32601, "Method not found"),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

pub fn mcp(write: bool, private: bool, checks: bool) -> Result<()> {
    serve(&tools(write, private, checks), &|name, args, _| {
        call(name, args, write, private, checks)
    })
}

pub(crate) fn serve(available: &[Value], handler: &Handler) -> Result<()> {
    let mut input = std::io::stdin().lock();
    loop {
        let mut line = Vec::new();
        if input.by_ref().take(65537).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        ensure!(line.len() <= 65536, "MCP request exceeds 64 KiB");
        let response = match serde_json::from_slice(&line) {
            Ok(msg) => rpc(msg, available, handler),
            Err(_) => Some(
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            ),
        };
        if let Some(value) = response {
            super::print_line(&value.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tools_reject_bad_inputs_before_transport() {
        for (name, args) in [
            ("pull", json!({"number":-1})),
            ("events", json!({"wait":"true"})),
            ("status", json!({"sha":"../users"})),
            ("pulls", json!({"url":"https://other.invalid"})),
            (
                "set_status",
                json!({"sha":"a".repeat(40),"context":"ci","state":"ok"}),
            ),
        ] {
            let error = call(name, &args, true, true, true).unwrap_err().to_string();
            assert!(
                error.starts_with("invalid") || error.starts_with("unknown argument"),
                "{error}"
            );
        }
        assert!(rpc(
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            &[],
            &|_, _, _| unreachable!()
        )
        .is_none());
    }
}
