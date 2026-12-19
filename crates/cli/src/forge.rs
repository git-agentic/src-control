//! CLI and MCP share a fixed set of operations on one operator-selected repository.
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};

fn request(path: &str, body: Option<Value>) -> Result<Value> {
    let repo =
        std::env::var("SC_FORGE_REPO").context("set SC_FORGE_REPO to https://host/owner/repo")?;
    let token = std::env::var("SC_FORGE_TOKEN").context("set SC_FORGE_TOKEN")?;
    ensure!(
        token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid forge token"
    );
    let (origin, project) = repo
        .split_once("://")
        .and_then(|(scheme, rest)| {
            let (host, project) = rest.split_once('/')?;
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            {
                return None;
            }
            Some((format!("{scheme}://{host}"), project))
        })
        .context("expected forge repository URL")?;
    let local = origin
        .strip_prefix("http://127.0.0.1:")
        .is_some_and(|p| p.parse::<u16>().is_ok());
    ensure!(
        local || origin.starts_with("https://"),
        "HTTPS required except on 127.0.0.1:PORT"
    );
    ensure!(
        project.split('/').count() == 2
            && project.split('/').all(|s| !matches!(s, "" | "." | "..")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))),
        "expected owner/repo"
    );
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
        .arg(format!("{origin}/api/v1/repos/{project}/{path}"))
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

fn tools(write: bool) -> Vec<Value> {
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

fn call(name: &str, args: &Value, write: bool) -> Result<Value> {
    let tool = tools(write)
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
        "private_tip" => Ok(json!({"tip":private_tip().context("cannot open local private tip")?})),
        "private_review" => {
            ensure!(
                args["tip"] == private_tip().context("cannot open local private tip")?,
                "reviewed tip differs from local private branch"
            );
            request("sc/reviews", Some(args.clone()))
        }
        _ => bail!("unknown tool"),
    }
}

pub fn run(name: &str, args: &str) -> Result<()> {
    let result = if name == "list" {
        json!(tools(true))
    } else {
        call(name, &serde_json::from_str(args)?, true)?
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

pub fn mcp(write: bool) -> Result<()> {
    serve(&tools(write), &|name, args, _| call(name, args, write))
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
            let error = call(name, &args, true).unwrap_err().to_string();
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
