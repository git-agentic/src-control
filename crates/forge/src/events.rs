//! Repository-scoped replay. Notifications are hints, SQLite is authoritative.
use crate::http::{error, Resp};
use crate::routes::Ctx;
use serde_json::json;

pub fn list(ctx: &mut Ctx) -> Resp {
    let a = match crate::repo_api::acc(ctx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let repo = a.repo.id;
    let Some(after) = ctx
        .req
        .param("after")
        .unwrap_or("0")
        .parse::<i64>()
        .ok()
        .filter(|v| *v >= 0)
    else {
        return error(&ctx.app.base, 400, "invalid cursor");
    };
    let result = (|| -> rusqlite::Result<_> {
        let mut stmt = ctx.conn.prepare(
            "SELECT seq,kind,number,tip,state,actor,context FROM repo_events
             WHERE repo_id=? AND seq>? ORDER BY seq LIMIT 100",
        )?;
        let rows = stmt.query_map((repo, after), |r| {
            Ok(json!({
                "id":r.get::<_,i64>(0)?, "kind":r.get::<_,String>(1)?,
                "number":r.get::<_,Option<i64>>(2)?, "tip":r.get::<_,String>(3)?,
                "state":r.get::<_,String>(4)?, "actor":r.get::<_,Option<i64>>(5)?,
                "context":r.get::<_,Option<String>>(6)?
            }))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    })();
    let items = match result {
        Ok(v) => v,
        Err(e) => return ctx.app.internal(&e),
    };
    if items
        .first()
        .is_some_and(|v| after != 0 && v["id"] != after + 1)
    {
        return error(&ctx.app.base, 410, "event cursor expired");
    }
    let empty = items.is_empty();
    let mut response =
        Resp::json(200, &serde_json::Value::Array(items)).with("cache-control", "no-store".into());
    if empty && ctx.req.param("wait") == Some("1") {
        response.wait_repo = Some(repo);
    }
    response
}

pub fn review(ctx: &mut Ctx) -> Resp {
    let a = match crate::repo_api::acc(ctx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let body = match crate::api::body(ctx) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let tip = body["tip"].as_str().unwrap_or_default();
    let state = body["state"].as_str().unwrap_or_default();
    if tip.len() != 64
        || !crate::gitobj::is_hex(tip)
        || !matches!(state, "approve" | "request_changes")
    {
        return error(
            &ctx.app.base,
            422,
            "expected sealed manifest id and verdict",
        );
    }
    let actor = ctx.who.user.id;
    match ctx.conn.execute(
        "INSERT INTO repo_events SELECT ?1, coalesce(max(seq),0)+1,
        'private_review', NULL, ?2, ?3, ?4, NULL FROM repo_events WHERE repo_id=?1",
        (a.repo.id, tip.to_ascii_lowercase(), state, actor),
    ) {
        Ok(_) => Resp::json(
            201,
            &json!({"tip":tip.to_ascii_lowercase(),"state":state,"actor":actor}),
        ),
        Err(e) => ctx.app.internal(&e),
    }
}
