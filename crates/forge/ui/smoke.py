"""Run with sc-forge on PATH and Python Playwright with Chromium installed."""
import argparse
import base64
from pathlib import Path
import secrets
import sys
import tempfile

from playwright.sync_api import expect, sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import recovery as fixture


parser = argparse.ArgumentParser(description=__doc__)
if not __debug__:
    parser.error("run without -O to enable verification")
parser.add_argument("screenshots", type=Path)
shots = parser.parse_args().screenshots
shots.mkdir(parents=True, exist_ok=True)
repo = "/api/v1/repos/alice/atlas"
title = "Document the release process"


def seed(port):
    def post(path, **body):
        return fixture.api(port, repo + path, "POST", body)

    fixture.api(port, "/api/v1/user/repos", "POST", dict(name="empty", private=True, auto_init=False, default_branch="main"))
    fixture.api(port, "/api/v1/user/repos", "POST",
                dict(name="atlas", private=True, auto_init=True, default_branch="main"))
    fixture.api(port, repo + "/collaborators/bob", "PUT", dict(permission="write"))
    post("/contents/notes.md", message="Add notes",
         content=base64.b64encode(b"Release notes for Atlas\n").decode())
    post("/contents/other.md", new_branch="other", message="Other target",
         content=base64.b64encode(b"Another target\n").decode())
    post("/contents/guide.md", new_branch="docs/release", message=title,
         content=base64.b64encode(b"Verify the signed provenance.\n").decode())
    pr = post("/pulls", title=title, head="docs/release", base="main",
              body="Add the verification step before publishing.")
    post("/pulls/1/reviews", event="COMMENT", body="Check the package digest too.")
    post("/issues/1/comments", body="<strong>Release checklist</strong>")
    status = repo + "/statuses/" + pr["head"]["sha"]
    fixture.api(port, status, "POST", dict(context="linux/build", state="pending"))
    return status


def browse(page, port, status, reader, writer, denied):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    origin = f"http://127.0.0.1:{port}"
    pull = origin + repo + "/pulls/1"
    stale = {"Authorization": "token " + writer, "X-SC-Head": "0" * 40}
    assert page.request.get(pull + ".diff", headers=stale).status == 409
    assert page.request.post(pull + "/reviews", headers=stale,
                             data={"event": "COMMENT", "body": "stale"}).status == 409
    assert len(fixture.api(port, repo + "/pulls/1/reviews")) == 1
    page.goto(origin)
    field = page.get_by_label("Access token")

    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    def login(token):
        field.fill(token)
        button("Sign in").click()

    def open_pull():
        button("Pull requests").click()
        button(title).click()

    page.screenshot(path=shots / "signin.png")
    login(reader)
    atlas = button("alice/atlas")
    expect(atlas).to_be_visible()
    page.screenshot(path=shots / "dashboard.png")
    button("alice/empty").click()
    button("History").click()
    expect(page.get_by_text("No commits yet.")).to_be_visible()
    fixture.api(port, "/api/v1/repos/alice/empty/contents/first.md", "POST",
                dict(message="First commit", content=base64.b64encode(b"First\n").decode()))
    button("Files").click()
    expect(button("first.md")).to_be_visible()
    button("Branches").click()
    button("main").click()
    expect(button("first.md")).to_be_visible()
    fixture.api(port, "/api/v1/repos/alice/empty/contents/second.md", "POST",
                dict(new_branch="trunk", message="Change default", content=base64.b64encode(b"Second\n").decode()))
    fixture.api(port, "/api/v1/repos/alice/empty", "PATCH", dict(default_branch="trunk"))
    button("Files").click()
    expect(button("second.md")).to_be_visible()
    button("History").click()
    expect(button("Change default")).to_be_visible()
    button("Repositories").click()
    atlas.click()
    button("Branches").click()
    button("docs/release").click()
    expect(button("guide.md")).to_be_visible()
    button("History").click()
    expect(button("Add notes")).to_be_visible()
    button("Files").click()
    button("notes.md").click()
    expect(page.get_by_text("Release notes for Atlas")).to_be_visible()
    open_pull()
    expect(page.get_by_text("Verify the signed provenance.")).to_be_visible()
    expect(page.get_by_text("Check the package digest too.")).to_be_visible()
    expect(page.get_by_text("<strong>Release checklist</strong>")).to_be_visible()
    expect(button("Merge")).to_have_count(0)
    expect(button("Approve")).to_have_count(0)
    fixture.api(port, status, "POST", dict(context="linux/build", state="success"))
    expect(page.get_by_role("complementary")).to_contain_text("success", ignore_case=True, timeout=25000)
    expect(page.get_by_text("success", exact=True)).to_be_visible()
    page.screenshot(path=shots / "pull.png", full_page=True)
    page.set_viewport_size(dict(width=390, height=844))
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.screenshot(path=shots / "mobile.png", full_page=True)
    button("Sign out").click()
    expect(field).to_have_value("")
    login(denied)
    expect(page.get_by_role("alert")).to_contain_text("403")
    expect(atlas).to_have_count(0)
    login(writer)
    atlas.click()
    open_pull()
    page.get_by_label("Comment", exact=True).fill("Ready to publish.")
    button("Post comment").click()
    expect(page.get_by_text("Ready to publish.", exact=True)).to_be_visible()
    with page.expect_response(pull + "/reviews") as review:
        button("Approve").click()
    assert review.value.ok
    expect(page.get_by_text("APPROVED", exact=True)).to_be_visible()
    fixture.api(port, repo + "/pulls/1", "PATCH", dict(base="other"))
    assert page.request.post(pull + "/reviews", headers={"Authorization": "token " + writer,
                             "X-SC-Base": "main"}, data={"event": "APPROVE"}).status == 409
    page.once("dialog", lambda dialog: dialog.accept())
    with page.expect_response(pull + "/merge") as changed:
        button("Merge").click()
    assert changed.value.status == 409
    assert not fixture.api(port, repo + "/pulls/1")["merged"]
    fixture.api(port, repo + "/pulls/1", "PATCH", dict(base="main"))
    button("Refresh").click()
    page.once("dialog", lambda dialog: dialog.accept())
    with page.expect_response(pull + "/merge") as merge:
        button("Merge").click()
    assert merge.value.request.post_data_json["head_commit_id"] == status.rsplit("/", 1)[1]
    assert merge.value.ok and fixture.api(port, repo + "/pulls/1")["merged"]
    expect(page.get_by_text("Merged", exact=True)).to_be_visible()
    expect(button("Merge")).to_have_count(0)
    page.get_by_label("Comment", exact=True).fill("Published.")
    button("Post comment").click()
    expect(page.get_by_text("Published.", exact=True)).to_be_visible()
    assert not errors, errors


with tempfile.TemporaryDirectory() as tmp:
    data = Path(tmp) / "data"
    for login in ("alice", "bob"):
        fixture.run("sc-forge", "admin", "user", "create", "--data-dir", data,
                    "--username", login, "--password-stdin", "--email", login + "@example.invalid",
                    "--must-change-password=false", input=secrets.token_hex(24) + "\n")

    def token(name, scopes, login="alice"):
        return fixture.run("sc-forge", "admin", "user", "generate-access-token",
                           "--data-dir", data, "--username", login,
                           "--token-name", name, "--scopes", scopes, "--raw")

    fixture.token = token("seed", "all")
    reader = token("reader", "read:repository,read:issue")
    writer = token("writer", "write:repository,write:issue", "bob")
    denied = token("denied", "read:organization")
    with fixture.serve("sc-forge", data) as port, sync_playwright() as playwright:
        status = seed(port)
        browser = playwright.chromium.launch()
        try:
            browse(browser.new_page(), port, status, reader, writer, denied)
        finally:
            browser.close()
assert not Path(tmp).exists()
print("PASS private repository, history, diff, approval, stale heads, live status, sign-out, scopes, comment and merge")
