import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it } from "vitest";
import { parsePulls, PrivatePulls, splitDiff } from "./PrivatePulls";

const oid = "a".repeat(64);
// The CLI prints short object ids in diff headers.
const short = oid.slice(0, 12);
const hex = (text: string) => Array.from(new TextEncoder().encode(text), b => b.toString(16).padStart(2, "0")).join("");
const pull = {
  id: "sc-pr-" + "1".repeat(32), revision: "b".repeat(64), title: "Rotate keys", source: "topic", target: "release",
  source_tip: oid, target_tip: oid, integrated: null,
  state: "open", stale: false, check: "failed", verdict: null, verdicts: ["approve", null, null], approvals_required: 2,
  diff: `old 644 ${short} a.txt\nnew 644 ${short} a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-old 1 line\n+new 1 line\n` +
    `new 755 ${short} dir/b c\n--- a/dir/b c\n+++ b/dir/b c\n@@ -0,0 +1 @@\n+<script>\n`,
  events: [
    { role: "author", action: { open: { source: "topic", target: "release", title: "Rotate keys" } } },
    { role: "reviewer", member: 0, action: { verdict: { verdict: "approve" } } },
    { role: "worker", member: 1, action: "check_started" },
    { role: "worker", member: 1, action: { check: { tree: oid, archive: oid, exit: 3, truncated: true, start: 2, output_hex: hex("bad\u001b[2K\n") } } },
    { role: "reviewer", member: 2, action: { comment: { text: "Please <b>fix</b>" } } },
  ],
};
const other = { ...pull, id: "sc-pr-" + "2".repeat(32), title: "Second", stale: true, check: "stale",
  verdicts: [null], approvals_required: 1, diff: undefined, diff_error: "conflicting changes" };

it("shows approvals, checks, logs, discussion and each file", async () => {
  const user = userEvent.setup();
  render(<PrivatePulls pulls={parsePulls(JSON.stringify([pull, other]))} />);
  expect(screen.getByText("1 of 2 required approvals")).toBeVisible();
  expect(screen.getByText("Check failed")).toBeVisible();
  expect(screen.getByText("Please <b>fix</b>")).toBeVisible();
  expect(screen.getByText("Reviewer 3")).toBeVisible();
  expect(screen.getAllByText("Worker 2")).toHaveLength(2);
  expect(screen.getByLabelText("Check output")).toHaveTextContent("bad⟨U+001B⟩[2K");
  await user.click(screen.getByRole("button", { name: "dir/b c" }));
  expect(screen.getByLabelText("Local diff")).toHaveTextContent("+<script>");
  expect(screen.getByLabelText("Local diff")).not.toHaveTextContent("+new 1 line");
  expect(screen.getByText("+++ b/dir/b c")).not.toHaveAttribute("data-change");
  expect(screen.getByText("+<script>")).toHaveAttribute("data-change", "added");
  await user.click(screen.getByRole("button", { name: /Second/ }));
  expect(screen.queryByLabelText("Local diff")).toBeNull();
  expect(screen.getByText(/conflicting changes/)).toBeVisible();
  expect(screen.getByText(/A branch moved/)).toBeVisible();
});

it("keeps changed lines that look like headers inside their file", () => {
  const files = splitDiff(pull.diff);
  expect(files.map(file => file.path)).toEqual(["a.txt", "dir/b c"]);
  expect(files[0].lines).toContain("+new 1 line");
});

it("lists a file whose name holds a line separator and shows hidden characters", async () => {
  const diff = `new 644 ${short} a\u2028b\n+if (ok\u202e) {\u200b\u3164\ufe00\u{e0100}\u034f\u2800\n`;
  expect(splitDiff(diff).map(file => file.path)).toEqual(["a\u2028b"]);
  render(<PrivatePulls pulls={parsePulls(JSON.stringify({ ...pull, title: "fix\u202egnp ⟨U+202E⟩", diff }))} />);
  expect(screen.getByRole("heading", { name: "fix⟨U+202E⟩gnp ⟨U+27E8⟩U+202E⟩" })).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "a⟨U+2028⟩b" }));
  expect(screen.getByLabelText("Local diff")).toHaveTextContent("+if (ok⟨U+202E⟩) {⟨U+200B⟩⟨U+3164⟩⟨U+FE00⟩⟨U+E0100⟩⟨U+034F⟩⟨U+2800⟩");
});

it("says when a long diff is cut", async () => {
  const diff = `new 644 ${short} big\n` + "+x\n".repeat(6000);
  render(<PrivatePulls pulls={parsePulls(JSON.stringify({ ...pull, diff }))} />);
  await userEvent.click(screen.getByRole("button", { name: "big" }));
  expect(screen.getByRole("alert")).toHaveTextContent("first 5000 of 6002 lines");
});

it("accepts an empty report and refuses malformed ones", () => {
  render(<PrivatePulls pulls={parsePulls("[]")} />);
  expect(screen.getByText("No open private pulls")).toBeVisible();
  for (const fields of [
    { id: "topic" }, { revision: "short" }, { state: "done" }, { stale: null }, { check: "green" },
    { verdict: "approved" }, { approvals_required: 0 }, { approvals_required: 4 }, { diff: undefined }, { diff: "+hidden\n" + pull.diff }, { events: [] },
    { events: [{ role: "admin", action: "close" }] }, { events: [{ role: "author", action: { merged: {} } }] },
    { events: [{ role: "worker", action: { check: { exit: 0, truncated: false, output_hex: "0" } } }] },
  ]) {
    expect(() => parsePulls(JSON.stringify({ ...pull, ...fields })), JSON.stringify(fields)).toThrow();
  }
});
