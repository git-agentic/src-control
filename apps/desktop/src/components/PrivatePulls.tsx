import { useState } from "react";

type Verdict = "approve" | "request_changes" | null;
type Event = { role: "author" | "reviewer" | "worker"; member?: number; action: string | Record<string, Record<string, unknown>> };
type Pull = {
  id: string; revision: string; title: string; source: string; target: string;
  state: "open" | "closed" | "merged"; stale: boolean;
  check: "required" | "pending" | "passed" | "failed" | "stale" | null;
  verdict: Verdict; verdicts: Verdict[]; approvals_required: number;
  diff?: string; diff_error?: string; events: Event[];
};

const MAX_LINES = 5000;

// Reviewed text must not reorder, hide or erase itself on screen.
function visible(text: string) {
  return text.replace(/[^\P{Cc}\n\t]|[\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800\u27e8]/gu,
    char => `⟨U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}⟩`);
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validEvent(event: unknown): boolean {
  if (!record(event) || !["author", "reviewer", "worker"].includes(event.role as string) ||
      (event.member !== undefined && !(Number.isInteger(event.member) && (event.member as number) >= 0))) return false;
  const { action } = event;
  if (typeof action === "string") return ["check_started", "update", "close"].includes(action);
  if (!record(action) || Object.keys(action).length !== 1) return false;
  const [[kind, body]] = Object.entries(action);
  if (!record(body)) return false;
  switch (kind) {
    case "open": case "merge": return true;
    case "comment": return typeof body.text === "string";
    case "verdict": return body.verdict === "approve" || body.verdict === "request_changes";
    case "check": return Number.isInteger(body.exit) && typeof body.truncated === "boolean" &&
      typeof body.output_hex === "string" && /^([0-9a-f]{2})*$/.test(body.output_hex);
    default: return false;
  }
}

// The pipe can contain arbitrary input. Only the CLI verifies signatures.
export function parsePulls(raw: string): Pull[] {
  const input: unknown = JSON.parse(raw);
  const pulls = Array.isArray(input) ? input : [input];
  const verdict = (v: unknown) => v === null || v === "approve" || v === "request_changes";
  for (const pull of pulls) {
    if (!record(pull) || !/^sc-pr-[0-9a-f]{32}$/.test(String(pull.id)) ||
        !/^[0-9a-f]{64}$/.test(String(pull.revision)) ||
        ![pull.title, pull.source, pull.target].every(text => typeof text === "string") ||
        !["open", "closed", "merged"].includes(pull.state as string) || typeof pull.stale !== "boolean" ||
        !(pull.check === null || ["required", "pending", "passed", "failed", "stale"].includes(pull.check as string)) ||
        !verdict(pull.verdict) || !Array.isArray(pull.verdicts) || !pull.verdicts.every(verdict) ||
        !Number.isInteger(pull.approvals_required) || (pull.approvals_required as number) < 1 ||
        (pull.approvals_required as number) > pull.verdicts.length ||
        (typeof pull.diff === "string") === (typeof pull.diff_error === "string") ||
        !Array.isArray(pull.events) || !pull.events.length || pull.events.length > 256 ||
        !pull.events.every(validEvent)) throw new Error();
    // A parse failure must refuse the report instead of hiding a file.
    if (typeof pull.diff === "string") splitDiff(pull.diff);
  }
  return pulls as Pull[];
}

// Diff body lines always start with a marker, so these headers are unambiguous.
// The s flag matters. Without it a name containing U+2028 is not a header.
export function splitDiff(diff: string): { path: string; lines: string[] }[] {
  const files: { path: string; lines: string[] }[] = [];
  for (const line of diff.split("\n")) {
    const header = /^(old|new) [0-7]+ [0-9a-f]{12} (.+)$/s.exec(line);
    if (header && (header[1] === "old" || files.at(-1)?.path !== header[2])) {
      files.push({ path: header[2], lines: [] });
    }
    const file = files.at(-1);
    if (file) file.lines.push(line);
    else if (line) throw new Error("content before the first file");
  }
  return files;
}

function who({ role, member }: Event) {
  return role[0].toUpperCase() + role.slice(1) + (member === undefined ? "" : ` ${member + 1}`);
}

function log(hex: string) {
  const bytes = Uint8Array.from(hex.match(/../g) ?? [], pair => parseInt(pair, 16));
  return visible(new TextDecoder().decode(bytes));
}

function EventRow({ event }: { event: Event }) {
  const [kind, body] = typeof event.action === "string" ? [event.action, {}] : Object.entries(event.action)[0];
  const text = {
    open: "opened the pull", update: "selected new tips", close: "closed the pull", merge: "merged the pull",
    check_started: "started the check", comment: "commented",
    verdict: body.verdict === "approve" ? "approved" : "requested changes",
    check: body.exit === 0 ? "reported a passing check" : `reported a failing check (exit ${body.exit})`,
  }[kind];
  return <li>
    <strong>{who(event)}</strong> {text}
    {kind === "comment" && <p>{visible(body.text as string)}</p>}
    {kind === "check" && <pre aria-label="Check output">{log(body.output_hex as string) || "No output"}</pre>}
    {body.truncated === true && <p>Output continues beyond the recorded excerpt.</p>}
  </li>;
}

const checks = { required: "Check not run", pending: "Check running or interrupted", passed: "Check passed",
  failed: "Check failed", stale: "Check out of date" };

export function PrivatePulls({ pulls }: { pulls: Pull[] }) {
  const [index, setIndex] = useState(0);
  const [fileIndex, setFile] = useState(-1);
  const pull = pulls[index];
  const files = pull?.diff ? splitDiff(pull.diff) : [];
  const file = files[fileIndex];
  // Everything before the first hunk names the file and is not a change.
  const hunk = file ? file.lines.findIndex(line => line.startsWith("@@")) : -1;
  const approvals = pull?.verdicts.filter(v => v === "approve").length;
  return <main className="application-shell">
    <header className="titlebar">
      <div className="titlebar-brand"><span className="brand-dot" /> <strong>Private pulls</strong></div>
      <span className="privacy-note">Read only · Review and merge with the CLI</span>
    </header>
    {!pull ? <p className="empty-panel">No open private pulls</p> : <div className="proposal-layout">
      <nav className="reference-panel" aria-label="Private pulls">
        <div className="panel-heading"><h2>Pulls</h2><span>{pulls.length}</span></div>
        <div className="reference-group">
          {pulls.map((row, i) => <button key={row.id} className="reference-row"
            aria-pressed={i === index} data-selected={i === index || undefined}
            onClick={() => { setIndex(i); setFile(-1); }}>
            <span className="branch-glyph" /><bdi>{visible(row.title)}</bdi><small>{row.stale ? "stale" : row.state}</small>
          </button>)}
        </div>
        <div className="panel-heading"><h2>Review</h2><span>{files.length === 1 ? "1 file" : `${files.length} files`}</span></div>
        <div className="reference-group">
          <button className="reference-row" aria-pressed={!file} data-selected={!file || undefined}
            onClick={() => setFile(-1)}><span className="branch-glyph" /> Activity</button>
          {files.map(({ path }, i) => <button key={i} className="reference-row"
            aria-pressed={i === fileIndex} data-selected={i === fileIndex || undefined}
            onClick={() => setFile(i)}><span className="branch-glyph" /><bdi>{visible(path)}</bdi></button>)}
        </div>
      </nav>
      <section className="detail-panel" aria-label="Selected pull">
        <div className="proposal-summary">
          <h1 className="snapshot-message"><bdi>{visible(pull.title)}</bdi></h1>
          <div><bdi>{visible(pull.source)}</bdi> into <bdi>{visible(pull.target)}</bdi></div>
          <p>{pull.stale ? "A branch moved. The author must update this pull before review." :
            `${approvals} of ${pull.approvals_required} required ${pull.approvals_required === 1 ? "approval" : "approvals"}`}</p>
          {pull.check && <p>{checks[pull.check]}</p>}
          {pull.verdict === "request_changes" && <p className="proposal-conflict">Changes requested</p>}
          {pull.diff_error && <p className="proposal-conflict">No diff available. {visible(pull.diff_error)}</p>}
          <p>Revision <code>{pull.revision}</code></p>
        </div>
        {file ? <>
          <pre className="pull-diff" aria-label="Local diff">
            {file.lines.slice(0, MAX_LINES).map((line, i) => <span key={i}
              data-change={i < hunk ? undefined : line[0] === "+" ? "added" : line[0] === "-" ? "removed" : undefined}>{visible(line)}{"\n"}</span>)}
          </pre>
          {file.lines.length > MAX_LINES && <p role="alert" className="proposal-conflict empty-panel">
            Only the first {MAX_LINES} of {file.lines.length} lines are shown. Read the rest with <code>sc forge private_pull</code>.
          </p>}
        </> : <ol className="pull-activity" aria-label="Signed activity">
          {pull.events.map((event, i) => <EventRow key={i} event={event} />)}
        </ol>}
      </section>
    </div>}
  </main>;
}
