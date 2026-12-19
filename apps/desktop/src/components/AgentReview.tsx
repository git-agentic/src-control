import { useState } from "react";
import { TextComparison } from "./FileSurface";

type Files = Record<string, string>;
type Row = { agent: number; state?: string; error?: string; digest?: string; files?: Files };
type Report = { batch: string; agents: Row[]; originals: Files; conflicts: Record<string, number[]> };

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function digest(value: unknown): boolean {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function files(value: unknown): value is Files {
  return record(value) && Object.keys(value).length <= 4096 &&
    Object.values(value).every(text => typeof text === "string");
}

// The pipe can contain arbitrary input. Only the CLI verifies receipts.
export function parseReport(raw: string): Report {
  const report: unknown = JSON.parse(raw);
  if (!record(report) || !digest(report.batch) || !files(report.originals) ||
      !Array.isArray(report.agents) || !report.agents.length || report.agents.length > 8 ||
      !record(report.conflicts)) throw new Error();
  const { originals, agents, conflicts } = report;
  for (const [i, row] of agents.entries()) {
    if (!record(row) || row.agent !== i + 1) throw new Error();
    if (row.state === "verified") {
      if (!digest(row.digest) || row.error !== undefined || !files(row.files) ||
          Object.keys(row.files).some(path => !path || !Object.hasOwn(originals, path))) throw new Error();
    } else if (row.files !== undefined || row.digest !== undefined ||
               (row.error !== undefined && typeof row.error !== "string") ||
               (row.state !== undefined && typeof row.state !== "string") ||
               (!row.error && !row.state)) throw new Error();
  }
  for (const [path, ids] of Object.entries(conflicts)) {
    if (!Array.isArray(ids) || ids.length < 2 || ids.length > agents.length ||
      !ids.every(id => Number.isInteger(id) &&
      Object.hasOwn(agents[id - 1]?.files ?? {}, path))) throw new Error();
  }
  return report as Report;
}

export function AgentReview({ report }: { report: Report }) {
  const { agents, batch, originals, conflicts } = report;
  const [selected, select] = useState(agents.find(row => row.files) ?? agents[0]);
  const [fileIndex, setFile] = useState(0);
  const paths = Object.keys(selected.files ?? {});
  const path = paths[fileIndex];
  const conflict = path && Object.hasOwn(conflicts, path) && conflicts[path];
  return <main className="application-shell">
    <header className="titlebar">
      <div className="titlebar-brand">
        <span className="brand-dot" /> <strong>Local agent report</strong>
        <code title={batch}>{batch.slice(0, 12)}</code>
      </div>
      <span className="privacy-note">Read only · Verify and accept with the CLI</span>
    </header>
    <div className="proposal-layout">
      <nav className="reference-panel" aria-label="Agent proposals">
        <div className="panel-heading"><h2>Agents</h2><span>{agents.length}</span></div>
        <div className="reference-group">
          {agents.map(row => <button key={row.agent} className="reference-row"
            aria-pressed={selected === row} data-selected={selected === row || undefined}
            onClick={() => { select(row); setFile(0); }}>
            <span className="branch-glyph" /> Agent {row.agent}
            <small>{row.files ? Object.keys(row.files).length === 1 ? "1 file" :
              Object.keys(row.files).length + " files" : row.error ? "Error" : "Pending"}</small>
          </button>)}
        </div>
        {selected.files && <>
          <div className="panel-heading"><h2>Files</h2><span>{paths.length}</span></div>
          <div className="reference-group">
            {paths.map((name, i) => <button key={name} className="reference-row"
              aria-pressed={i === fileIndex} data-selected={i === fileIndex || undefined}
              onClick={() => setFile(i)}>
              <span className="branch-glyph" /><bdi>{name}</bdi>
              {Object.hasOwn(conflicts, name) && <small className="proposal-conflict">Conflict</small>}
            </button>)}
          </div>
        </>}
      </nav>
      <section className="detail-panel" aria-label="Selected proposal">
        {selected.digest && <div className="proposal-summary">
          <h1 className="snapshot-message">Agent {selected.agent}</h1>
          <div>Receipt digest <code>{selected.digest}</code></div>
          {conflict && <p className="proposal-conflict">Different edits from agents {conflict.join(", ")}</p>}
        </div>}
        {selected.files && path ? <>
          <div className="panel-heading"><h2>Original</h2><h2>Proposed</h2></div>
          {originals[path] === selected.files[path] ? <p className="empty-panel">No text changes</p> :
            <TextComparison split key={selected.agent + ":" + path} path={path}
              before={originals[path]} after={selected.files[path]} />}
        </> : <p className="empty-panel">{selected.error ?? (selected.files ? "No files changed" : selected.state)}</p>}
      </section>
    </div>
  </main>;
}
