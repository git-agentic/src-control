type Progress = { batch: string; total: number; started: boolean; finished: number[] };

// Each line is a complete sample for one batch, never an incremental receipt.
export function parseProgress(raw: string, previous?: Progress): Progress {
  const sample: Progress = JSON.parse(raw);
  const { batch, total, started, finished } = sample;
  if (typeof batch !== "string" || !/^[0-9a-f]{64}$/.test(batch) ||
      !Number.isInteger(total) || total < 1 || total > 8 ||
      typeof started !== "boolean" || !Array.isArray(finished) ||
      (!started && finished.length) || finished.length > total ||
      finished.some((slot, i) => !Number.isInteger(slot) || slot < 1 || slot > total ||
        (i > 0 && slot <= finished[i - 1])) ||
      (previous && (previous.batch !== batch || previous.total !== total ||
        (previous.started && !started) || previous.finished.some(slot => !finished.includes(slot))))) {
    throw new Error();
  }
  return sample;
}

export function AgentWatch({ sample, ended }: { sample?: Progress; ended: boolean }) {
  const complete = sample && sample.finished.length === sample.total;
  return <main className="application-shell">
    <header className="titlebar">
      <div className="titlebar-brand">
        <span className="brand-dot" /> <strong>Agent progress</strong>
        {sample && <code title={sample.batch}>{sample.batch.slice(0, 12)}</code>}
      </div>
      <span className="privacy-note">Read only · Local runner</span>
    </header>
    <section className="agent-watch">
      <div>
        <h1 role="status">{sample ? `${sample.finished.length} of ${sample.total} finished` : "Waiting for progress…"}</h1>
        {ended && !complete && <p role="alert">The stream ended early. Run <code>sc watch --plan "$PLAN"</code> again to check progress.</p>}
        {sample && <>
          <ol aria-label="Agent progress">
            {Array.from({ length: sample.total }, (_, i) => {
              const done = sample.finished.includes(i + 1);
              return <li key={i} data-finished={done}>
                Agent {i + 1}
                <strong>{done ? "Finished" : ended ? "Unknown" : sample.started ? "In progress" : "Waiting"}</strong>
              </li>;
            })}
          </ol>
          {complete ? <>
            <h2>Review proposals</h2>
            <p>Wait for the runner to exit. A finished job may have failed. Check the results and verify receipt digests with the CLI before accepting.</p>
            <pre>sc agent --plan "$PLAN" review --compare | scl-desktop --agent-review</pre>
          </> : !ended && <p>{sample.started
            ? "Progress comes from local completion markers. Closing this window leaves the jobs running."
            : "Start the run in another terminal. This window updates as agents finish."}</p>}
        </>}
      </div>
    </section>
  </main>;
}
