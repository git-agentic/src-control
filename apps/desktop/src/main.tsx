import { StrictMode } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { AgentReview, parseReport } from "./components/AgentReview";
import { parsePulls, PrivatePulls } from "./components/PrivatePulls";
import { AgentWatch, parseProgress } from "./components/AgentWatch";
import "./styles/app.css";

const root = createRoot(document.getElementById("root")!);

type Input = { kind: "browser" | "watch" | "end" } | { kind: "review" | "pulls" | "progress"; data: string };

// Keep the one-shot input reader outside React's development remount cycle.
async function openDesktop() {
  const input = await invoke<Input>("agent_input");
  if (input.kind === "browser") return root.render(<StrictMode><App /></StrictMode>);
  if (input.kind === "review") return root.render(<AgentReview report={parseReport(input.data)} />);
  if (input.kind === "pulls") return root.render(<PrivatePulls pulls={parsePulls(input.data)} />);
  if (input.kind !== "watch") throw new Error();
  let sample;
  root.render(<AgentWatch ended={false} />);
  try {
    for (;;) {
      const next = await invoke<Input>("agent_input");
      if (next.kind === "end" && sample) return root.render(<AgentWatch sample={sample} ended />);
      if (next.kind !== "progress") throw new Error();
      sample = parseProgress(next.data, sample);
      root.render(<AgentWatch sample={sample} ended={false} />);
    }
  } catch {
    root.render(<main role="alert" className="empty-panel">
      Invalid progress stream. Pipe <code>sc watch --plan "$PLAN"</code> into the installed app with <code>--agent-watch</code>.
    </main>);
  }
}

if (import.meta.env.DEV && new URLSearchParams(location.search).has("demo")) {
  void import("./test/DemoApp").then(({ renderDemo }) => renderDemo(root));
} else if (isTauri()) {
  void openDesktop().catch(() => {
    root.render(<main role="alert" className="empty-panel">
      Could not open this report. Pipe <code>sc agent --plan PLAN review --compare</code> into
      {" "}<code>scl-desktop --agent-review</code>, or <code>sc forge private_report</code> into
      {" "}<code>scl-desktop --private-pulls</code>. The limit is 16 MiB.
    </main>);
  });
} else {
  root.render(<StrictMode><App /></StrictMode>);
}
