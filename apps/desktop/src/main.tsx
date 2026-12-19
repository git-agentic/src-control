import { StrictMode } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { AgentReview, parseReport } from "./components/AgentReview";
import "./styles/app.css";

const root = createRoot(document.getElementById("root")!);

if (import.meta.env.DEV && new URLSearchParams(location.search).has("demo")) {
  void import("./test/DemoApp").then(({ renderDemo }) => renderDemo(root));
} else if (isTauri()) {
  void invoke<string | null>("agent_review").then((raw) => {
    root.render(<StrictMode>
      {raw === null ? <App /> : <AgentReview report={parseReport(raw)} />}
    </StrictMode>);
  }).catch(() => {
    root.render(<main role="alert" className="empty-panel">
      Could not open this report. Pipe valid UTF-8 output from <code>sc agent --plan PLAN review --compare</code>
      {" "}into the installed desktop app. The limit is 16 MiB.
    </main>);
  });
} else {
  root.render(<StrictMode><App /></StrictMode>);
}
