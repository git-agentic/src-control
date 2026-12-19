import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { AgentReview, parseReport } from "./AgentReview";

vi.mock("@pierre/diffs/react", () => ({
  MultiFileDiff: ({ oldFile, newFile, options }: {
    oldFile: { contents: string }; newFile: { contents: string }; options: { diffStyle: string };
  }) => <p>{options.diffStyle} {oldFile.contents} → {newFile.contents}</p>,
}));

const report = {
  batch: "a".repeat(64),
  originals: { counter: "0", notes: "draft" },
  conflicts: { counter: [1, 2] },
  agents: [
    { agent: 1, state: "verified", digest: "b".repeat(64), files: { counter: "1", notes: "<script>" } },
    { agent: 2, state: "verified", digest: "c".repeat(64), files: { counter: "2" } },
    { agent: 3, error: "command failed" },
    { agent: 4, state: "awaiting seal" },
  ],
};

it("switches files and agents without retaining the previous diff or digest", async () => {
  const user = userEvent.setup();
  render(<AgentReview report={parseReport(JSON.stringify(report))} />);
  expect(screen.getByText("split 0 → 1")).toBeVisible();
  expect(screen.getByText("Different edits from agents 1, 2")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "notes" }));
  expect(screen.getByText("split draft → <script>")).toBeVisible();
  expect(screen.queryByText(/Different edits/)).toBeNull();
  await user.click(screen.getByRole("button", { name: /Agent 2/ }));
  expect(screen.getByText("split 0 → 2")).toBeVisible();
  expect(screen.getByText("c".repeat(64))).toBeVisible();
  await user.click(screen.getByRole("button", { name: /Agent 3/ }));
  expect(screen.getByText("command failed")).toBeVisible();
  expect(screen.queryByText(/split/)).toBeNull();
  expect(screen.queryByText(/Receipt digest/)).toBeNull();
  await user.click(screen.getByRole("button", { name: /Agent 4/ }));
  expect(screen.getByText("awaiting seal")).toBeVisible();
});

it("refuses malformed reports and missing originals", () => {
  expect(() => parseReport("not JSON")).toThrow();
  for (const fields of [
    { originals: {} }, { batch: "short" }, { conflicts: { counter: [1, 3] } },
    { agents: [{ ...report.agents[0], digest: "short" }] },
    { agents: [{ agent: 1, error: "failed", files: {} }] },
  ]) {
    expect(() => parseReport(JSON.stringify({ ...report, ...fields }))).toThrow();
  }
});
