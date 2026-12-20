import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { AgentWatch, parseProgress } from "./AgentWatch";

const sample = { batch: "a".repeat(64), total: 2, started: true, finished: [2] };

it("shows only observed completions and distinguishes loss of the stream from completion", () => {
  const { rerender } = render(<AgentWatch sample={sample} ended={false} />);
  expect(screen.getByRole("status")).toHaveTextContent("1 of 2 finished");
  expect(screen.getByText("Agent 1")).toHaveTextContent("In progress");
  expect(screen.getByText("Agent 2")).toHaveTextContent("Finished");
  rerender(<AgentWatch sample={sample} ended />);
  expect(screen.getByRole("alert")).toHaveTextContent("ended early");
  expect(screen.getByText("Agent 1")).toHaveTextContent("Unknown");
  expect(screen.queryByText(/--agent-review/)).toBeNull();
  const complete = parseProgress(JSON.stringify({ ...sample, finished: [1, 2] }), sample);
  rerender(<AgentWatch sample={complete} ended />);
  expect(screen.getByText(/--agent-review/)).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("rejects malformed, mixed and regressing progress samples", () => {
  for (const fields of [
    { batch: "short" }, { total: 9 }, { started: false }, { started: "true" },
    { finished: [0] }, { finished: [2, 2] }, { finished: [3] }, { finished: ["2"] },
  ]) expect(() => parseProgress(JSON.stringify({ ...sample, ...fields }))).toThrow();
  for (const fields of [
    { batch: "b".repeat(64) }, { total: 3 }, { finished: [1] },
  ]) expect(() => parseProgress(JSON.stringify({ ...sample, ...fields }), sample)).toThrow();
});
