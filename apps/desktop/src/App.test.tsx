import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { DesktopApi } from "./api";
import { App } from "./App";
import type { FileChangeView, FileView, HistoryView, RepositoryOverview, SnapshotDetails, SnapshotNode } from "./model";

const overview: RepositoryOverview = {
  root: "/work/src-control",
  name: "src-control",
  currentBranch: "main",
  references: [
    {
      id: "local:main",
      name: "main",
      kind: "local",
      current: true,
      tip: "a".repeat(64),
      access: "public",
    },
  ],
};

const snapshot: SnapshotNode = {
  id: "a".repeat(64),
  author: "Ada <ada@example.com>",
  timestamp: 1_700_000_000,
  message: "Protect release credentials",
  parents: ["b".repeat(64)],
  isMerge: false,
  signature: { status: "trusted", signer: "ada" },
  transcriptCount: 1,
  secretCount: 2,
  labels: ["main"],
};

const details: SnapshotDetails = {
  snapshot,
  tree: [
    { path: "one", name: "one", mode: 0o644, contentState: "public_available" },
    { path: "two", name: "two", mode: 0o644, contentState: "public_available" },
    {
      path: "config/release.env",
      name: "release.env",
      mode: 0o644,
      contentState: "protected_locked",
    },
  ],
  comparison: {
    snapshotId: snapshot.id,
    parentId: snapshot.parents[0],
    changes: [
      {
        path: "config/release.env",
        kind: "protected",
        after: { state: "protected_locked" },
      },
    ],
  },
};

function api(overrides: Partial<DesktopApi> = {}): DesktopApi {
  return {
    chooseRepository: vi.fn().mockResolvedValue(overview),
    selectReference: vi.fn().mockResolvedValue({
      reference: overview.references[0],
      snapshots: [],
    }),
    snapshotDetails: vi.fn().mockResolvedValue(details),
    readFile: vi.fn(),
    compareFirstParent: vi.fn().mockResolvedValue({
      path: "config/release.env",
      kind: "protected",
      after: { state: "protected_locked" },
    }),
    ...overrides,
  };
}

describe("desktop repository flow", () => {
  it("starts in a focused empty state and opens the selected native repository", async () => {
    const desktop = api();
    const user = userEvent.setup();
    render(<App api={desktop} />);

    const open = screen.getByRole("button", { name: /open repository/i });
    expect(open).toHaveFocus();
    expect(screen.getByText(/native snapshot model/i)).toBeInTheDocument();

    await user.click(open);

    expect(await screen.findByText("src-control")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /main/i })).toHaveAttribute(
      "aria-current",
      "true",
    );
    expect(desktop.selectReference).toHaveBeenCalledWith("local:main");
  });

  it("renders a corrupt-repository error without discarding the open action", async () => {
    const desktop = api({
      chooseRepository: vi.fn().mockRejectedValue({
        kind: "corrupt_repository",
        message: "object failed verification",
      }),
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);

    await user.click(screen.getByRole("button", { name: /open repository/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not read this repository/i,
    );
    expect(
      screen.getByRole("button", { name: /choose another repository/i }),
    ).toBeInTheDocument();
  });

  it("makes provenance central and renders a protected comparison as locked", async () => {
    const desktop = api({
      selectReference: vi.fn().mockResolvedValue({
        reference: overview.references[0],
        snapshots: [snapshot],
      }),
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);
    await user.click(screen.getByRole("button", { name: /open repository/i }));

    expect(
      await screen.findByRole("option", { name: /protect release credentials/i }),
    ).toHaveAttribute("aria-selected", "true");
    expect(await screen.findByText("Ada <ada@example.com>")).toBeInTheDocument();
    expect(screen.getByText(/trusted · ada/i)).toBeInTheDocument();
    expect(screen.getByText(/1 transcript/i)).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: /changes/i }));
    await user.click(screen.getByRole("button", { name: /config\/release.env/i }));
    expect(screen.getByText(/protected change/i)).toBeInTheDocument();
    expect(screen.getByText(/ciphertext is never rendered/i)).toBeInTheDocument();
  });

  it("keeps one history tab stop and moves focus with selection", async () => {
    const second = { ...snapshot, id: "c".repeat(64), message: "Earlier snapshot" };
    const pending = deferred<SnapshotDetails>();
    const desktop = api({
      selectReference: vi.fn().mockResolvedValue({
        reference: overview.references[0],
        snapshots: [snapshot, second],
      }),
      snapshotDetails: async (id) => id === second.id ? pending.promise : details,
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);
    await user.click(screen.getByRole("button", { name: /open repository/i }));

    const current = await screen.findByRole("option", {
      name: /protect release credentials/i,
    });
    current.focus();
    await user.keyboard("{ArrowDown}");

    const earlier = screen.getByRole("option", { name: /earlier snapshot/i });
    expect(earlier).toHaveFocus();
    expect(earlier).toHaveAttribute("aria-selected", "true");
    expect(earlier.tabIndex).toBe(0);
    expect(current.tabIndex).toBe(-1);
    await act(async () => pending.reject(new Error("details unavailable")));
    expect(earlier).toHaveFocus();
    expect(earlier).toHaveAttribute("aria-selected", "true");
    expect(earlier.tabIndex).toBe(0);
    await user.keyboard("{ArrowUp}");
    expect(current).toHaveFocus();
    await user.keyboard("{End}");
    expect(earlier).toHaveFocus();
    await user.keyboard("{Home}");
    expect(current).toHaveFocus();
    await user.tab();
    expect(screen.getByRole("tab", { name: "details" })).toHaveFocus();
    await user.tab({ shift: true });
    expect(current).toHaveFocus();
  });

  it("draws DAG edges only between the snapshot's actual parents", async () => {
    const parent = { ...snapshot, id: "b".repeat(64), message: "First parent", parents: [] };
    const mergeParent = { ...snapshot, id: "c".repeat(64), message: "Merge parent", parents: [parent.id, "missing"] };
    const merge = { ...snapshot, parents: [parent.id, mergeParent.id], isMerge: true };
    const unrelated = Array.from({ length: 199 }, (_, i) => ({
      ...parent, id: String(i).padStart(64, "0"), message: "Unrelated",
    }));
    const desktop = api({
      selectReference: vi.fn().mockResolvedValue({
        reference: overview.references[0],
        snapshots: [merge, parent, ...unrelated, mergeParent],
      }),
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);

    await user.click(screen.getByRole("button", { name: /open repository/i }));
    await screen.findByRole("option", { name: /first parent/i });

    const edges = Array.from(document.querySelectorAll<SVGPathElement>("path[data-parent]"));
    expect(edges.map((edge) => [edge.dataset.child, edge.dataset.parent, edge.ownerSVGElement?.style.gridRow])).toEqual([
      [merge.id, parent.id, "1 / 2"],
      [merge.id, mergeParent.id, "1 / 202"],
      [mergeParent.id, parent.id, "2 / 202"],
    ]);
    expect(edges[0]).toHaveAttribute("d", "M16 0 V100");
    expect(edges[2]).toHaveAttribute("d", "M16 0 H29 V100 H16");
  });

  it("shows an explicit empty history instead of a permanent loading skeleton", async () => {
    const desktop = api();
    const user = userEvent.setup();
    render(<App api={desktop} />);

    await user.click(screen.getByRole("button", { name: /open repository/i }));

    expect(await screen.findByText(/no snapshots on this branch yet/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/loading snapshot history/i)).not.toBeInTheDocument();
  });

  it("renders corrupt timestamps safely", async () => {
    const invalid = { ...snapshot, timestamp: Number.MAX_SAFE_INTEGER };
    const desktop = api({
      selectReference: vi.fn().mockResolvedValue({
        reference: overview.references[0],
        snapshots: [invalid],
      }),
      snapshotDetails: vi.fn().mockResolvedValue({ ...details, snapshot: invalid }),
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);

    await user.click(screen.getByRole("button", { name: /open repository/i }));

    expect(await screen.findAllByText(/invalid timestamp/i)).not.toHaveLength(0);
  });

  it("ignores a stale comparison response after a newer file is selected", async () => {
    let resolveOld!: (value: Awaited<ReturnType<DesktopApi["compareFirstParent"]>>) => void;
    const oldResponse = new Promise<Awaited<ReturnType<DesktopApi["compareFirstParent"]>>>((resolve) => { resolveOld = resolve; });
    const twoChanges: SnapshotDetails = {
      ...details,
      comparison: {
        ...details.comparison,
        changes: [
          { path: "config/old.env", kind: "protected" },
          { path: "src/new.ts", kind: "modified" },
        ],
      },
    };
    const desktop = api({
      selectReference: vi.fn().mockResolvedValue({ reference: overview.references[0], snapshots: [snapshot] }),
      snapshotDetails: vi.fn().mockResolvedValue(twoChanges),
      compareFirstParent: vi.fn().mockImplementation((_snapshotId: string, path: string) => path === "config/old.env"
        ? oldResponse
        : Promise.resolve({ path, kind: "modified", before: text("old content"), after: text("new content") })),
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);
    await user.click(screen.getByRole("button", { name: /open repository/i }));
    await user.click(await screen.findByRole("tab", { name: /changes/i }));
    await user.click(screen.getByRole("button", { name: /config\/old.env/i }));
    await user.click(screen.getByRole("button", { name: /src\/new.ts/i }));
    expect(screen.getByTestId("diff")).toHaveTextContent("old content→new content");
    await act(async () => resolveOld({ path: "config/old.env", kind: "protected", after: { state: "protected_locked" } }));
    expect(screen.getByTestId("diff")).toHaveTextContent("old content→new content");
    expect(screen.getByRole("button", { name: /src\/new.ts/i })).toHaveAttribute("data-selected");
    expect(screen.queryByText(/protected change/i)).not.toBeInTheDocument();
  });

  it("keeps an unauthorized private branch opaque", async () => {
    const privateReference = {
      id: "local:embargo",
      name: "embargo",
      kind: "local" as const,
      current: true,
      tip: "d".repeat(64),
      access: "private_opaque" as const,
      opaque: {
        sealedObjectCount: 12,
        recipientCount: 2,
        publicForkPoint: "e".repeat(64),
      },
    };
    const privateOverview = {
      ...overview,
      currentBranch: "embargo",
      references: [privateReference],
    };
    const desktop = api({
      chooseRepository: vi.fn().mockResolvedValue(privateOverview),
      selectReference: vi.fn().mockResolvedValue({
        reference: privateReference,
        snapshots: [],
      }),
    });
    const user = userEvent.setup();
    render(<App api={desktop} />);

    await user.click(screen.getByRole("button", { name: /open repository/i }));

    expect(await screen.findByText("Private branch")).toBeInTheDocument();
    expect(screen.getByText(/12 sealed objects · 2 recipients/i)).toBeInTheDocument();
    expect(screen.getByText(/opaque by design/i)).toBeInTheDocument();
    expect(desktop.snapshotDetails).not.toHaveBeenCalled();
  });
});

vi.mock("@pierre/trees/react", () => ({
  useFileTree: (options: unknown) => ({ model: options }),
  FileTree: ({ model }: { model: { onSelectionChange(paths: string[]): void } }) =>
    ["one", "two", "config/", "clear"].map(path =>
      <button key={path} onClick={() => model.onSelectionChange(path === "clear" ? [] : [path])}>{path}</button>),
}));

vi.mock("@pierre/diffs/react", () => ({
  File: ({ file }: { file: { contents: string } }) => <pre>{file.contents}</pre>,
  MultiFileDiff: ({ oldFile, newFile }: Record<string, { contents: string }>) =>
    <pre data-testid="diff">{oldFile.contents}→{newFile.contents}</pre>,
}));

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

const parent = { ...snapshot, id: snapshot.parents[0], message: "Earlier snapshot", parents: [] };
const text = (value: string) => ({ state: "text" as const, text: value, size: value.length });
const click = (user: ReturnType<typeof userEvent.setup>, name: string) =>
  user.click(screen.getByRole("button", { name }));
const tab = (user: ReturnType<typeof userEvent.setup>, name: string) =>
  user.click(screen.getByRole("tab", { name }));

async function browse(overrides: Partial<DesktopApi>) {
  const user = userEvent.setup();
  const desktop = api({
    selectReference: vi.fn().mockResolvedValue({ reference: overview.references[0], snapshots: [snapshot, parent] }),
    ...overrides,
  });
  render(<App api={desktop} />);
  await click(user, "Open Repository");
  await screen.findByRole("tab", { name: "files" });
  return user;
}

describe("selection lifetime", () => {
  it("restores keyboard focus after a cancelled picker", async () => {
    const picker = deferred<null>();
    const chooseRepository = vi.fn().mockReturnValueOnce(picker.promise).mockResolvedValue(overview);
    const user = userEvent.setup();
    render(<App api={api({ chooseRepository })} />);
    const open = screen.getByRole("button");
    await user.keyboard("{Enter}");
    open.blur();
    await act(async () => picker.resolve(null));
    expect(open).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText(overview.root)).toBeInTheDocument();
  });

  it("allows one picker, keeps the repository on cancel or failure and accepts its replacement", async () => {
    const picker = deferred<RepositoryOverview>();
    const chooseRepository = vi.fn().mockResolvedValueOnce(overview).mockResolvedValueOnce(null)
      .mockRejectedValueOnce(new Error("Cannot open")).mockReturnValueOnce(picker.promise);
    const user = await browse({ chooseRepository });
    await click(user, "Open…");
    expect(screen.getByText(snapshot.id)).toBeInTheDocument();
    await click(user, "Open…");
    expect(screen.getByRole("alert")).toHaveTextContent("Cannot open");
    expect(screen.getByText(overview.root)).toBeInTheDocument();
    await click(user, "Open…");
    await click(user, "Open…");
    expect(chooseRepository).toHaveBeenCalledTimes(4);
    await act(async () => picker.resolve({ ...overview, root: "/new", references: [] }));
    expect(screen.getByText("/new")).toBeInTheDocument();
    expect(screen.queryByText(snapshot.id)).toBeNull();
  });

  it("invalidates pending details even if the new repository has no references", async () => {
    const pending = deferred<SnapshotDetails>();
    const user = await browse({
      chooseRepository: vi.fn().mockResolvedValueOnce(overview).mockResolvedValue({ ...overview, root: "/empty", references: [] }),
      snapshotDetails: vi.fn().mockResolvedValueOnce(details).mockReturnValue(pending.promise),
    });
    await user.click(screen.getByRole("option", { name: /Earlier/ }));
    await click(user, "Open…");
    await act(async () => pending.resolve({ ...details, snapshot: parent }));
    expect(screen.getByText("/empty")).toBeInTheDocument();
    expect(screen.queryByRole("tab")).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("removes the previous tree immediately and ignores a late preview across snapshots", async () => {
    const next = deferred<SnapshotDetails>();
    const old = deferred<FileView>();
    const readFile = vi.fn().mockReturnValueOnce(old.promise).mockResolvedValue({ path: "one", content: text("fresh") });
    const user = await browse({ readFile, snapshotDetails: vi.fn().mockResolvedValueOnce(details).mockReturnValue(next.promise) });
    await tab(user, "files");
    await click(user, "one");
    await user.click(screen.getByRole("option", { name: /Earlier/ }));
    expect(screen.queryByRole("button", { name: "one" })).toBeNull();
    await act(async () => next.resolve({ ...details, snapshot: parent }));
    await act(async () => old.resolve({ path: "one", content: text("stale") }));
    expect(screen.queryByText("stale")).toBeNull();
    await click(user, "one");
    expect(readFile).toHaveBeenLastCalledWith(parent.id, "one");
    expect(screen.getByText("fresh")).toBeInTheDocument();
  });

  it("clears the last file on selection, failure and tab switches, even in reverse order", async () => {
    const slow = deferred<FileView>();
    const failed = deferred<FileView>();
    const late = deferred<FileView>();
    const readFile = vi.fn().mockReturnValueOnce(slow.promise)
      .mockResolvedValueOnce({ path: "two", content: text("latest") })
      .mockReturnValueOnce(failed.promise).mockReturnValueOnce(late.promise);
    const user = await browse({ readFile });
    await tab(user, "files");
    await click(user, "one");
    await click(user, "two");
    await act(async () => slow.resolve({ path: "one", content: text("obsolete") }));
    expect(screen.getByText("latest")).toBeInTheDocument();
    await click(user, "one");
    expect(screen.queryByText("latest")).toBeNull();
    await act(async () => failed.reject(new Error("Missing file")));
    expect(screen.getByRole("alert")).toHaveTextContent("Missing file");
    await click(user, "two");
    await tab(user, "changes");
    await tab(user, "files");
    await act(async () => late.reject(new Error("obsolete")));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("clears file previews on folder selection and ignores reads after deselection", async () => {
    const late = deferred<FileView>();
    const readFile = vi.fn().mockResolvedValueOnce({ path: "one", content: text("first") })
      .mockReturnValueOnce(late.promise);
    const user = await browse({ readFile });
    await tab(user, "files");
    await click(user, "one");
    expect(screen.getByText("first")).toBeInTheDocument();
    await click(user, "config/");
    expect(screen.queryByText("first")).toBeNull();
    await click(user, "two");
    await click(user, "clear");
    await act(async () => late.resolve({ path: "two", content: text("stale") }));
    expect(screen.getByText("Choose a public file to read it.")).toBeInTheDocument();
    expect(readFile).toHaveBeenCalledTimes(2);
  });

  it("drops history and pending previews when switching references", async () => {
    const late = deferred<FileView>();
    const history = deferred<HistoryView>();
    const other = { ...overview.references[0], id: "local:other", name: "other", current: false };
    const user = await browse({
      chooseRepository: async () => ({ ...overview, references: [...overview.references, other] }),
      selectReference: vi.fn().mockResolvedValueOnce({ reference: overview.references[0], snapshots: [snapshot] }).mockReturnValue(history.promise),
      readFile: () => late.promise,
    });
    await tab(user, "files");
    await click(user, "one");
    await click(user, "other");
    expect(screen.queryByRole("option")).toBeNull();
    await act(async () => history.resolve({ reference: other, snapshots: [] }));
    await act(async () => late.reject(new Error("obsolete")));
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("comparison previews", () => {
  it("describes an empty root without referring to a parent", async () => {
    const user = await browse({
      selectReference: async () => ({ reference: overview.references[0], snapshots: [parent] }),
      snapshotDetails: async () => ({
        snapshot: parent, tree: [], comparison: { snapshotId: parent.id, changes: [] },
      }),
    });
    await tab(user, "changes");
    expect(screen.getByText(/root snapshot contains no files/i)).toBeInTheDocument();
    expect(screen.queryByTestId("diff")).toBeNull();
  });

  it("does not render a summary or a failed request as an empty diff", async () => {
    const pending = deferred<FileChangeView>();
    const user = await browse({ compareFirstParent: () => pending.promise });
    await tab(user, "changes");
    await user.click(screen.getByRole("button", { name: /release.env/ }));
    expect(screen.getByRole("status")).toHaveTextContent(/loading/i);
    expect(screen.queryByTestId("diff")).toBeNull();
    await act(async () => pending.reject(new Error("Missing object")));
    expect(screen.getByRole("alert")).toHaveTextContent("Missing object");
    expect(screen.queryByText("Protected change")).toBeNull();
    expect(screen.queryByTestId("diff")).toBeNull();
  });

  const path = "example.txt";
  it.each<[string, FileChangeView, string]>([
    ["root", { path, kind: "added", after: text("new") }, "→new"],
    ["addition", { path, kind: "added", after: text("new") }, "→new"],
    ["deletion", { path, kind: "deleted", before: text("old") }, "old→"],
    ["edit", { path, kind: "modified", before: text("old"), after: text("new") }, "old→new"],
    ["empty addition", { path, kind: "added", after: text("") }, "Empty file added"],
    ["empty deletion", { path, kind: "deleted", before: text("") }, "Empty file deleted"],
    ["mode only", { path, kind: "modified", before: text("same"), after: text("same") }, "No text changes"],
    ["missing side", { path, kind: "modified", after: text("new") }, "Change unavailable"],
    ["unavailable", { path, kind: "added", after: { state: "unavailable", reason: "offline" } }, "offline"],
    ["binary", { path, kind: "deleted", before: { state: "binary", size: 2 } }, "Binary change"],
    ["oversized", { path, kind: "added", after: { state: "too_large", size: 10000000 } }, "Change is too large to display"],
  ])("renders %s", async (label, change, expected) => {
    const node = label === "root" ? parent : snapshot;
    const compareFirstParent = vi.fn().mockResolvedValue(change);
    const user = await browse({
      selectReference: async () => ({ reference: overview.references[0], snapshots: [node] }),
      snapshotDetails: async () => ({ ...details, snapshot: node, comparison: {
        snapshotId: node.id, parentId: node.parents[0], changes: [{ path, kind: change.kind }],
      } }),
      compareFirstParent,
    });
    await tab(user, "changes");
    await user.click(screen.getByRole("button", { name: /example.txt/ }));
    expect(compareFirstParent).toHaveBeenCalledWith(node.id, path);
    expect(screen.getByText(expected)).toBeInTheDocument();
    if (!expected.includes("→")) expect(screen.queryByTestId("diff")).toBeNull();
  });
});
