import { File, MultiFileDiff } from "@pierre/diffs/react";
import type { FileChangeView, FileView } from "../model";

export function FileSurface({ value }: { value: FileView | FileChangeView }) {
  return "content" in value ? <ContentState {...value} /> : <ChangeSurface change={value} />;
}

function ContentState({ path, content }: FileView) {
  if (content.state === "text") {
    return (
      <div className="pierre-file-surface" data-pierre-file>
        <File
          file={{
            name: path,
            contents: content.text,
          }}
          options={{ theme: { dark: "github-dark", light: "github-light" } }}
          disableWorkerPool
        />
      </div>
    );
  }
  if (content.state === "protected_locked") {
    return (
      <div className="locked-content" role="status">
        <span aria-hidden="true">◆</span>
        <strong>Protected content is locked</strong>
        <p>The desktop app cannot decrypt protected files because it never loads your private key.</p>
      </div>
    );
  }
  if (content.state === "binary") {
    return (
      <div className="locked-content" role="status">
        <span aria-hidden="true">◫</span>
        <strong>Binary file</strong>
        <p>{formatBytes(content.size)} · source preview is unavailable.</p>
      </div>
    );
  }
  if (content.state === "too_large") {
    return (
      <div className="locked-content" role="status">
        <span aria-hidden="true">◫</span>
        <strong>File is too large to display</strong>
        <p>{formatBytes(content.size)} · the native object remains unchanged.</p>
      </div>
    );
  }
  return (
    <div className="locked-content" role="status">
      <span aria-hidden="true">○</span>
      <strong>Content unavailable</strong>
      <p>{content.reason}</p>
    </div>
  );
}

function ChangeSurface({ change }: { change: FileChangeView }) {
  if (
    change.kind === "protected" ||
    change.before?.state === "protected_locked" ||
    change.after?.state === "protected_locked"
  ) {
    return (
      <div className="locked-content" role="status">
        <span aria-hidden="true">◆</span>
        <strong>Protected change</strong>
        <p>Content changed, but ciphertext is never rendered as a diff.</p>
      </div>
    );
  }
  const unavailable = [change.before, change.after].find(side => side?.state === "unavailable");
  if (unavailable || (!change.before && change.kind !== "added") ||
      (!change.after && change.kind !== "deleted")) {
    return (
      <div className="locked-content" role="status">
        <strong>Change unavailable</strong>
        <p>{unavailable?.reason ?? "Missing comparison content."}</p>
      </div>
    );
  }
  if (
    (change.before && change.before.state !== "text") ||
    (change.after && change.after.state !== "text")
  ) {
    const tooLarge = change.before?.state === "too_large" || change.after?.state === "too_large";
    return (
      <div className="locked-content" role="status">
        <span aria-hidden="true">◫</span>
        <strong>{tooLarge ? "Change is too large to display" : "Binary change"}</strong>
        <p>{tooLarge ? "The snapshot records a large change; no textual diff is loaded." : "The snapshot records a binary change; no textual diff is available."}</p>
      </div>
    );
  }
  const before = change.before?.text ?? "";
  const after = change.after?.text ?? "";
  if (before === after) {
    return <div className="empty-panel" role="status">
      {change.kind === "added" ? "Empty file added" : change.kind === "deleted" ? "Empty file deleted" : "No text changes"}
    </div>;
  }
  return <TextComparison path={change.path} before={before} after={after} />;
}

export function TextComparison({ path, before, after, split = false }: {
  path: string; before: string; after: string; split?: boolean;
}) {
  return (
    <div className="pierre-file-surface" data-pierre-diff>
      <MultiFileDiff
        oldFile={{ name: path, contents: before }}
        newFile={{ name: path, contents: after }}
        options={{
          theme: { dark: "github-dark", light: "github-light" },
          diffStyle: split ? "split" : "unified",
        }}
        disableWorkerPool
      />
    </div>
  );
}

function formatBytes(size: number) {
  if (size < 1024) return `${size} B`;
  if (size >= 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  return `${(size / 1024).toFixed(1)} KB`;
}
