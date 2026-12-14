import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { FileSurface } from "./FileSurface";
import { RepositoryTree } from "./RepositoryTree";

describe("Pierre presentation dependencies", () => {
  it("mounts the replaceable repository-tree adapter", () => {
    const onSelect = vi.fn();
    const { container } = render(
      <RepositoryTree
        files={[
          {
            path: "src/main.ts",
            name: "main.ts",
            mode: 0o644,
            contentState: "public_available",
            size: 12,
          },
        ]}
        onSelect={onSelect}
      />,
    );
    expect(container.querySelector("file-tree-container")).toBeInTheDocument();
  });

  it("mounts text and locked file states without treating locked bytes as code", () => {
    const { rerender } = render(
      <FileSurface
        value={{
          path: "src/main.ts",
          content: { state: "text", text: "export {};\n", size: 11 },
        }}
      />,
    );
    expect(document.querySelector("[data-pierre-file]")).toBeInTheDocument();

    rerender(
      <FileSurface
        value={{ path: "private.env", content: { state: "protected_locked" } }}
      />,
    );
    expect(screen.getByText(/protected content is locked/i)).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(
      "The desktop app cannot decrypt protected files because it never loads your private key.",
    );
    expect(document.querySelector("[data-pierre-file]")).not.toBeInTheDocument();

    rerender(
      <FileSurface
        value={{ path: "large.txt", content: { state: "too_large", size: 5_000_000 } }}
      />,
    );
    expect(screen.getByText(/too large to display/i)).toBeInTheDocument();
  });
});
