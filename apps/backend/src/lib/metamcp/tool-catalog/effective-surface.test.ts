import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import {
  type RawCatalogSource,
  resolveEffectiveToolSurface,
} from "./effective-surface";

const tool = (name: string): Tool => ({
  name,
  description: "Original description",
  inputSchema: { type: "object" },
});

const source = (
  serverUuid: string,
  serverName: string,
  tools: Tool[],
  mappings: RawCatalogSource["mappings"] = [],
): RawCatalogSource => ({
  namespaceUuid: "namespace-a",
  serverUuid,
  serverName,
  tools,
  mappings,
});

describe("resolveEffectiveToolSurface", () => {
  it("omits every colliding tool independently of source order", () => {
    const first = source(
      "server-b",
      "Railway",
      [tool("deploy")],
      [{ toolName: "deploy", toolUuid: "tool-b" }],
    );
    const second = source(
      "server-a",
      "Railway",
      [tool("deploy")],
      [{ toolName: "deploy", toolUuid: "tool-a" }],
    );
    const forward = resolveEffectiveToolSurface([first, second]);
    const reverse = resolveEffectiveToolSurface([second, first]);

    expect(forward.tools).toEqual([]);
    expect(forward.routes.size).toBe(0);
    expect(forward.collisions).toEqual(reverse.collisions);
    expect(forward.collisions).toEqual([
      {
        effectiveName: "Railway__deploy",
        sources: [
          {
            serverUuid: "server-a",
            toolUuid: "tool-a",
            upstreamName: "deploy",
          },
          {
            serverUuid: "server-b",
            toolUuid: "tool-b",
            upstreamName: "deploy",
          },
        ],
      },
    ]);
  });

  it("keeps a unique alias and routes to the unchanged nested upstream name", () => {
    const result = resolveEffectiveToolSurface([
      source(
        "server-a",
        "Railway",
        [tool("child__deploy")],
        [{ toolName: "child__deploy", overrideName: "deploy-production" }],
      ),
    ]);

    expect(result.tools.map(({ name }) => name)).toEqual([
      "Railway__deploy-production",
    ]);
    expect(result.routes.get("Railway__deploy-production")).toMatchObject({
      kind: "upstream",
      serverUuid: "server-a",
      upstreamName: "child__deploy",
    });
  });

  it("applies activation and every override field", () => {
    const result = resolveEffectiveToolSurface([
      source(
        "server-a",
        "Railway",
        [
          {
            ...tool("child__deploy"),
            title: "Old",
            annotations: { readOnlyHint: false },
          },
          tool("hidden"),
        ],
        [
          {
            toolName: "child__deploy",
            status: "ACTIVE",
            overrideName: "release",
            overrideTitle: "Release",
            overrideDescription: "Release safely",
            overrideAnnotations: { readOnlyHint: true },
          },
          { toolName: "hidden", status: "INACTIVE" },
        ],
      ),
    ]);

    expect(result.tools).toEqual([
      expect.objectContaining({
        name: "Railway__release",
        title: "Release",
        description: "Release safely",
        annotations: { readOnlyHint: true },
      }),
    ]);
  });

  it("accepts a successful empty catalog and hashes only sorted visible content", () => {
    const a = source("server-a", "A", [tool("one")]);
    const b = source("server-b", "B", [tool("two")]);
    const forward = resolveEffectiveToolSurface([b, a]);
    const reverse = resolveEffectiveToolSurface([a, b]);
    const otherIdentity = resolveEffectiveToolSurface([
      { ...a, namespaceUuid: "other", serverUuid: "other-a" },
      { ...b, namespaceUuid: "other", serverUuid: "other-b" },
    ]);

    expect(forward.tools.map(({ name }) => name)).toEqual(["A__one", "B__two"]);
    expect(forward.hash).toBe(reverse.hash);
    expect(forward.hash).toBe(otherIdentity.hash);
    expect(
      resolveEffectiveToolSurface([source("server-c", "C", [])]).tools,
    ).toEqual([]);
  });

  it("resolves admin tools in the same collision group", () => {
    const result = resolveEffectiveToolSurface(
      [source("server-a", "MetaMCP", [tool("manage")])],
      [tool("MetaMCP__manage"), tool("admin-only")],
    );

    expect(result.tools.map(({ name }) => name)).toEqual(["admin-only"]);
    expect(result.collisions[0]?.effectiveName).toBe("MetaMCP__manage");
    expect(result.routes.get("admin-only")).toMatchObject({ kind: "admin" });
    expect(result.routes.has("MetaMCP__manage")).toBe(false);
  });

  it("keeps explicit empty descriptions and hashes schema changes", () => {
    const original = source(
      "server-a",
      "Railway",
      [tool("deploy")],
      [{ toolName: "deploy", overrideDescription: "" }],
    );
    const first = resolveEffectiveToolSurface([original]);
    const changed = resolveEffectiveToolSurface([
      {
        ...original,
        tools: [
          {
            ...tool("deploy"),
            inputSchema: { type: "object", required: ["target"] },
          },
        ],
      },
    ]);

    expect(first.tools[0].description).toBe("");
    expect(first.hash).not.toBe(changed.hash);
  });

  it("merges annotation fields and removes legacy annotation title", () => {
    const result = resolveEffectiveToolSurface([
      source(
        "server-a",
        "Railway",
        [
          {
            ...tool("deploy"),
            annotations: { title: "Legacy", readOnlyHint: false },
          },
        ],
        [
          {
            toolName: "deploy",
            overrideAnnotations: { readOnlyHint: true, destructiveHint: false },
            overrideTitle: "Current",
          },
        ],
      ),
    ]);

    expect(result.tools[0]).toMatchObject({
      title: "Current",
      annotations: { readOnlyHint: true, destructiveHint: false },
    });
    expect(result.tools[0].annotations).not.toHaveProperty("title");
  });

  it("keeps the admin namespace when there are no upstream sources", () => {
    const result = resolveEffectiveToolSurface(
      [],
      [tool("admin-only")],
      "namespace-a",
    );
    expect(result.routes.get("admin-only")).toEqual({
      kind: "admin",
      effectiveName: "admin-only",
      namespaceUuid: "namespace-a",
    });
  });
});
