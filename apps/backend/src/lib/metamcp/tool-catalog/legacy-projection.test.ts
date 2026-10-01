import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { select, insert, from, where, values, onConflictDoNothing } = vi.hoisted(
  () => ({
    select: vi.fn(),
    insert: vi.fn(),
    from: vi.fn(),
    where: vi.fn(),
    values: vi.fn(),
    onConflictDoNothing: vi.fn(),
  }),
);
vi.mock("../../../db", () => ({ db: { select, insert } }));
vi.mock("../../../db/repositories/tools.repo", () => ({
  toolsRepository: { syncTools: vi.fn() },
}));

import { toolsRepository } from "../../../db/repositories/tools.repo";
import { LegacyToolProjection } from "./legacy-projection";

const serverUuid = "server";
const tool: Tool = { name: "search", inputSchema: { type: "object" } };

describe("LegacyToolProjection", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    select.mockReturnValue({ from });
    from.mockReturnValue({ where });
    where.mockResolvedValue([]);
    insert.mockReturnValue({ values });
    values.mockReturnValue({ onConflictDoNothing });
    onConflictDoNothing.mockResolvedValue(undefined);
    vi.mocked(toolsRepository.syncTools).mockResolvedValue({
      upserted: [],
      deleted: [],
    });
  });

  it("projects changed fields even when names are unchanged", async () => {
    const projection = new LegacyToolProjection();
    await projection.enqueue(serverUuid, [{ ...tool, description: "old" }]);
    const changed = {
      ...tool,
      description: "new",
      outputSchema: {
        type: "object" as const,
        properties: { id: { type: "string" } },
      },
      annotations: { readOnlyHint: true },
    };
    await projection.enqueue(serverUuid, [changed]);
    expect(toolsRepository.syncTools).toHaveBeenCalledTimes(2);
    expect(toolsRepository.syncTools).toHaveBeenLastCalledWith({
      mcpServerUuid: serverUuid,
      tools: [changed],
    });
  });

  it("projects a successful empty catalog", async () => {
    const projection = new LegacyToolProjection();
    await projection.enqueue(serverUuid, []);
    expect(toolsRepository.syncTools).toHaveBeenCalledWith({
      mcpServerUuid: serverUuid,
      tools: [],
    });
  });

  it("continues queued work after a rejected projection", async () => {
    const projection = new LegacyToolProjection();
    vi.mocked(toolsRepository.syncTools).mockRejectedValueOnce(
      new Error("offline"),
    );
    const first = projection.enqueue(serverUuid, [tool]);
    const second = projection.enqueue(serverUuid, []);
    await expect(first).rejects.toThrow("offline");
    await expect(second).resolves.toBeUndefined();
    expect(toolsRepository.syncTools).toHaveBeenCalledTimes(2);
  });

  it("inserts missing mappings for active namespaces without updating overrides", async () => {
    where.mockResolvedValue([{ namespaceUuid: "namespace" }]);
    vi.mocked(toolsRepository.syncTools).mockResolvedValue({
      upserted: [{ uuid: "tool-id" }] as never,
      deleted: [],
    });
    const projection = new LegacyToolProjection();
    await projection.enqueue(serverUuid, [tool]);
    expect(values).toHaveBeenCalledWith([
      {
        namespace_uuid: "namespace",
        mcp_server_uuid: serverUuid,
        tool_uuid: "tool-id",
        status: "ACTIVE",
      },
    ]);
    expect(onConflictDoNothing).toHaveBeenCalledOnce();
  });
});
