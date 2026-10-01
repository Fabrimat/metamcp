import { describe, expect, it, vi } from "vitest";

const { insert, values, onConflictDoUpdate, returning } = vi.hoisted(() => ({
  insert: vi.fn(),
  values: vi.fn(),
  onConflictDoUpdate: vi.fn(),
  returning: vi.fn(),
}));
vi.mock("../../index", () => ({ db: { insert } }));

import { ToolsRepository } from "../tools.repo";

describe("ToolsRepository", () => {
  it("upserts all supported fields and preserves JSON Schema keywords", async () => {
    insert.mockReturnValue({ values });
    values.mockReturnValue({ onConflictDoUpdate });
    onConflictDoUpdate.mockReturnValue({ returning });
    returning.mockResolvedValue([]);
    const repository = new ToolsRepository();
    await repository.bulkUpsert({
      mcpServerUuid: "server",
      tools: [
        {
          name: "search",
          title: "Search",
          description: "Find records",
          inputSchema: {
            type: "object",
            properties: { query: { type: "string" } },
            additionalProperties: false,
            $defs: { key: { type: "string" } },
          },
          outputSchema: {
            type: "object",
            properties: { id: { type: "string" } },
          },
          annotations: { readOnlyHint: true },
        },
      ],
    });
    expect(values).toHaveBeenCalledWith([
      {
        name: "search",
        title: "Search",
        description: "Find records",
        toolSchema: {
          type: "object",
          properties: { query: { type: "string" } },
          additionalProperties: false,
          $defs: { key: { type: "string" } },
        },
        outputSchema: {
          type: "object",
          properties: { id: { type: "string" } },
        },
        annotations: { readOnlyHint: true },
        mcp_server_uuid: "server",
      },
    ]);
    expect(onConflictDoUpdate.mock.calls[0][0].set).toMatchObject({
      title: expect.anything(),
      description: expect.anything(),
      toolSchema: expect.anything(),
      outputSchema: expect.anything(),
      annotations: expect.anything(),
      updated_at: expect.any(Date),
    });
  });

  it("deletes obsolete rows when a complete catalog is empty", async () => {
    const repository = new ToolsRepository();
    const deleted = vi
      .spyOn(repository, "deleteObsoleteTools")
      .mockResolvedValue([]);
    const upsert = vi.spyOn(repository, "bulkUpsert");
    await expect(
      repository.syncTools({ mcpServerUuid: "server", tools: [] }),
    ).resolves.toEqual({ upserted: [], deleted: [] });
    expect(deleted).toHaveBeenCalledWith("server", []);
    expect(upsert).not.toHaveBeenCalled();
  });
});
