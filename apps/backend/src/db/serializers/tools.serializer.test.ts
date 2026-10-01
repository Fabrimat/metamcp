import { ToolSchema } from "@repo/zod-types";
import { describe, expect, it } from "vitest";

import { ToolsSerializer } from "./tools.serializer";

describe("ToolsSerializer", () => {
  it("includes stored MCP metadata in the administrative read response", () => {
    const serialized = ToolsSerializer.serializeTool({
      uuid: "11111111-1111-4111-8111-111111111111",
      name: "search",
      title: "Search records",
      description: "Find records",
      toolSchema: { type: "object", properties: { query: { type: "string" } } },
      outputSchema: { type: "object", properties: { id: { type: "string" } } },
      annotations: { readOnlyHint: true },
      created_at: new Date("2026-09-30T12:00:00.000Z"),
      updated_at: new Date("2026-09-30T12:30:00.000Z"),
      mcp_server_uuid: "22222222-2222-4222-8222-222222222222",
    });

    expect(ToolSchema.parse(serialized)).toMatchObject({
      name: "search",
      title: "Search records",
      outputSchema: { type: "object", properties: { id: { type: "string" } } },
      annotations: { readOnlyHint: true },
    });
  });
});
