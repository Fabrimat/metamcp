import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { and, eq } from "drizzle-orm";

import { db } from "../../../db";
import { toolsRepository } from "../../../db/repositories/tools.repo";
import {
  namespaceServerMappingsTable,
  namespaceToolMappingsTable,
} from "../../../db/schema";

async function projectNewNamespaceMappings(
  mcpServerUuid: string,
  toolUuids: string[],
): Promise<void> {
  if (toolUuids.length === 0) return;
  const mappings = await db
    .select({ namespaceUuid: namespaceServerMappingsTable.namespace_uuid })
    .from(namespaceServerMappingsTable)
    .where(
      and(
        eq(namespaceServerMappingsTable.mcp_server_uuid, mcpServerUuid),
        eq(namespaceServerMappingsTable.status, "ACTIVE"),
      ),
    );
  const rows = mappings.flatMap(({ namespaceUuid }) =>
    toolUuids.map((toolUuid) => ({
      namespace_uuid: namespaceUuid,
      mcp_server_uuid: mcpServerUuid,
      tool_uuid: toolUuid,
      status: "ACTIVE" as const,
    })),
  );
  if (rows.length === 0) return;
  await db
    .insert(namespaceToolMappingsTable)
    .values(rows)
    .onConflictDoNothing();
}

/** A best-effort, server-global administrative view of successful catalogs. */
export class LegacyToolProjection {
  private readonly tails = new Map<string, Promise<void>>();

  enqueue(mcpServerUuid: string, tools: Tool[]): Promise<void> {
    const previous = this.tails.get(mcpServerUuid) ?? Promise.resolve();
    const next = previous
      .catch(() => undefined)
      .then(async () => {
        const { upserted } = await toolsRepository.syncTools({
          mcpServerUuid,
          tools,
        });
        await projectNewNamespaceMappings(
          mcpServerUuid,
          upserted.map((tool) => tool.uuid),
        );
      })
      .finally(() => {
        if (this.tails.get(mcpServerUuid) === next)
          this.tails.delete(mcpServerUuid);
      });
    this.tails.set(mcpServerUuid, next);
    return next;
  }

  async flush(mcpServerUuid: string): Promise<void> {
    await (this.tails.get(mcpServerUuid) ?? Promise.resolve());
  }
}

export const legacyToolProjection = new LegacyToolProjection();
