import { eq } from "drizzle-orm";

import { db } from "@/db";
import { mcpServersTable } from "@/db/schema";

import { toolCatalogCallService } from "../tool-catalog/call-service";
import { resolveToolCatalogConfig } from "../tool-catalog/config";
import { parseToolName } from "../tool-name-parser";
import type { MetaMCPHandlerContext } from "./functional-middleware";

export async function resolveToolIdentity(
  toolName: string,
  namespaceUuid?: string,
  context?: MetaMCPHandlerContext,
): Promise<{
  mcpServerUuid?: string;
  mcpServerName?: string;
}> {
  if (
    context &&
    namespaceUuid === context.namespaceUuid &&
    resolveToolCatalogConfig(process.env, namespaceUuid).directRoutingEnabled
  ) {
    const { route, source } = await toolCatalogCallService.resolveRoute(
      toolName,
      context,
    );
    return route.kind === "upstream"
      ? { mcpServerUuid: route.serverUuid, mcpServerName: source?.serverName }
      : {};
  }
  const parsed = parseToolName(toolName);
  if (!parsed) {
    return {};
  }

  const [server] = await db
    .select({
      uuid: mcpServersTable.uuid,
      name: mcpServersTable.name,
    })
    .from(mcpServersTable)
    .where(eq(mcpServersTable.name, parsed.serverName));

  return {
    mcpServerUuid: server?.uuid,
    mcpServerName: server?.name ?? parsed.serverName,
  };
}
