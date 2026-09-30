import {
  McpServerErrorStatusEnum,
  McpServerStatusEnum,
  ServerParameters,
} from "@repo/zod-types";
import { and, eq } from "drizzle-orm";

import logger from "@/utils/logger";

import { db } from "../../db/index";
import { oauthSessionsRepository } from "../../db/repositories/index";
import {
  mcpServersTable,
  namespaceServerMappingsTable,
  namespacesTable,
} from "../../db/schema";
import { getDefaultEnvironment } from "./utils";

// Define IOType for stderr handling
export type IOType = "overlapped" | "pipe" | "ignore" | "inherit";

export async function getMcpServers(
  namespaceUuid: string,
  includeInactiveServers: boolean = false,
): Promise<Record<string, ServerParameters>> {
  try {
    // Build the where conditions based on includeInactiveServers flag
    const whereConditions = [
      eq(namespaceServerMappingsTable.namespace_uuid, namespaceUuid),
    ];

    // Only filter by ACTIVE status if includeInactiveServers is false
    if (!includeInactiveServers) {
      whereConditions.push(
        eq(
          namespaceServerMappingsTable.status,
          McpServerStatusEnum.enum.ACTIVE,
        ),
      );
    }

    // Always exclude servers with ERROR status (these are crashed servers)
    whereConditions.push(
      eq(mcpServersTable.error_status, McpServerErrorStatusEnum.enum.NONE),
    );

    // Fetch MCP servers for the specific namespace using a join query
    const servers = await db
      .select({
        uuid: mcpServersTable.uuid,
        name: mcpServersTable.name,
        description: mcpServersTable.description,
        type: mcpServersTable.type,
        command: mcpServersTable.command,
        args: mcpServersTable.args,
        env: mcpServersTable.env,
        url: mcpServersTable.url,
        created_at: mcpServersTable.created_at,
        bearerToken: mcpServersTable.bearerToken,
        headers: mcpServersTable.headers,
        forward_headers: mcpServersTable.forward_headers,
        status: namespaceServerMappingsTable.status,
        error_status: mcpServersTable.error_status,
        namespace_user_id: namespacesTable.user_id,
        server_user_id: mcpServersTable.user_id,
      })
      .from(mcpServersTable)
      .innerJoin(
        namespaceServerMappingsTable,
        eq(mcpServersTable.uuid, namespaceServerMappingsTable.mcp_server_uuid),
      )
      .innerJoin(
        namespacesTable,
        eq(namespacesTable.uuid, namespaceServerMappingsTable.namespace_uuid),
      )
      .where(and(...whereConditions));

    const serverDict: Record<string, ServerParameters> = {};
    for (const server of servers) {
      const oauthUserId =
        server.namespace_user_id ?? server.server_user_id ?? undefined;
      // Fetch OAuth tokens from OAuth sessions table
      const oauthSession = oauthUserId
        ? await oauthSessionsRepository.findByMcpServerAndUser(
            server.uuid,
            oauthUserId,
          )
        : undefined;
      let oauthTokens = null;

      if (oauthSession && oauthSession.tokens) {
        oauthTokens = {
          access_token: oauthSession.tokens.access_token,
          token_type: oauthSession.tokens.token_type,
          expires_in: oauthSession.tokens.expires_in,
          // This is a field-by-field copy, not a spread — new fields on
          // the persisted tokens (like this one) must be added here
          // explicitly or they silently never reach ServerParameters.
          // Without it, client.ts's proactive-refresh gate always sees
          // expires_at as undefined and never fires.
          expires_at: oauthSession.tokens.expires_at,
          scope: oauthSession.tokens.scope,
          refresh_token: oauthSession.tokens.refresh_token,
        };
      }

      const params: ServerParameters = {
        uuid: server.uuid,
        name: server.name,
        description: server.description || "",
        type: server.type || "STDIO",
        command: server.command,
        args: server.args || [],
        env: server.env || {},
        url: server.url,
        headers: server.headers || {},
        forward_headers: server.forward_headers || {},
        created_at:
          server.created_at?.toISOString() || new Date().toISOString(),
        status: server.status.toLowerCase(),
        error_status: server.error_status?.toLowerCase(),
        stderr: "inherit" as IOType,
        oauth_tokens: oauthTokens,
        oauth_user_id: oauthUserId,
        oauth_credential_uuid: oauthSession?.uuid,
        oauth_token_generation: oauthSession?.token_generation,
        oauth_authorization_state: oauthSession?.authorization_state,
        bearerToken: server.bearerToken,
      };

      // Process based on server type
      if (params.type === "STDIO") {
        if ("args" in params && !params.args) {
          params.args = undefined;
        }

        params.env = {
          ...getDefaultEnvironment(),
          ...(params.env || {}),
        };
      } else if (params.type === "SSE" || params.type === "STREAMABLE_HTTP") {
        // For SSE or STREAMABLE_HTTP servers, ensure url is present
        if (!params.url) {
          logger.warn(
            `${params.type} server ${params.uuid} is missing url field, skipping`,
          );
          continue;
        }
      }

      serverDict[server.uuid] = params;
    }

    return serverDict;
  } catch (error) {
    logger.error("Error fetching active MCP servers from database:", error);
    return {};
  }
}
