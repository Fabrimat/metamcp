import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import {
  CallToolResult,
  CompatibilityCallToolResultSchema,
  ListToolsResult,
  ListToolsResultSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";

import logger from "@/utils/logger";

import { configService } from "../../../lib/config.service";
import { getMcpServers } from "../../../lib/metamcp/fetch-metamcp";
import { createAuditCallToolMiddleware } from "../../../lib/metamcp/metamcp-middleware/audit-requests.functional";
import {
  createFilterCallToolMiddleware,
  createFilterListToolsMiddleware,
} from "../../../lib/metamcp/metamcp-middleware/filter-tools.functional";
import {
  CallToolHandler,
  compose,
  ListToolsHandler,
  MetaMCPHandlerContext,
} from "../../../lib/metamcp/metamcp-middleware/functional-middleware";
import { resolveToolIdentity } from "../../../lib/metamcp/metamcp-middleware/tool-identity";
import {
  createToolOverridesCallToolMiddleware,
  createToolOverridesListToolsMiddleware,
} from "../../../lib/metamcp/metamcp-middleware/tool-overrides.functional";
import { executeMcpOperation } from "../../../lib/metamcp/operation-executor";
import { sanitizeName } from "../../../lib/metamcp/utils";

async function operationOptions() {
  const [resetTimeoutOnProgress, timeout, maxTotalTimeout] = await Promise.all([
    configService.getMcpResetTimeoutOnProgress(),
    configService.getMcpTimeout(),
    configService.getMcpMaxTotalTimeout(),
  ]);
  const requestOptions: RequestOptions = {
    resetTimeoutOnProgress,
    timeout,
    maxTotalTimeout,
  };
  return { requestOptions, deadlineAt: Date.now() + maxTotalTimeout };
}

// Original List Tools Handler (adapted from metamcp-proxy.ts)
export const createOriginalListToolsHandler = (
  includeInactiveServers: boolean = false,
): ListToolsHandler => {
  return async (request, context) => {
    const serverParams = await getMcpServers(
      context.namespaceUuid,
      includeInactiveServers,
    );
    const allTools: Tool[] = [];
    await Promise.allSettled(
      Object.entries(serverParams).map(async ([serverUuid, params]) => {
        try {
          const { requestOptions, deadlineAt } = await operationOptions();
          const tools = await executeMcpOperation({
            operation: "tools/list",
            sessionId: context.sessionId,
            namespaceUuid: context.namespaceUuid,
            serverUuid,
            params,
            retryOnTransportLoss: true,
            deadlineAt,
            attempt: async ({ client }) => {
              if (!client.getServerCapabilities()?.tools) return [];
              const serverName =
                params.name || client.getServerVersion()?.name || "";
              const pages: Tool[] = [];
              let cursor: string | undefined;
              do {
                const result: ListToolsResult = await client.request(
                  {
                    method: "tools/list",
                    params: { cursor, _meta: request.params?._meta },
                  },
                  ListToolsResultSchema,
                  requestOptions,
                );
                pages.push(...result.tools);
                cursor = result.nextCursor;
              } while (cursor);
              return pages.map((tool) => ({
                ...tool,
                name: `${sanitizeName(serverName)}__${tool.name}`,
              }));
            },
          });
          allTools.push(...tools);
        } catch (error) {
          logger.error(
            `Error fetching tools from: ${params.name || serverUuid}`,
            error,
          );
        }
      }),
    );
    return { tools: allTools };
  };
};

// Original Call Tool Handler (adapted from metamcp-proxy.ts)
export const createOriginalCallToolHandler = (): CallToolHandler => {
  return async (request, context) => {
    const { name, arguments: args } = request.params;
    const firstDoubleUnderscoreIndex = name.indexOf("__");
    if (firstDoubleUnderscoreIndex === -1)
      throw new Error(`Invalid tool name format: ${name}`);
    const serverPrefix = name.substring(0, firstDoubleUnderscoreIndex);
    const originalToolName = name.substring(firstDoubleUnderscoreIndex + 2);
    const serverParams = await getMcpServers(context.namespaceUuid);

    for (const [serverUuid, params] of Object.entries(serverParams)) {
      if (params.name && sanitizeName(params.name) !== serverPrefix) continue;
      // A configured matching name identifies the target before acquisition.
      // Keep this sticky across executor retries once the SDK name matches too.
      let targetIdentified = Boolean(params.name);
      try {
        const { requestOptions, deadlineAt } = await operationOptions();
        const result = await executeMcpOperation({
          operation: "tools/call",
          sessionId: context.sessionId,
          namespaceUuid: context.namespaceUuid,
          serverUuid,
          params,
          retryOnTransportLoss: false,
          deadlineAt,
          attempt: async ({ client }) => {
            if (!client.getServerCapabilities()?.tools) return undefined;
            const serverName =
              params.name || client.getServerVersion()?.name || "";
            if (sanitizeName(serverName) !== serverPrefix) return undefined;
            targetIdentified = true;
            return client.request(
              {
                method: "tools/call",
                params: {
                  name: originalToolName,
                  arguments: args || {},
                  _meta: { progressToken: request.params._meta?.progressToken },
                },
              },
              CompatibilityCallToolResultSchema,
              requestOptions,
            );
          },
        });
        if (result) return result as CallToolResult;
      } catch (error) {
        if (!targetIdentified) {
          logger.error(
            `Error identifying tool server candidate ${serverUuid}:`,
            error,
          );
          continue;
        }
        logger.error(
          `Error calling tool "${name}" through ${params.name || serverUuid}:`,
          error,
        );
        throw error;
      }
    }
    throw new Error(`Unknown tool: ${name}`);
  };
};

// Helper function to create middleware-enabled handlers
export const createMiddlewareEnabledHandlers = (
  sessionId: string,
  namespaceUuid: string,
  requestContext?: Pick<MetaMCPHandlerContext, "endpointName" | "auth">,
) => {
  // Create the handler context
  const handlerContext: MetaMCPHandlerContext = {
    namespaceUuid,
    sessionId,
    endpointName: requestContext?.endpointName || "unknown",
    auth: requestContext?.auth,
  };

  // Create original handlers
  const originalListToolsHandler = createOriginalListToolsHandler();
  const originalCallToolHandler = createOriginalCallToolHandler();

  // Compose middleware with handlers
  const listToolsWithMiddleware = compose(
    createToolOverridesListToolsMiddleware({ cacheEnabled: true }),
    createFilterListToolsMiddleware({ cacheEnabled: true }),
    // Add more middleware here as needed
    // createLoggingMiddleware(),
    // createRateLimitingMiddleware(),
  )(originalListToolsHandler);

  const callToolWithMiddleware = compose(
    createAuditCallToolMiddleware({ resolveToolIdentity }),
    createFilterCallToolMiddleware({
      cacheEnabled: true,
      customErrorMessage: (toolName, reason) =>
        `Access denied to tool "${toolName}": ${reason}`,
    }),
    createToolOverridesCallToolMiddleware({ cacheEnabled: true }),
    // Add more middleware here as needed
    // createAuthorizationMiddleware(),
  )(originalCallToolHandler);

  return {
    handlerContext,
    listToolsWithMiddleware,
    callToolWithMiddleware,
  };
};
