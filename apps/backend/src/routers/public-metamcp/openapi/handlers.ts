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
import { toolCatalogCallService } from "../../../lib/metamcp/tool-catalog/call-service";
import { resolveToolCatalogConfig } from "../../../lib/metamcp/tool-catalog/config";
import { discoverCompleteToolCatalog } from "../../../lib/metamcp/tool-catalog/discovery";
import { toolCatalogListService } from "../../../lib/metamcp/tool-catalog/list-service";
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
    const catalogFlags = resolveToolCatalogConfig(
      process.env,
      context.namespaceUuid,
    );
    if (catalogFlags.readsEnabled)
      return toolCatalogListService.listTools(context, request.params?._meta);
    let shadowSources:
      | Awaited<ReturnType<typeof toolCatalogListService.captureLiveSources>>
      | undefined;
    if (catalogFlags.writesEnabled) {
      try {
        shadowSources =
          await toolCatalogListService.captureLiveSources(context);
      } catch {
        logger.error("Shadow tool catalog source capture failed", {
          namespaceUuid: context.namespaceUuid,
        });
      }
    }
    const fetchedServerParams = await getMcpServers(
      context.namespaceUuid,
      includeInactiveServers,
    );
    const serverParams = catalogFlags.writesEnabled
      ? Object.fromEntries(
          Object.entries(fetchedServerParams).map(([serverUuid, params]) => {
            const captured = shadowSources?.get(serverUuid);
            return [
              serverUuid,
              captured?.catalogSource?.params ?? captured?.liveParams ?? params,
            ];
          }),
        )
      : fetchedServerParams;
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
              const pages = catalogFlags.writesEnabled
                ? await discoverCompleteToolCatalog({
                    deadlineAt,
                    requestPage: (cursor, signal) =>
                      client.request(
                        {
                          method: "tools/list",
                          params: {
                            ...(cursor ? { cursor } : {}),
                            _meta: request.params?._meta,
                          },
                        },
                        ListToolsResultSchema,
                        { ...requestOptions, signal },
                      ),
                  })
                : await (async () => {
                    const complete: Tool[] = [];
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
                      complete.push(...result.tools);
                      cursor = result.nextCursor;
                    } while (cursor);
                    return complete;
                  })();
              const capturedSource = shadowSources?.get(serverUuid);
              if (catalogFlags.writesEnabled && capturedSource?.catalogSource) {
                try {
                  await toolCatalogListService.ingestLiveDiscovery(
                    capturedSource,
                    pages,
                  );
                } catch {
                  logger.error("Shadow tool catalog ingest failed", {
                    namespaceUuid: context.namespaceUuid,
                    serverUuid,
                  });
                }
              }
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
    if (
      resolveToolCatalogConfig(process.env, context.namespaceUuid)
        .directRoutingEnabled
    )
      return toolCatalogCallService.callTool(request, context);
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
  const liveListToolsWithMiddleware = compose(
    createToolOverridesListToolsMiddleware({ cacheEnabled: true }),
    createFilterListToolsMiddleware({ cacheEnabled: true }),
    // Add more middleware here as needed
    // createLoggingMiddleware(),
    // createRateLimitingMiddleware(),
  )(originalListToolsHandler);
  const listToolsWithMiddleware: ListToolsHandler = (request, context) =>
    resolveToolCatalogConfig(process.env, context.namespaceUuid).readsEnabled
      ? originalListToolsHandler(request, context)
      : liveListToolsWithMiddleware(request, context);

  const auditCallToolMiddleware = createAuditCallToolMiddleware({
    resolveToolIdentity,
  });
  const filterCallToolMiddleware = createFilterCallToolMiddleware({
    cacheEnabled: true,
    customErrorMessage: (toolName, reason) =>
      `Access denied to tool "${toolName}": ${reason}`,
  });
  const callToolWithMiddleware = compose(
    auditCallToolMiddleware,
    filterCallToolMiddleware,
    createToolOverridesCallToolMiddleware({ cacheEnabled: true }),
    // Add more middleware here as needed
    // createAuthorizationMiddleware(),
  )(originalCallToolHandler);
  const directCallToolWithMiddleware: CallToolHandler = (request, context) => {
    // Each call captures its selected route before upstream I/O. An audit never
    // re-resolves mutable mappings after the tool has run.
    let selectedIdentity: {
      mcpServerUuid?: string;
      mcpServerName?: string;
    } = {};
    const audited = createAuditCallToolMiddleware({
      resolveToolIdentity: async () => selectedIdentity,
    })((callRequest, callContext) =>
      toolCatalogCallService.callTool(callRequest, callContext, (identity) => {
        selectedIdentity = identity;
      }),
    );
    return audited(request, context);
  };

  return {
    handlerContext,
    listToolsWithMiddleware,
    callToolWithMiddleware: (
      request: Parameters<CallToolHandler>[0],
      context: MetaMCPHandlerContext,
    ) =>
      resolveToolCatalogConfig(process.env, context.namespaceUuid)
        .directRoutingEnabled
        ? directCallToolWithMiddleware(request, context)
        : callToolWithMiddleware(request, context),
  };
};
