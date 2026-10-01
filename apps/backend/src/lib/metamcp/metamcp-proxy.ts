import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import {
  CallToolRequestSchema,
  CallToolResult,
  CompatibilityCallToolResultSchema,
  GetPromptRequestSchema,
  GetPromptResultSchema,
  ListPromptsRequestSchema,
  ListPromptsResult,
  ListPromptsResultSchema,
  ListResourcesRequestSchema,
  ListResourcesResult,
  ListResourcesResultSchema,
  ListResourceTemplatesRequestSchema,
  ListResourceTemplatesResult,
  ListResourceTemplatesResultSchema,
  ListToolsRequestSchema,
  ListToolsResult,
  ListToolsResultSchema,
  ReadResourceRequestSchema,
  ReadResourceResultSchema,
  ResourceTemplate,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { namespacesRepository } from "../../db/repositories/namespaces.repo";
import { getAdminToolsContext } from "../admin-mcp/admin-session-context";
import {
  executeAdminTool,
  getAdminToolsForMcp,
  isExposedAdminToolName,
} from "../admin-mcp/tools-registry";
import { configService } from "../config.service";
import { getMcpServers } from "./fetch-metamcp";
import { extractForwardedHeaders, mergeHeaders } from "./header-forwarding";
import { mcpServerPool } from "./mcp-server-pool";
import { createAuditCallToolMiddleware } from "./metamcp-middleware/audit-requests.functional";
import {
  createFilterCallToolMiddleware,
  createFilterListToolsMiddleware,
} from "./metamcp-middleware/filter-tools.functional";
import {
  CallToolHandler,
  compose,
  ListToolsHandler,
  MetaMCPHandlerContext,
} from "./metamcp-middleware/functional-middleware";
import { resolveToolIdentity } from "./metamcp-middleware/tool-identity";
import {
  createToolOverridesCallToolMiddleware,
  createToolOverridesListToolsMiddleware,
} from "./metamcp-middleware/tool-overrides.functional";
import { executeMcpOperation } from "./operation-executor";
import { resolveToolCatalogConfig } from "./tool-catalog/config";
import { discoverCompleteToolCatalog } from "./tool-catalog/discovery";
import {
  subscribeToToolListChanges,
  toolCatalogEvents,
} from "./tool-catalog/events";
import { toolCatalogListService } from "./tool-catalog/list-service";
import { parseToolName } from "./tool-name-parser";
import { sanitizeName } from "./utils";

interface RoutedUpstream {
  serverUuid: string;
  params: ServerParameters;
}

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

export const createServer = async (
  namespaceUuid: string,
  sessionId: string,
  includeInactiveServers: boolean = false,
  clientRequestHeaders?: Record<string, string>,
  requestContext?: Pick<MetaMCPHandlerContext, "endpointName" | "auth">,
) => {
  const toolRoutes: Record<string, RoutedUpstream> = {};
  const promptRoutes: Record<string, RoutedUpstream> = {};
  const resourceRoutes: Record<string, RoutedUpstream> = {};

  // Helper function to detect if a server is the same instance
  const isSameServerInstance = (
    params: { name?: string; url?: string | null },
    _serverUuid: string,
  ): boolean => {
    // Check if server name is exactly the same as our current server instance
    // This prevents exact recursive calls to the same server
    if (params.name === `metamcp-unified-${namespaceUuid}`) {
      return true;
    }

    return false;
  };

  const namespace = await namespacesRepository.findByUuid(namespaceUuid);
  const listChangedEnabled = resolveToolCatalogConfig(
    process.env,
    namespaceUuid,
  ).listChangedEnabled;

  const server = new Server(
    {
      name: `metamcp-unified-${namespaceUuid}`,
      version: "1.0.0",
    },
    {
      capabilities: {
        prompts: {},
        resources: {},
        tools: listChangedEnabled ? { listChanged: true } : {},
      },
      instructions: namespace?.description ?? undefined,
    },
  );

  // Create the handler context.
  // NOTE: clientRequestHeaders are captured once at session initialisation
  // (StreamableHTTP) or connection time (SSE). They are NOT refreshed on
  // subsequent requests within the same session. This is acceptable because
  // headers like Authorization are stable for a session's lifetime, but
  // callers should be aware of this if session-scoped header staleness
  // could be a concern.
  const handlerContext: MetaMCPHandlerContext = {
    namespaceUuid,
    sessionId,
    clientRequestHeaders,
    endpointName: requestContext?.endpointName || "unknown",
    auth: requestContext?.auth,
  };
  const listChangedSubscription = listChangedEnabled
    ? subscribeToToolListChanges({
        events: toolCatalogEvents,
        namespaceUuid,
        listToolsNoRefresh: () =>
          toolCatalogListService.listEffectiveTools(handlerContext, undefined, {
            mode: "notification",
          }),
        sendToolListChanged: () => server.sendToolListChanged(),
      })
    : undefined;

  // Original List Tools Handler
  const originalListToolsHandler: ListToolsHandler = async (
    request,
    context,
  ) => {
    const catalogFlags = resolveToolCatalogConfig(
      process.env,
      context.namespaceUuid,
    );
    if (catalogFlags.readsEnabled) {
      const surface = await toolCatalogListService.listEffectiveTools(
        context,
        request.params?._meta,
        { mode: "serve" },
      );
      listChangedSubscription?.recordReturnedHash(surface.hash);
      return { tools: surface.tools };
    }
    console.log(
      "[DEBUG-TOOLS] 🔍 tools/list called for namespace:",
      namespaceUuid,
    );
    const startTime = performance.now();
    let shadowSources:
      | Awaited<ReturnType<typeof toolCatalogListService.captureLiveSources>>
      | undefined;
    if (catalogFlags.writesEnabled) {
      try {
        shadowSources =
          await toolCatalogListService.captureLiveSources(context);
      } catch {
        logger.error("Shadow tool catalog source capture failed", {
          namespaceUuid,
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

    // Extract forwarded headers from client request for servers that need them
    const forwardedHeadersByServer = context.clientRequestHeaders
      ? extractForwardedHeaders(context.clientRequestHeaders, serverParams)
      : {};

    const allTools: Tool[] = [];

    // Servers that should have contributed tools but failed even after the
    // recovery retry (or had no session at all). Drives the degraded-response
    // tripwire after the fan-out — a swallowed failure returns a "successful"
    // 0-tool namespace and nobody notices until a manual restart.
    const failedServers: string[] = [];

    // Track visited servers to detect circular references - reset on each call
    const visitedServers = new Set<string>();

    // We'll filter servers during processing after getting sessions to check actual MCP server names
    const allServerEntries = Object.entries(serverParams);

    console.log(
      `[DEBUG-TOOLS] 📋 Processing ${allServerEntries.length} servers`,
    );

    // Cold-start warmup: if pool has 0 idle + 0 active sessions but servers
    // exist in DB, trigger a blocking warmup before tools/list responds.
    // This prevents 0-tool responses after idle timeout expires all connections.
    const poolStatus = mcpServerPool.getPoolStatus();
    if (
      poolStatus.idle === 0 &&
      poolStatus.active === 0 &&
      allServerEntries.length > 0
    ) {
      console.log(
        `[DEBUG-TOOLS] ⚠️ Cold start: 0 idle, 0 active sessions but ${allServerEntries.length} servers registered. Warming up...`,
      );
      for (const [uuid] of allServerEntries) {
        await mcpServerPool.resetServerErrorState(uuid);
      }
      await mcpServerPool.ensureIdleSessions(serverParams, namespaceUuid);
      const afterStatus = mcpServerPool.getPoolStatus();
      console.log(
        `[DEBUG-TOOLS] ✅ Pool warmup complete: ${afterStatus.idle} idle, ${afterStatus.active} active`,
      );
    }

    await Promise.allSettled(
      allServerEntries.map(async ([mcpServerUuid, params]) => {
        console.log(`[DEBUG-TOOLS] 🔧 Server: ${params.name || mcpServerUuid}`);

        // Skip if we've already visited this server to prevent circular references
        if (visitedServers.has(mcpServerUuid)) {
          console.log(
            `[DEBUG-TOOLS] ⏭️  Skipping already visited: ${params.name}`,
          );
          return;
        }

        // Merge forwarded headers into server params for this session
        const effectiveParams = forwardedHeadersByServer[mcpServerUuid]
          ? {
              ...params,
              headers: mergeHeaders(
                params.headers,
                forwardedHeadersByServer[mcpServerUuid],
              ),
            }
          : params;

        let serverName = params.name || "";
        try {
          const toolFetchStart = performance.now();
          const { requestOptions, deadlineAt } = await operationOptions();
          const allServerTools = await executeMcpOperation({
            sessionId: context.sessionId,
            serverUuid: mcpServerUuid,
            params: effectiveParams,
            namespaceUuid,
            operation: "tools/list",
            retryOnTransportLoss: true,
            deadlineAt,
            attempt: async ({ client }) => {
              const actualServerName =
                client.getServerVersion()?.name || params.name || "";
              if (
                actualServerName === `metamcp-unified-${namespaceUuid}` ||
                isSameServerInstance(params, mcpServerUuid) ||
                !client.getServerCapabilities()?.tools
              )
                return [];
              visitedServers.add(mcpServerUuid);
              serverName = params.name || actualServerName;

              // Pagination belongs to one attempt. A retry starts with no
              // cursor and discards every page from the failed transport.
              if (catalogFlags.writesEnabled) {
                return discoverCompleteToolCatalog({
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
                });
              }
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
              return pages;
            },
          });

          console.log(
            `[DEBUG-TOOLS] ⏱️  Fetched ${allServerTools.length} tools from ${serverName} in ${(performance.now() - toolFetchStart).toFixed(2)}ms`,
          );

          const capturedSource = shadowSources?.get(mcpServerUuid);
          if (catalogFlags.writesEnabled && capturedSource?.catalogSource) {
            try {
              await toolCatalogListService.ingestLiveDiscovery(
                capturedSource,
                allServerTools,
              );
            } catch {
              logger.error("Shadow tool catalog ingest failed", {
                namespaceUuid,
                serverUuid: mcpServerUuid,
              });
            }
          }

          // Use original tools for client response (middleware will be applied later)
          const toolsWithSource = allServerTools.map((tool) => {
            const toolName = `${sanitizeName(serverName)}__${tool.name}`;
            toolRoutes[toolName] = {
              serverUuid: mcpServerUuid,
              params: effectiveParams,
            };

            return {
              ...tool,
              name: toolName,
              description: tool.description,
            };
          });

          allTools.push(...toolsWithSource);
        } catch (error) {
          logger.error(`Error fetching tools from: ${serverName}`, error);
          failedServers.push(serverName || mcpServerUuid);
        }
      }),
    );

    const totalTime = performance.now() - startTime;
    console.log(
      `[DEBUG-TOOLS] ✅ tools/list completed in ${totalTime.toFixed(2)}ms, returning ${allTools.length} tools`,
    );

    // Degraded-response tripwire: a server that should have contributed tools
    // failed even after the recovery retry (or had no session). The response
    // is still returned (partial truth beats a hard error for the surviving
    // servers) but the failure must be loud enough for log-based monitoring.
    if (failedServers.length > 0) {
      logger.error(
        `tools/list DEGRADED for namespace ${namespaceUuid}: ${failedServers.length}/${allServerEntries.length} backend server(s) failed (${failedServers.join(", ")}); returning ${allTools.length} tools`,
      );
    }

    return { tools: allTools };
  };

  // Original Call Tool Handler
  const originalCallToolHandler: CallToolHandler = async (request, context) => {
    if (
      resolveToolCatalogConfig(process.env, context.namespaceUuid)
        .directRoutingEnabled
    ) {
      const { toolCatalogCallService } =
        await import("./tool-catalog/call-service");
      return toolCatalogCallService.callTool(request, context);
    }
    const { name, arguments: args } = request.params;

    // Parse the tool name using shared utility
    const parsed = parseToolName(name);
    if (!parsed) {
      throw new Error(`Invalid tool name format: ${name}`);
    }

    const { serverName: serverPrefix, originalToolName } = parsed;

    let route = toolRoutes[name];
    if (!route) {
      const serverParams = await getMcpServers(
        namespaceUuid,
        includeInactiveServers,
      );
      const forwardedHeadersByServer = context.clientRequestHeaders
        ? extractForwardedHeaders(context.clientRequestHeaders, serverParams)
        : {};

      for (const [serverUuid, params] of Object.entries(serverParams)) {
        if (params.name && sanitizeName(params.name) !== serverPrefix) continue;
        const effectiveParams = forwardedHeadersByServer[serverUuid]
          ? {
              ...params,
              headers: mergeHeaders(
                params.headers,
                forwardedHeadersByServer[serverUuid],
              ),
            }
          : params;
        try {
          const { requestOptions, deadlineAt } = await operationOptions();
          const foundTool = await executeMcpOperation({
            operation: "tools/list",
            sessionId: context.sessionId,
            namespaceUuid,
            serverUuid,
            params: effectiveParams,
            retryOnTransportLoss: true,
            deadlineAt,
            attempt: async ({ client }) => {
              const actualServerName =
                client.getServerVersion()?.name || params.name || "";
              const serverName = params.name || actualServerName;
              if (
                !client.getServerCapabilities()?.tools ||
                sanitizeName(serverName) !== serverPrefix ||
                actualServerName === `metamcp-unified-${namespaceUuid}` ||
                isSameServerInstance(params, serverUuid)
              )
                return false;
              let cursor: string | undefined;
              do {
                const result: ListToolsResult = await client.request(
                  { method: "tools/list", params: { cursor } },
                  ListToolsResultSchema,
                  requestOptions,
                );
                if (result.tools.some((tool) => tool.name === originalToolName))
                  return true;
                cursor = result.nextCursor;
              } while (cursor);
              return false;
            },
          });
          if (foundTool) {
            route = { serverUuid, params: effectiveParams };
            toolRoutes[name] = route;
            break;
          }
        } catch (error) {
          logger.error(
            `Error checking tools for server ${params.name || serverUuid}:`,
            error,
          );
        }
      }
    }

    if (!route) throw new Error(`Unknown tool: ${name}`);
    const { requestOptions, deadlineAt } = await operationOptions();
    try {
      return (await executeMcpOperation({
        ...route,
        operation: "tools/call",
        sessionId: context.sessionId,
        namespaceUuid,
        deadlineAt,
        // A network loss does not prove whether a side effect was applied.
        retryOnTransportLoss: false,
        attempt: ({ client }) =>
          client.request(
            {
              method: "tools/call",
              params: {
                name: originalToolName,
                arguments: args || {},
                _meta: request.params._meta,
              },
            },
            CompatibilityCallToolResultSchema,
            requestOptions,
          ),
      })) as CallToolResult;
    } catch (error) {
      logger.error(
        `Error calling tool "${name}" through ${route.params.name || route.serverUuid}:`,
        error,
      );
      throw error;
    }
  };

  // Compose middleware with handlers - this is the Express-like functional approach
  const listToolsWithMiddleware = compose(
    createToolOverridesListToolsMiddleware({
      cacheEnabled: true,
      persistentCacheOnListTools: true,
    }),
    createFilterListToolsMiddleware({ cacheEnabled: true }),
    // Add more middleware here as needed
    // createLoggingMiddleware(),
    // createRateLimitingMiddleware(),
  )(originalListToolsHandler);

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
    let selectedIdentity: {
      mcpServerUuid?: string;
      mcpServerName?: string;
    } = {};
    const audited = createAuditCallToolMiddleware({
      resolveToolIdentity: async () => selectedIdentity,
    })(async (callRequest, callContext) => {
      const { toolCatalogCallService } =
        await import("./tool-catalog/call-service");
      return toolCatalogCallService.callTool(
        callRequest,
        callContext,
        (identity) => {
          selectedIdentity = identity;
        },
      );
    });
    return audited(request, context);
  };

  // Set up the handlers with middleware
  server.setRequestHandler(ListToolsRequestSchema, async (request) => {
    const catalogReads = resolveToolCatalogConfig(
      process.env,
      handlerContext.namespaceUuid,
    ).readsEnabled;
    const result = catalogReads
      ? await originalListToolsHandler(request, handlerContext)
      : await listToolsWithMiddleware(request, handlerContext);
    const adminContext = getAdminToolsContext(handlerContext.sessionId);

    if (!catalogReads && adminContext?.enabled && adminContext.userId) {
      result.tools.push(...getAdminToolsForMcp());
    }

    return result;
  });

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const directRouting = resolveToolCatalogConfig(
      process.env,
      handlerContext.namespaceUuid,
    ).directRoutingEnabled;
    if (!directRouting && isExposedAdminToolName(request.params.name)) {
      const adminContext = getAdminToolsContext(handlerContext.sessionId);
      if (!adminContext?.enabled || !adminContext.userId) {
        throw new Error(
          `Access denied to MetaMCP admin tool: ${request.params.name}`,
        );
      }

      return executeAdminTool(
        request.params.name,
        adminContext.userId,
        request.params.arguments,
      );
    }

    return await (directRouting
      ? directCallToolWithMiddleware(request, handlerContext)
      : callToolWithMiddleware(request, handlerContext));
  });

  // Get Prompt Handler
  server.setRequestHandler(GetPromptRequestSchema, async (request) => {
    const { name } = request.params;
    const route = promptRoutes[name];

    if (!route) {
      throw new Error(`Unknown prompt: ${name}`);
    }

    try {
      // Parse the prompt name using shared utility
      const parsed = parseToolName(name);
      if (!parsed) {
        throw new Error(`Invalid prompt name format: ${name}`);
      }

      const promptName = parsed.originalToolName;
      const { requestOptions, deadlineAt } = await operationOptions();
      const response = await executeMcpOperation({
        ...route,
        operation: "prompts/get",
        sessionId,
        namespaceUuid,
        deadlineAt,
        retryOnTransportLoss: true,
        attempt: ({ client }) =>
          client.request(
            {
              method: "prompts/get",
              params: {
                name: promptName,
                arguments: request.params.arguments || {},
                _meta: request.params._meta,
              },
            },
            GetPromptResultSchema,
            requestOptions,
          ),
      });

      return response;
    } catch (error) {
      logger.error(
        `Error getting prompt through ${
          route.params.name || route.serverUuid
        }:`,
        error,
      );
      throw error;
    }
  });

  // List Prompts Handler
  server.setRequestHandler(ListPromptsRequestSchema, async (request) => {
    const serverParams = await getMcpServers(
      namespaceUuid,
      includeInactiveServers,
    );
    const allPrompts: ListPromptsResult["prompts"] = [];
    const failedServers: string[] = [];

    // Extract forwarded headers from client request for servers that need them
    const forwardedHeadersByServer = handlerContext.clientRequestHeaders
      ? extractForwardedHeaders(
          handlerContext.clientRequestHeaders,
          serverParams,
        )
      : {};

    // Track visited servers to detect circular references - reset on each call
    const visitedServers = new Set<string>();

    // Filter out self-referencing servers before processing
    const validPromptServers = Object.entries(serverParams).filter(
      ([uuid, params]) => {
        // Skip if we've already visited this server to prevent circular references
        if (visitedServers.has(uuid)) {
          logger.info(
            `Skipping already visited server in prompts: ${params.name || uuid}`,
          );
          return false;
        }

        // Check if this server is the same instance to prevent self-referencing
        if (isSameServerInstance(params, uuid)) {
          logger.info(
            `Skipping self-referencing server in prompts: ${params.name || uuid}`,
          );
          return false;
        }

        // Mark this server as visited
        visitedServers.add(uuid);
        return true;
      },
    );

    await Promise.allSettled(
      validPromptServers.map(async ([uuid, params]) => {
        // Merge forwarded headers into server params for this session
        const effectiveParams = forwardedHeadersByServer[uuid]
          ? {
              ...params,
              headers: mergeHeaders(
                params.headers,
                forwardedHeadersByServer[uuid],
              ),
            }
          : params;

        let serverName = params.name || "";
        try {
          const { requestOptions, deadlineAt } = await operationOptions();
          const result = await executeMcpOperation<ListPromptsResult>({
            sessionId,
            serverUuid: uuid,
            params: effectiveParams,
            namespaceUuid,
            operation: "prompts/list",
            retryOnTransportLoss: true,
            deadlineAt,
            attempt: ({ client }) => {
              const actualServerName =
                client.getServerVersion()?.name || params.name || "";
              if (
                actualServerName === `metamcp-unified-${namespaceUuid}` ||
                !client.getServerCapabilities()?.prompts
              )
                return Promise.resolve({ prompts: [] });
              serverName = params.name || actualServerName;
              return client.request(
                {
                  method: "prompts/list",
                  params: {
                    cursor: request.params?.cursor,
                    _meta: request.params?._meta,
                  },
                },
                ListPromptsResultSchema,
                requestOptions,
              );
            },
          });

          if (result.prompts) {
            const promptsWithSource = result.prompts.map((prompt) => {
              const promptName = `${sanitizeName(serverName)}__${prompt.name}`;
              promptRoutes[promptName] = {
                serverUuid: uuid,
                params: effectiveParams,
              };
              return {
                ...prompt,
                name: promptName,
                description: prompt.description || "",
              };
            });
            allPrompts.push(...promptsWithSource);
          }
        } catch (error) {
          logger.error(`Error fetching prompts from: ${serverName}`, error);
          failedServers.push(serverName || uuid);
        }
      }),
    );

    if (failedServers.length > 0) {
      logger.error(
        `prompts/list DEGRADED for namespace ${namespaceUuid}: ${failedServers.length} backend server(s) failed (${failedServers.join(", ")}); returning ${allPrompts.length} prompts`,
      );
    }

    return {
      prompts: allPrompts,
      nextCursor: request.params?.cursor,
    };
  });

  // List Resources Handler
  server.setRequestHandler(ListResourcesRequestSchema, async (request) => {
    const serverParams = await getMcpServers(
      namespaceUuid,
      includeInactiveServers,
    );
    const allResources: ListResourcesResult["resources"] = [];
    const failedServers: string[] = [];

    // Extract forwarded headers from client request for servers that need them
    const forwardedHeadersByServer = handlerContext.clientRequestHeaders
      ? extractForwardedHeaders(
          handlerContext.clientRequestHeaders,
          serverParams,
        )
      : {};

    // Track visited servers to detect circular references - reset on each call
    const visitedServers = new Set<string>();

    // Filter out self-referencing servers before processing
    const validResourceServers = Object.entries(serverParams).filter(
      ([uuid, params]) => {
        // Skip if we've already visited this server to prevent circular references
        if (visitedServers.has(uuid)) {
          logger.info(
            `Skipping already visited server in resources: ${params.name || uuid}`,
          );
          return false;
        }

        // Check if this server is the same instance to prevent self-referencing
        if (isSameServerInstance(params, uuid)) {
          logger.info(
            `Skipping self-referencing server in resources: ${params.name || uuid}`,
          );
          return false;
        }

        // Mark this server as visited
        visitedServers.add(uuid);
        return true;
      },
    );

    await Promise.allSettled(
      validResourceServers.map(async ([uuid, params]) => {
        // Merge forwarded headers into server params for this session
        const effectiveParams = forwardedHeadersByServer[uuid]
          ? {
              ...params,
              headers: mergeHeaders(
                params.headers,
                forwardedHeadersByServer[uuid],
              ),
            }
          : params;

        let serverName = params.name || "";
        try {
          const { requestOptions, deadlineAt } = await operationOptions();
          const result = await executeMcpOperation<ListResourcesResult>({
            sessionId,
            serverUuid: uuid,
            params: effectiveParams,
            namespaceUuid,
            operation: "resources/list",
            retryOnTransportLoss: true,
            deadlineAt,
            attempt: ({ client }) => {
              const actualServerName =
                client.getServerVersion()?.name || params.name || "";
              if (
                actualServerName === `metamcp-unified-${namespaceUuid}` ||
                !client.getServerCapabilities()?.resources
              )
                return Promise.resolve({ resources: [] });
              serverName = params.name || actualServerName;
              return client.request(
                {
                  method: "resources/list",
                  params: {
                    cursor: request.params?.cursor,
                    _meta: request.params?._meta,
                  },
                },
                ListResourcesResultSchema,
                requestOptions,
              );
            },
          });

          if (result.resources) {
            const resourcesWithSource = result.resources.map((resource) => {
              resourceRoutes[resource.uri] = {
                serverUuid: uuid,
                params: effectiveParams,
              };
              return {
                ...resource,
                name: resource.name || "",
              };
            });
            allResources.push(...resourcesWithSource);
          }
        } catch (error) {
          logger.error(`Error fetching resources from: ${serverName}`, error);
          failedServers.push(serverName || uuid);
        }
      }),
    );

    if (failedServers.length > 0) {
      logger.error(
        `resources/list DEGRADED for namespace ${namespaceUuid}: ${failedServers.length} backend server(s) failed (${failedServers.join(", ")}); returning ${allResources.length} resources`,
      );
    }

    return {
      resources: allResources,
      nextCursor: request.params?.cursor,
    };
  });

  // Read Resource Handler
  server.setRequestHandler(ReadResourceRequestSchema, async (request) => {
    const { uri } = request.params;
    const route = resourceRoutes[uri];

    if (!route) {
      throw new Error(`Unknown resource: ${uri}`);
    }

    try {
      const { requestOptions, deadlineAt } = await operationOptions();
      return await executeMcpOperation({
        ...route,
        operation: "resources/read",
        sessionId,
        namespaceUuid,
        deadlineAt,
        retryOnTransportLoss: true,
        attempt: ({ client }) =>
          client.request(
            {
              method: "resources/read",
              params: {
                uri,
                _meta: request.params._meta,
              },
            },
            ReadResourceResultSchema,
            requestOptions,
          ),
      });
    } catch (error) {
      logger.error(
        `Error reading resource through ${
          route.params.name || route.serverUuid
        }:`,
        error,
      );
      throw error;
    }
  });

  // List Resource Templates Handler
  server.setRequestHandler(
    ListResourceTemplatesRequestSchema,
    async (request) => {
      const serverParams = await getMcpServers(
        namespaceUuid,
        includeInactiveServers,
      );
      const allTemplates: ResourceTemplate[] = [];
      const failedServers: string[] = [];

      // Track visited servers to detect circular references - reset on each call
      const visitedServers = new Set<string>();

      // Filter out self-referencing servers before processing
      // Extract forwarded headers from client request for servers that need them
      const forwardedHeadersByServer = handlerContext.clientRequestHeaders
        ? extractForwardedHeaders(
            handlerContext.clientRequestHeaders,
            serverParams,
          )
        : {};

      const validTemplateServers = Object.entries(serverParams).filter(
        ([uuid, params]) => {
          // Skip if we've already visited this server to prevent circular references
          if (visitedServers.has(uuid)) {
            logger.info(
              `Skipping already visited server in resource templates: ${params.name || uuid}`,
            );
            return false;
          }

          // Check if this server is the same instance to prevent self-referencing
          if (isSameServerInstance(params, uuid)) {
            logger.info(
              `Skipping self-referencing server in resource templates: ${params.name || uuid}`,
            );
            return false;
          }

          // Mark this server as visited
          visitedServers.add(uuid);
          return true;
        },
      );

      await Promise.allSettled(
        validTemplateServers.map(async ([uuid, params]) => {
          // Merge forwarded headers into server params for this session
          const effectiveParams = forwardedHeadersByServer[uuid]
            ? {
                ...params,
                headers: mergeHeaders(
                  params.headers,
                  forwardedHeadersByServer[uuid],
                ),
              }
            : params;

          let serverName = params.name || "";
          try {
            const { requestOptions, deadlineAt } = await operationOptions();
            const result =
              await executeMcpOperation<ListResourceTemplatesResult>({
                sessionId,
                serverUuid: uuid,
                params: effectiveParams,
                namespaceUuid,
                operation: "resources/templates/list",
                retryOnTransportLoss: true,
                deadlineAt,
                attempt: ({ client }) => {
                  const actualServerName =
                    client.getServerVersion()?.name || params.name || "";
                  if (
                    actualServerName === `metamcp-unified-${namespaceUuid}` ||
                    !client.getServerCapabilities()?.resources
                  )
                    return Promise.resolve({ resourceTemplates: [] });
                  serverName = params.name || actualServerName;
                  return client.request(
                    {
                      method: "resources/templates/list",
                      params: {
                        cursor: request.params?.cursor,
                        _meta: request.params?._meta,
                      },
                    },
                    ListResourceTemplatesResultSchema,
                    requestOptions,
                  );
                },
              });

            if (result.resourceTemplates) {
              const templatesWithSource = result.resourceTemplates.map(
                (template) => ({
                  ...template,
                  name: template.name || "",
                }),
              );
              allTemplates.push(...templatesWithSource);
            }
          } catch (error) {
            logger.error(
              `Error fetching resource templates from: ${serverName}`,
              error,
            );
            failedServers.push(serverName || uuid);
            return;
          }
        }),
      );

      if (failedServers.length > 0) {
        logger.error(
          `resources/templates/list DEGRADED for namespace ${namespaceUuid}: ${failedServers.length} backend server(s) failed (${failedServers.join(", ")}); returning ${allTemplates.length} templates`,
        );
      }

      return {
        resourceTemplates: allTemplates,
        nextCursor: request.params?.cursor,
      };
    },
  );

  const cleanup = async () => {
    listChangedSubscription?.unsubscribe();
    // Cleanup is now handled by the pool
    await mcpServerPool.cleanupSession(sessionId);
  };

  return { server, cleanup, internalSessionId: sessionId };
};
