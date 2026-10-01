import type { RequestOptions } from "@modelcontextprotocol/sdk/shared/protocol.js";
import {
  type CallToolRequest,
  type CallToolResult,
  CompatibilityCallToolResultSchema,
  ErrorCode,
  McpError,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";

import { getAdminToolsContext } from "../../admin-mcp/admin-session-context";
import {
  executeAdminTool,
  getAdminToolsForMcp,
} from "../../admin-mcp/tools-registry";
import { configService } from "../../config.service";
import { extractForwardedHeaders, mergeHeaders } from "../header-forwarding";
import type { MetaMCPHandlerContext } from "../metamcp-middleware/functional-middleware";
import { executeMcpOperation } from "../operation-executor";
import { CatalogUnavailableError, toolCatalogCoordinator } from "./coordinator";
import {
  resolveEffectiveToolSurface,
  type ToolRoute,
  toolServerPrefix,
} from "./effective-surface";
import {
  type ListSource,
  loadCatalogListSources,
  toolCatalogListService,
} from "./list-service";

export class ToolRouteIneligibleError extends Error {
  constructor(name: string) {
    super(`Unknown tool: ${name}`);
    this.name = "ToolRouteIneligibleError";
  }
}

export class ToolNameCollisionError extends ToolRouteIneligibleError {
  constructor(name: string) {
    super(name);
    this.name = "ToolNameCollisionError";
    this.message = `Tool name collision: ${name}`;
  }
}

type Dependencies = {
  loadSources(context: MetaMCPHandlerContext): Promise<ListSource[]>;
  liveDiscovery(
    source: ListSource,
    context: MetaMCPHandlerContext,
    requestMeta: Record<string, unknown> | undefined,
  ): Promise<Tool[]>;
  coordinator: Pick<
    typeof toolCatalogCoordinator,
    "getCatalog" | "scheduleRefresh"
  >;
  adminTools(context: MetaMCPHandlerContext): Tool[];
  adminContext(
    sessionId: string,
  ): { enabled: boolean; userId?: string | null } | undefined;
  executeAdmin(
    name: string,
    userId: string,
    args: unknown,
  ): Promise<CallToolResult>;
  execute: typeof executeMcpOperation;
  options(): Promise<RequestOptions>;
};

function unknownTool(error: unknown, upstreamName: string): boolean {
  if (!(error instanceof McpError) || error.code !== ErrorCode.InvalidParams)
    return false;
  const message = error.message.toLowerCase();
  const name = upstreamName.toLowerCase();
  return (
    /\b(?:unknown|unrecognized|no such)\s+tool\s*(?::|$)|\btool\s+not found\b/i.test(
      message,
    ) ||
    [
      `tool ${name} not found`,
      `tool '${name}' not found`,
      `tool "${name}" not found`,
      `tool ${name} does not exist`,
      `tool '${name}' does not exist`,
      `tool "${name}" does not exist`,
    ].some((phrase) => message.includes(phrase))
  );
}

export class ToolCatalogCallService {
  constructor(private readonly deps: Dependencies) {}

  /** Resolve the current sources that could expose this effective name. */
  private async currentSurface(
    name: string,
    context: MetaMCPHandlerContext,
    requestMeta?: Record<string, unknown>,
  ) {
    let sources: ListSource[];
    try {
      sources = await this.deps.loadSources(context);
    } catch {
      throw new CatalogUnavailableError();
    }
    // Every exposed upstream name has this exact prefix, including overrides.
    // Keep all sources sharing it so ambiguous names still fail closed.
    const candidates = sources.filter((source) =>
      name.startsWith(`${toolServerPrefix(source.serverName)}__`),
    );
    const results = await Promise.allSettled(
      candidates.map(async (source) => {
        const tools = source.catalogSource
          ? (
              await this.deps.coordinator.getCatalog(source.catalogSource, {
                mode: "no-refresh",
              })
            ).tools
          : await this.deps.liveDiscovery(source, context, requestMeta);
        return { ...source, tools };
      }),
    );
    const catalogs = results
      .filter(
        (
          result,
        ): result is PromiseFulfilledResult<ListSource & { tools: Tool[] }> =>
          result.status === "fulfilled",
      )
      .map((result) => result.value);
    if (
      catalogs.length === 0 &&
      results.some((result) => result.status === "rejected")
    )
      throw new CatalogUnavailableError();
    return {
      sources,
      surface: resolveEffectiveToolSurface(
        catalogs,
        this.deps.adminTools(context),
        context.namespaceUuid,
      ),
    };
  }

  async resolveRoute(
    name: string,
    context: MetaMCPHandlerContext,
    requestMeta?: Record<string, unknown>,
  ): Promise<{
    route: ToolRoute;
    source?: ListSource;
  }> {
    const { sources, surface } = await this.currentSurface(
      name,
      context,
      requestMeta,
    );
    if (
      surface.collisions.some((collision) => collision.effectiveName === name)
    )
      throw new ToolNameCollisionError(name);
    const route = surface.routes.get(name);
    if (!route || route.namespaceUuid !== context.namespaceUuid)
      throw new ToolRouteIneligibleError(name);
    if (route.kind === "admin") return { route };
    const source = sources.find((item) => item.serverUuid === route.serverUuid);
    if (!source?.catalogSource && !source?.liveParams)
      throw new ToolRouteIneligibleError(name);
    return { route, source };
  }

  async callTool(
    request: CallToolRequest,
    context: MetaMCPHandlerContext,
    onSelectedRoute?: (identity: {
      mcpServerUuid?: string;
      mcpServerName?: string;
    }) => void,
  ): Promise<CallToolResult> {
    // Keep the presented effective name intact; the route owns the raw upstream name.
    const { route, source } = await this.resolveRoute(
      request.params.name,
      context,
      request.params._meta,
    );
    onSelectedRoute?.(
      route.kind === "upstream"
        ? { mcpServerUuid: route.serverUuid, mcpServerName: source?.serverName }
        : {},
    );
    if (route.kind === "admin") {
      const admin = this.deps.adminContext(context.sessionId);
      if (!admin?.enabled || !admin.userId)
        throw new ToolRouteIneligibleError(request.params.name);
      return this.deps.executeAdmin(
        route.effectiveName,
        admin.userId,
        request.params.arguments,
      );
    }
    if (!source?.catalogSource && !source?.liveParams)
      throw new ToolRouteIneligibleError(request.params.name);
    const catalogSource = source.catalogSource;
    const sourceParams = catalogSource?.params ?? source.liveParams;
    if (!sourceParams) throw new ToolRouteIneligibleError(request.params.name);
    const forwarded = context.clientRequestHeaders
      ? extractForwardedHeaders(context.clientRequestHeaders, {
          [route.serverUuid]: sourceParams,
        })[route.serverUuid]
      : undefined;
    const params = forwarded
      ? {
          ...sourceParams,
          headers: mergeHeaders(sourceParams.headers, forwarded),
        }
      : sourceParams;
    const requestOptions = await this.deps.options();
    const deadlineAt =
      Date.now() +
      (requestOptions.maxTotalTimeout ?? requestOptions.timeout ?? 15_000);
    try {
      return (await this.deps.execute({
        operation: "tools/call",
        sessionId: context.sessionId,
        namespaceUuid: context.namespaceUuid,
        serverUuid: route.serverUuid,
        params,
        deadlineAt,
        retryOnTransportLoss: false,
        attempt: ({ client }) =>
          client.request(
            {
              method: "tools/call",
              params: {
                name: route.upstreamName,
                arguments: request.params.arguments ?? {},
                _meta: request.params._meta,
              },
            },
            CompatibilityCallToolResultSchema,
            requestOptions,
          ),
      })) as CallToolResult;
    } catch (error) {
      if (catalogSource && unknownTool(error, route.upstreamName))
        this.deps.coordinator.scheduleRefresh(catalogSource, "unknown_tool");
      throw error;
    }
  }
}

export const toolCatalogCallService = new ToolCatalogCallService({
  loadSources: loadCatalogListSources,
  liveDiscovery: (source, context, requestMeta) =>
    toolCatalogListService.discoverLiveSource(source, context, requestMeta),
  coordinator: toolCatalogCoordinator,
  adminTools: (context) => {
    const admin = getAdminToolsContext(context.sessionId);
    return admin?.enabled && admin.userId ? getAdminToolsForMcp() : [];
  },
  adminContext: getAdminToolsContext,
  executeAdmin: executeAdminTool,
  execute: executeMcpOperation,
  options: async () => {
    const [resetTimeoutOnProgress, timeout, maxTotalTimeout] =
      await Promise.all([
        configService.getMcpResetTimeoutOnProgress(),
        configService.getMcpTimeout(),
        configService.getMcpMaxTotalTimeout(),
      ]);
    return { resetTimeoutOnProgress, timeout, maxTotalTimeout };
  },
});
