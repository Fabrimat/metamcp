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
} from "./effective-surface";
import { type ListSource, loadCatalogListSources } from "./list-service";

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
    /\b(?:unknown|unrecognized|no such)\s+tool\b|\btool\s+not found\b/i.test(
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

  /** The catalog is read without discovery; failed eligibility cannot grant a route. */
  private async currentSurface(context: MetaMCPHandlerContext) {
    let sources: ListSource[];
    try {
      sources = await this.deps.loadSources(context);
    } catch {
      throw new CatalogUnavailableError();
    }
    const catalogs = await Promise.all(
      sources.map(async (source) => {
        if (!source.catalogSource) throw new CatalogUnavailableError();
        const { tools } = await this.deps.coordinator.getCatalog(
          source.catalogSource,
          {
            mode: "no-refresh",
          },
        );
        return { ...source, tools };
      }),
    );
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
  ): Promise<{
    route: ToolRoute;
    source?: ListSource;
  }> {
    const { sources, surface } = await this.currentSurface(context);
    if (
      surface.collisions.some((collision) => collision.effectiveName === name)
    )
      throw new ToolNameCollisionError(name);
    const route = surface.routes.get(name);
    if (!route || route.namespaceUuid !== context.namespaceUuid)
      throw new ToolRouteIneligibleError(name);
    if (route.kind === "admin") return { route };
    const source = sources.find((item) => item.serverUuid === route.serverUuid);
    if (!source?.catalogSource) throw new ToolRouteIneligibleError(name);
    return { route, source };
  }

  async callTool(
    request: CallToolRequest,
    context: MetaMCPHandlerContext,
  ): Promise<CallToolResult> {
    // Keep the presented effective name intact; the route owns the raw upstream name.
    const { route, source } = await this.resolveRoute(
      request.params.name,
      context,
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
    if (!source?.catalogSource)
      throw new ToolRouteIneligibleError(request.params.name);
    const catalogSource = source.catalogSource;
    const forwarded = context.clientRequestHeaders
      ? extractForwardedHeaders(context.clientRequestHeaders, {
          [route.serverUuid]: catalogSource.params,
        })[route.serverUuid]
      : undefined;
    const params = forwarded
      ? {
          ...catalogSource.params,
          headers: mergeHeaders(catalogSource.params.headers, forwarded),
        }
      : catalogSource.params;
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
      if (unknownTool(error, route.upstreamName))
        this.deps.coordinator.scheduleRefresh(catalogSource, "unknown_tool");
      throw error;
    }
  }
}

export const toolCatalogCallService = new ToolCatalogCallService({
  loadSources: loadCatalogListSources,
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
