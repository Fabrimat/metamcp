import {
  type ListToolsResult,
  ListToolsResultSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";
import { and, eq } from "drizzle-orm";

import logger from "@/utils/logger";

import { db } from "../../../db/index";
import {
  mcpServersTable,
  namespaceServerMappingsTable,
  namespaceToolMappingsTable,
  toolsTable,
} from "../../../db/schema";
import { getAdminToolsContext } from "../../admin-mcp/admin-session-context";
import { getAdminToolsForMcp } from "../../admin-mcp/tools-registry";
import {
  type CanonicalAuthorizationSnapshot,
  getCanonicalAuthorization,
} from "../../oauth-upstream/credential-manager";
import { getMcpServers } from "../fetch-metamcp";
import { extractForwardedHeaders, mergeHeaders } from "../header-forwarding";
import type { MetaMCPHandlerContext } from "../metamcp-middleware/functional-middleware";
import { executeMcpOperation } from "../operation-executor";
import {
  type CatalogSnapshot,
  type CatalogSource,
  CatalogUnavailableError,
  toolCatalogCoordinator,
} from "./coordinator";
import { discoverCompleteToolCatalog } from "./discovery";
import {
  type RawCatalogSource,
  resolveEffectiveToolSurface,
  type ToolMapping,
} from "./effective-surface";
import { buildCatalogIdentity, type CatalogAuthMode } from "./policy";
import { computeServerConfigRevision } from "./revision";

export interface ListSource extends Omit<RawCatalogSource, "tools"> {
  catalogSource?: CatalogSource;
  /** Forwarded request identity has no persistent principal key yet. */
  liveParams?: ServerParameters;
}

type Dependencies = {
  loadSources(context: MetaMCPHandlerContext): Promise<ListSource[]>;
  coordinator: Pick<
    typeof toolCatalogCoordinator,
    "getCatalog" | "ingestCompleteCatalog"
  >;
  liveDiscovery(
    source: ListSource,
    context: MetaMCPHandlerContext,
    requestMeta: Record<string, unknown> | undefined,
  ): Promise<Tool[]>;
  adminTools(context: MetaMCPHandlerContext): Tool[];
};

/** A missing OAuth row never changes a server back into a static source. */
export function catalogAuthMode(
  params: ServerParameters,
  canonical: CanonicalAuthorizationSnapshot | undefined,
): CatalogAuthMode | undefined {
  if (
    params.oauth_required !== false ||
    canonical ||
    params.oauth_credential_uuid
  ) {
    return canonical?.state === "AUTHORIZED" && canonical.authorizationEpoch
      ? "oauth"
      : undefined;
  }
  return "static";
}

/** Load only active namespace mappings, then re-read these facts before a catalog is served. */
export async function loadCatalogListSources(
  context: MetaMCPHandlerContext,
): Promise<ListSource[]> {
  const servers = await getMcpServers(context.namespaceUuid);
  const mappings = await db
    .select({
      serverUuid: namespaceServerMappingsTable.mcp_server_uuid,
      serverRevision: mcpServersTable.config_revision,
      mappingRevision: namespaceServerMappingsTable.config_revision,
    })
    .from(namespaceServerMappingsTable)
    .innerJoin(
      mcpServersTable,
      eq(mcpServersTable.uuid, namespaceServerMappingsTable.mcp_server_uuid),
    )
    .where(
      and(
        eq(namespaceServerMappingsTable.namespace_uuid, context.namespaceUuid),
        eq(namespaceServerMappingsTable.status, "ACTIVE"),
      ),
    );
  const toolMappings = await db
    .select({
      serverUuid: namespaceToolMappingsTable.mcp_server_uuid,
      toolUuid: toolsTable.uuid,
      toolName: toolsTable.name,
      status: namespaceToolMappingsTable.status,
      overrideName: namespaceToolMappingsTable.override_name,
      overrideTitle: namespaceToolMappingsTable.override_title,
      overrideDescription: namespaceToolMappingsTable.override_description,
      overrideAnnotations: namespaceToolMappingsTable.override_annotations,
    })
    .from(namespaceToolMappingsTable)
    .innerJoin(
      toolsTable,
      eq(toolsTable.uuid, namespaceToolMappingsTable.tool_uuid),
    )
    .where(
      eq(namespaceToolMappingsTable.namespace_uuid, context.namespaceUuid),
    );

  if (mappings.length > 0 && Object.keys(servers).length === 0)
    throw new CatalogUnavailableError();
  const result: ListSource[] = [];
  for (const mapping of mappings) {
    const fetchedParams = servers[mapping.serverUuid];
    if (!fetchedParams) continue;
    const userId =
      context.auth?.oauthUserId ??
      context.auth?.apiKeyUserId ??
      fetchedParams.oauth_user_id ??
      null;
    const params =
      userId && userId !== fetchedParams.oauth_user_id
        ? {
            ...fetchedParams,
            oauth_user_id: userId,
            oauth_tokens: null,
            oauth_credential_uuid: undefined,
            oauth_token_generation: undefined,
            oauth_authorization_state: undefined,
          }
        : fetchedParams;
    const canonical = userId
      ? await getCanonicalAuthorization({
          mcpServerUuid: mapping.serverUuid,
          userId,
        })
      : undefined;
    const authMode = catalogAuthMode(params, canonical);
    if (!authMode) continue;
    const requiresForwardedHeaders =
      Object.keys(params.forward_headers ?? {}).length > 0;
    const serverConfigRevision = computeServerConfigRevision({
      serverRevision: mapping.serverRevision,
      mappingRevision: mapping.mappingRevision,
      type: params.type,
      name: params.name,
      url: params.url ?? null,
      command: params.command ?? null,
      args: params.args ?? [],
      forwardHeaders: params.forward_headers ?? {},
    });
    const snapshot: CatalogSnapshot = {
      metadata: {
        userId,
        serverConfigRevision,
        authSurfaceRevision: canonical?.authSurfaceRevision ?? 0,
        authorizationEpoch:
          canonical?.authorizationEpoch ?? `static:${serverConfigRevision}:0`,
        credentialGeneration: canonical?.tokenGeneration ?? 0,
      },
      authMode,
      canonical,
      serverRevision: mapping.serverRevision,
      mappingRevision: mapping.mappingRevision,
      eligible: true,
      requiresForwardedHeaders,
    };
    const key = buildCatalogIdentity({
      namespaceUuid: context.namespaceUuid,
      serverUuid: mapping.serverUuid,
      userId,
      canonical,
      requiresForwardedHeaders,
      authMode,
    });
    const currentToolMappings: ToolMapping[] = toolMappings
      .filter((toolMapping) => toolMapping.serverUuid === mapping.serverUuid)
      .map(
        ({
          toolName,
          toolUuid,
          status,
          overrideName,
          overrideTitle,
          overrideDescription,
          overrideAnnotations,
        }) => ({
          toolName,
          toolUuid,
          status,
          overrideName,
          overrideTitle,
          overrideDescription,
          overrideAnnotations,
        }),
      );
    const source: ListSource = {
      namespaceUuid: context.namespaceUuid,
      serverUuid: mapping.serverUuid,
      serverName: params.name,
      mappings: currentToolMappings,
    };
    if (key === "bypass") {
      source.liveParams = params;
    } else {
      source.catalogSource = {
        ...snapshot,
        key,
        params,
        sessionId: context.sessionId,
        revalidate: async () => {
          const current = await loadCatalogListSources(context);
          const currentSource = current.find(
            (item) => item.serverUuid === mapping.serverUuid,
          )?.catalogSource;
          return currentSource?.key.principalKey === key.principalKey
            ? currentSource
            : { ...snapshot, eligible: false };
        },
      };
    }
    result.push(source);
  }
  return result;
}

export class ToolCatalogListService {
  constructor(private readonly deps: Dependencies) {}

  async listTools(
    context: MetaMCPHandlerContext,
    requestMeta: Record<string, unknown> | undefined,
  ): Promise<ListToolsResult> {
    const surface = await this.listEffectiveTools(context, requestMeta, {
      mode: "serve",
    });
    return { tools: surface.tools };
  }

  /** Recompute a visible surface; notification mode bounds live forwarded discovery. */
  async listEffectiveTools(
    context: MetaMCPHandlerContext,
    requestMeta: Record<string, unknown> | undefined,
    options: { mode: "serve" | "no-refresh" | "notification" },
  ): Promise<{ tools: Tool[]; hash: string }> {
    let sources: ListSource[];
    try {
      sources = await this.deps.loadSources(context);
    } catch {
      throw new CatalogUnavailableError();
    }
    const catalogs: RawCatalogSource[] = [];
    let failures = 0;
    let readFailure = false;
    let servableCatalogCount = 0;
    await Promise.all(
      sources.map(async (source) => {
        try {
          if (!source.catalogSource && options.mode === "no-refresh")
            throw new CatalogUnavailableError();
          const tools = source.catalogSource
            ? (
                await this.deps.coordinator.getCatalog(source.catalogSource, {
                  mode:
                    options.mode === "notification"
                      ? "no-refresh"
                      : options.mode,
                })
              ).tools
            : await this.deps.liveDiscovery(source, context, requestMeta);
          servableCatalogCount++;
          catalogs.push({ ...source, tools });
        } catch (error) {
          failures++;
          if (
            options.mode === "notification" &&
            source.catalogSource &&
            !(error instanceof CatalogUnavailableError)
          )
            readFailure = true;
          logger.error("Tool catalog source unavailable", {
            namespaceUuid: context.namespaceUuid,
            serverUuid: source.serverUuid,
          });
        }
      }),
    );
    if (
      readFailure ||
      (options.mode === "no-refresh" && failures > 0) ||
      (options.mode === "serve" && servableCatalogCount === 0 && failures > 0)
    )
      throw new CatalogUnavailableError();
    const surface = resolveEffectiveToolSurface(
      catalogs,
      this.deps.adminTools(context),
      context.namespaceUuid,
    );
    for (const collision of surface.collisions) {
      logger.error("Tool name collision", {
        namespaceUuid: context.namespaceUuid,
        collision,
      });
    }
    return { tools: surface.tools, hash: surface.hash };
  }

  async captureLiveSources(
    context: MetaMCPHandlerContext,
  ): Promise<Map<string, ListSource>> {
    return new Map(
      (await this.deps.loadSources(context)).map((source) => [
        source.serverUuid,
        source,
      ]),
    );
  }

  /** Share the caller-specific discovery path with direct routing for uncacheable sources. */
  async discoverLiveSource(
    source: ListSource,
    context: MetaMCPHandlerContext,
    requestMeta: Record<string, unknown> | undefined,
  ): Promise<Tool[]> {
    return this.deps.liveDiscovery(source, context, requestMeta);
  }

  async ingestLiveDiscovery(
    source: ListSource | undefined,
    tools: Tool[],
  ): Promise<void> {
    if (source?.catalogSource)
      await this.deps.coordinator.ingestCompleteCatalog(
        source.catalogSource,
        tools,
      );
  }
}

export const toolCatalogListService = new ToolCatalogListService({
  loadSources: loadCatalogListSources,
  coordinator: toolCatalogCoordinator,
  liveDiscovery: async (source, context, requestMeta) => {
    if (!source.liveParams) throw new CatalogUnavailableError();
    const forwarded = context.clientRequestHeaders
      ? extractForwardedHeaders(context.clientRequestHeaders, {
          [source.serverUuid]: source.liveParams,
        })[source.serverUuid]
      : undefined;
    const params = forwarded
      ? {
          ...source.liveParams,
          headers: mergeHeaders(source.liveParams.headers, forwarded),
        }
      : source.liveParams;
    // The shared executor is still mandatory for identity-dependent live discovery.
    const deadlineAt = Date.now() + 15_000;
    return executeMcpOperation({
      operation: "tools/list",
      sessionId: context.sessionId,
      namespaceUuid: context.namespaceUuid,
      serverUuid: source.serverUuid,
      params,
      deadlineAt,
      retryOnTransportLoss: true,
      attempt: ({ client }) =>
        discoverCompleteToolCatalog({
          deadlineAt,
          requestPage: (cursor, signal) =>
            client.request(
              {
                method: "tools/list",
                params: { ...(cursor ? { cursor } : {}), _meta: requestMeta },
              },
              ListToolsResultSchema,
              { signal, timeout: Math.max(1, deadlineAt - Date.now()) },
            ),
        }),
    });
  },
  adminTools: (context) => {
    const admin = getAdminToolsContext(context.sessionId);
    return admin?.enabled && admin.userId ? getAdminToolsForMcp() : [];
  },
});
