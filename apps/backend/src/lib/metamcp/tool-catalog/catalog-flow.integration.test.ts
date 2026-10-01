import { randomUUID } from "node:crypto";

import {
  ErrorCode,
  McpError,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

const transport = vi.hoisted(() => ({
  request: vi.fn(),
  prepare: vi.fn(),
  onPrepared: vi.fn(),
}));

// Opt in only with a disposable local PostgreSQL endpoint, never DATABASE_URL.
// eslint-disable-next-line turbo/no-undeclared-env-vars
const databaseUrl = process.env.CATALOG_FLOW_TEST_DATABASE_URL;
if (databaseUrl) {
  const candidate = new URL(databaseUrl);
  if (
    !["postgres:", "postgresql:"].includes(candidate.protocol) ||
    !["localhost", "127.0.0.1", "[::1]"].includes(candidate.hostname) ||
    !/(?:test|disposable|catalog_flow)/i.test(candidate.pathname) ||
    ["postgres", "template0", "template1"].includes(
      candidate.pathname.slice(1).toLowerCase(),
    )
  ) {
    throw new Error(
      "CATALOG_FLOW_TEST_DATABASE_URL must point to a local disposable test database",
    );
  }
  if (process.env.DATABASE_URL) {
    const production = new URL(process.env.DATABASE_URL);
    const identity = (url: URL) =>
      `${url.hostname.toLowerCase()}:${url.port || "5432"}${url.pathname.toLowerCase()}`;
    if (identity(candidate) === identity(production))
      throw new Error(
        "CATALOG_FLOW_TEST_DATABASE_URL must differ from DATABASE_URL",
      );
  }
}
const schema = `catalog_flow_${randomUUID().replaceAll("-", "")}`;

vi.mock("../../../db", () => ({ db: {}, pool: {} }));
vi.mock("../mcp-server-pool", () => ({
  mcpServerPool: {
    withConnectionModeLease: async (
      _serverUuid: string,
      _userId: string | undefined,
      _mode: string,
      task: () => Promise<unknown>,
    ) => task(),
    evictIncompatibleConnectionsForKey: async () => undefined,
    getLegacySession: async () => ({
      client: { request: transport.request },
      cleanup: async () => undefined,
    }),
    getCredentialAwareSession: async (
      _sessionId: string,
      _serverUuid: string,
      params: unknown,
    ) => {
      const prepared = await transport.prepare(params);
      transport.onPrepared(prepared);
      return {
        client: {
          request: (...args: unknown[]) =>
            transport.request(
              args[0],
              prepared.params?.oauth_tokens?.access_token,
            ),
        },
        credentialUuid: prepared.credentialUuid,
        tokenGeneration: prepared.tokenGeneration,
        oauthUserId: (params as { oauth_user_id?: string }).oauth_user_id,
        cleanup: async () => undefined,
      };
    },
    invalidateCredentialConnections: async () => undefined,
    discardConnection: async () => undefined,
  },
}));
vi.mock("./legacy-projection", () => ({
  legacyToolProjection: { enqueue: vi.fn(async () => undefined) },
}));

import { OAuthSessionsRepository } from "../../../db/repositories/oauth-sessions.repo";
import { ToolCatalogRepository } from "../../../db/repositories/tool-catalogs.repo";
import { CredentialManager } from "../../oauth-upstream/credential-manager";
import { CredentialTransportRegistry } from "../../oauth-upstream/credential-transport-registry";
import { OAuthRefreshCoordinator } from "../../oauth-upstream/refresh-coordinator";
import type { MetaMCPHandlerContext } from "../metamcp-middleware/functional-middleware";
import { executeMcpOperation } from "../operation-executor";
import { CatalogAuthorizationLifecycle } from "./authorization-lifecycle";
import { ToolCatalogCallService } from "./call-service";
import {
  type CatalogSource,
  CatalogUnavailableError,
  ToolCatalogCoordinator,
} from "./coordinator";
import { resolveEffectiveToolSurface } from "./effective-surface";
import { subscribeToToolListChanges, ToolCatalogEvents } from "./events";
import { type ListSource, ToolCatalogListService } from "./list-service";
import { hashCompleteTools } from "./revision";

const railwayTool: Tool = { name: "deploy", inputSchema: { type: "object" } };
const statusTool: Tool = { name: "status", inputSchema: { type: "object" } };
const namespaceUuid = randomUUID();
const railwayUuid = randomUUID();
const reclaimUuid = randomUUID();
const context = {
  namespaceUuid,
  sessionId: "first-session",
} as MetaMCPHandlerContext;
const config = {
  writesEnabled: true,
  readsEnabled: true,
  directRoutingEnabled: true,
  listChangedEnabled: true,
  freshMs: 300_000,
  hardHorizonMs: 86_400_000,
  discoveryTimeoutMs: 5_000,
};

type Upstream = {
  pages: Tool[][];
  offline: boolean;
  requests: string[];
  authorizations: Array<string | undefined>;
  requiredAccessToken?: string;
  callError?: Error;
};

function catalogSource(source: ListSource): CatalogSource {
  if (!source.catalogSource) throw new Error("Expected catalog source");
  return source.catalogSource;
}

function createCatalogFlowHarness(pool: Pool, upstream: Upstream) {
  const repository = new ToolCatalogRepository(drizzle(pool));
  const events = new ToolCatalogEvents();
  const makeSource = (serverUuid: string, serverName: string): ListSource => {
    const revision = "integration-config";
    const snapshot = {
      metadata: {
        userId: null,
        serverConfigRevision: revision,
        authSurfaceRevision: 0,
        authorizationEpoch: `static:${revision}:0`,
        credentialGeneration: 0,
      },
      authMode: "static" as const,
      canonical: undefined,
      serverRevision: 1,
      mappingRevision: 1,
      eligible: true,
      requiresForwardedHeaders: false,
    };
    const catalogSource: CatalogSource = {
      ...snapshot,
      key: {
        namespaceUuid,
        mcpServerUuid: serverUuid,
        principalKey: `static:public:${serverUuid}`,
      },
      params: {
        uuid: serverUuid,
        name: serverName,
        description: "",
        type: "STDIO",
        stderr: "pipe",
        created_at: "2026-01-01",
        status: "ACTIVE",
      },
      sessionId: context.sessionId,
      revalidate: async () => snapshot,
    };
    return {
      namespaceUuid,
      serverUuid,
      serverName,
      mappings: [],
      catalogSource,
    };
  };
  const railway = makeSource(railwayUuid, "Railway");
  const reclaim = makeSource(reclaimUuid, "Reclaim");
  let sources = [railway];
  const loadSources = async () => sources;
  const makeService = () => {
    const coordinator = new ToolCatalogCoordinator({
      repository,
      pool,
      config: () => config,
      events,
    });
    const listService = new ToolCatalogListService({
      loadSources,
      coordinator,
      liveDiscovery: async () => {
        throw new Error("unexpected live discovery");
      },
      adminTools: () => [],
    });
    const callService = new ToolCatalogCallService({
      loadSources,
      coordinator,
      liveDiscovery: async () => {
        throw new Error("unexpected live discovery");
      },
      adminTools: () => [],
      adminContext: () => undefined,
      executeAdmin: async () => ({ content: [] }),
      execute: executeMcpOperation,
      options: async () => ({ timeout: 5_000 }),
    });
    return { coordinator, listService, callService };
  };
  return {
    repository,
    events,
    railway,
    reclaim,
    makeService,
    setSources: (next: ListSource[]) => {
      sources = next;
    },
    seed: async (source: ListSource, tools: Tool[]) => {
      const key = catalogSource(source).key;
      await repository.replaceCompleteCatalog(
        key,
        tools,
        hashCompleteTools(tools),
        catalogSource(source).metadata,
        new Date(),
      );
    },
    age: async (source: ListSource, milliseconds: number) => {
      await pool.query(
        "UPDATE tool_catalogs SET last_success_at = $1 WHERE mcp_server_uuid = $2",
        [new Date(Date.now() - milliseconds), source.serverUuid],
      );
    },
    upstream,
  };
}

describe.skipIf(!databaseUrl)(
  "catalog flow with real repository and PostgreSQL locks",
  () => {
    let admin: Pool;
    let pool: Pool;
    let created = false;
    let upstream: Upstream;
    let harness: ReturnType<typeof createCatalogFlowHarness>;
    const userId = "catalog-integration-user";
    const credentialUuid = randomUUID();
    const authorizationEpoch = randomUUID();

    beforeAll(async () => {
      admin = new Pool({ connectionString: databaseUrl, max: 1 });
      await admin.query(`CREATE SCHEMA "${schema}"`);
      created = true;
      pool = new Pool({
        connectionString: databaseUrl,
        options: `-c search_path=${schema}`,
        max: 8,
      });
      await pool.query(`CREATE TABLE tool_catalogs (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id text, principal_key text NOT NULL,
      namespace_uuid uuid NOT NULL, mcp_server_uuid uuid NOT NULL,
      tools jsonb, state text NOT NULL DEFAULT 'missing', catalog_hash text,
      last_success_at timestamptz, last_attempt_at timestamptz,
      server_config_revision text NOT NULL, auth_surface_revision bigint NOT NULL,
      authorization_epoch text NOT NULL, credential_generation bigint NOT NULL,
      failure_count integer NOT NULL DEFAULT 0, next_refresh_at timestamptz,
      row_version bigint NOT NULL DEFAULT 0,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE(namespace_uuid, mcp_server_uuid, principal_key)
    )`);
      await pool.query(`CREATE TABLE oauth_sessions (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      mcp_server_uuid uuid NOT NULL, user_id text NOT NULL,
      client_information jsonb NOT NULL DEFAULT '{}'::jsonb, tokens jsonb,
      code_verifier text, expected_state text, discovery_state jsonb,
      authorization_state text NOT NULL DEFAULT 'PENDING',
      token_generation integer NOT NULL DEFAULT 0,
      auth_surface_revision integer NOT NULL DEFAULT 0,
      authorization_epoch uuid, provider_subject text,
      tokens_issued_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE(mcp_server_uuid, user_id)
    )`);
    });
    beforeEach(async () => {
      vi.unstubAllEnvs();
      vi.stubEnv("MCP_OAUTH_EXECUTOR_MODE", "off");
      await pool.query("TRUNCATE tool_catalogs, oauth_sessions");
      upstream = {
        pages: [[railwayTool]],
        offline: false,
        requests: [],
        authorizations: [],
      };
      transport.prepare.mockReset().mockResolvedValue({});
      transport.onPrepared.mockReset();
      transport.request
        .mockReset()
        .mockImplementation(
          async (
            request: { method: string; params?: { cursor?: string } },
            accessToken?: string,
          ) => {
            upstream.requests.push(request.method);
            upstream.authorizations.push(accessToken);
            if (
              upstream.requiredAccessToken &&
              accessToken !== upstream.requiredAccessToken
            )
              throw new Error("upstream rejected stale OAuth credential");
            if (upstream.offline) throw new Error("offline");
            if (request.method === "tools/call") {
              if (upstream.callError) throw upstream.callError;
              return { content: [{ type: "text", text: "ok" }] };
            }
            return {
              tools: upstream.pages[Number(request.params?.cursor ?? 0)] ?? [],
              nextCursor:
                Number(request.params?.cursor ?? 0) + 1 < upstream.pages.length
                  ? String(Number(request.params?.cursor ?? 0) + 1)
                  : undefined,
            };
          },
        );
      harness = createCatalogFlowHarness(pool, upstream);
    });
    afterEach(() => vi.unstubAllEnvs());
    async function seedOAuth() {
      await pool.query(
        `INSERT INTO oauth_sessions (
        uuid, mcp_server_uuid, user_id, client_information, tokens,
        authorization_state, token_generation, auth_surface_revision,
        authorization_epoch
      ) VALUES ($1,$2,$3,$4,$5,'AUTHORIZED',7,1,$6)`,
        [
          credentialUuid,
          railwayUuid,
          userId,
          { client_id: "integration-client" },
          {
            access_token: "access-1",
            refresh_token: "refresh-1",
            token_type: "Bearer",
            expires_at: Date.now() - 1000,
          },
          authorizationEpoch,
        ],
      );
    }
    function oauthServices(fetchImpl: typeof fetch = vi.fn<typeof fetch>()) {
      const oauthRepository = new OAuthSessionsRepository();
      const database = drizzle(pool);
      const refreshCoordinator = new OAuthRefreshCoordinator({
        pool,
        repository: oauthRepository,
        transportRegistry: new CredentialTransportRegistry(),
        fetchImpl,
        resolveTokenContext: async () => ({
          tokenEndpoint: "https://provider.test/token",
          discovered: { token_endpoint_auth_methods_supported: ["none"] },
        }),
      });
      const getCanonical = async () => {
        const credential = await oauthRepository.findCredential(
          { mcp_server_uuid: railwayUuid, user_id: userId },
          database,
        );
        return (
          credential && {
            credentialUuid: credential.uuid,
            state: credential.authorization_state,
            authSurfaceRevision: credential.auth_surface_revision,
            authorizationEpoch: credential.authorization_epoch,
            tokenGeneration: credential.token_generation,
            providerSubject: credential.provider_subject,
          }
        );
      };
      const lifecycle = new CatalogAuthorizationLifecycle(
        refreshCoordinator,
        harness.repository,
        harness.events,
        getCanonical,
        async () => [namespaceUuid],
      );
      const credentialManager = new CredentialManager({
        repository: {
          findCredential: (key) =>
            oauthRepository.findCredential(key, database),
        },
        refreshCoordinator,
      });
      return {
        oauthRepository,
        refreshCoordinator,
        lifecycle,
        credentialManager,
        getCanonical,
      };
    }
    async function oauthSource(oauth: ReturnType<typeof oauthServices>) {
      const canonical = await oauth.getCanonical();
      if (!canonical?.authorizationEpoch)
        throw new Error("Expected OAuth grant");
      const snapshot = {
        ...catalogSource(harness.railway),
        authMode: "oauth" as const,
        canonical,
        metadata: {
          userId,
          serverConfigRevision: "integration-config",
          authSurfaceRevision: 1,
          authorizationEpoch: canonical.authorizationEpoch,
          credentialGeneration: canonical.tokenGeneration,
        },
      };
      const source: ListSource = {
        ...harness.railway,
        catalogSource: {
          ...snapshot,
          params: {
            ...snapshot.params,
            type: "STREAMABLE_HTTP",
            url: "https://upstream.test/mcp",
            oauth_required: true,
            oauth_user_id: userId,
          },
          key: {
            namespaceUuid,
            mcpServerUuid: railwayUuid,
            principalKey: `oauth:${credentialUuid}:${authorizationEpoch}`,
          },
          revalidate: async () => ({
            ...snapshot,
            canonical: await oauth.getCanonical(),
          }),
        },
      };
      return source;
    }
    afterAll(async () => {
      await pool?.end();
      try {
        if (created) await admin.query(`DROP SCHEMA "${schema}" CASCADE`);
      } finally {
        await admin?.end();
      }
    });

    it("keeps tools visible across outage, routes directly, and survives restart", async () => {
      const first = harness.makeService();
      expect(
        (await first.listService.listTools(context, undefined)).tools,
      ).toHaveLength(1);
      upstream.offline = true;
      await harness.age(harness.railway, 301_000);
      expect(
        (await first.listService.listTools(context, undefined)).tools,
      ).toHaveLength(1);
      await first.coordinator.flushRefresh(catalogSource(harness.railway).key);
      const restarted = harness.makeService();
      expect(
        (await restarted.listService.listTools(context, undefined)).tools,
      ).toHaveLength(1);
      upstream.offline = false;
      upstream.requests.length = 0;
      await restarted.callService.callTool(
        {
          method: "tools/call",
          params: { name: "Railway__deploy", arguments: {} },
        },
        context,
      );
      expect(upstream.requests).toEqual(["tools/call"]);
    });

    it("single-flights simultaneous refresh across separate service instances", async () => {
      const first = harness.makeService();
      const second = harness.makeService();
      const [left, right] = await Promise.all([
        first.listService.listTools(context, undefined),
        second.listService.listTools(
          { ...context, sessionId: "second-session" },
          undefined,
        ),
      ]);
      expect(left.tools).toEqual([{ ...railwayTool, name: "Railway__deploy" }]);
      expect(right.tools).toEqual(left.tools);
      expect(
        upstream.requests.filter((method) => method === "tools/list"),
      ).toHaveLength(1);
    });

    it("single-flights simultaneous OAuth credential rotation across coordinators", async () => {
      await seedOAuth();
      const post = vi.fn(async () =>
        Response.json({
          access_token: "access-2",
          refresh_token: "refresh-2",
          token_type: "Bearer",
          expires_in: 3600,
        }),
      );
      const first = oauthServices(post);
      const second = oauthServices(post);
      const input = {
        key: { mcp_server_uuid: railwayUuid, user_id: userId },
        expectedGeneration: 7,
        deadlineAt: Date.now() + 10_000,
        reason: "proactive" as const,
      };
      const results = await Promise.all([
        first.refreshCoordinator.refresh(input),
        second.refreshCoordinator.refresh(input),
      ]);
      expect(results.map((result) => result.kind).sort()).toEqual([
        "already_current",
        "refreshed",
      ]);
      expect(post).toHaveBeenCalledOnce();
      const restarted = oauthServices();
      const prepared = await restarted.credentialManager.prepare({
        params: {
          uuid: railwayUuid,
          name: "Railway",
          description: "",
          type: "STREAMABLE_HTTP",
          url: "https://upstream.test/mcp",
          stderr: "pipe",
          created_at: "2026-01-01",
          status: "ACTIVE",
          oauth_required: true,
          oauth_user_id: userId,
        },
        deadlineAt: Date.now() + 5_000,
        refreshWindowMs: 0,
      });
      expect(prepared.params.oauth_tokens?.access_token).toBe("access-2");
      expect(prepared.params.oauth_tokens?.refresh_token).toBe("refresh-2");
      expect(prepared.tokenGeneration).toBe(8);
    });

    it("uses the real executor for paginated OAuth discovery and a direct post-restart call with the persisted rotated credential", async () => {
      await seedOAuth();
      vi.stubEnv("MCP_OAUTH_EXECUTOR_MODE", "all");
      upstream.pages = [[railwayTool], [statusTool]];
      upstream.requiredAccessToken = "access-2";
      const post = vi.fn(async () =>
        Response.json({
          access_token: "access-2",
          refresh_token: "refresh-2",
          token_type: "Bearer",
          expires_in: 3600,
        }),
      );
      const firstOAuth = oauthServices(post);
      const source = await oauthSource(firstOAuth);
      const coordinator = harness.makeService().coordinator;
      const loadSources = async () => [source];
      const listService = new ToolCatalogListService({
        loadSources,
        coordinator,
        liveDiscovery: async () => {
          throw new Error("unexpected live discovery");
        },
        adminTools: () => [],
      });
      transport.prepare.mockImplementation((params) =>
        firstOAuth.credentialManager.prepare({
          params,
          deadlineAt: Date.now() + 5_000,
          refreshWindowMs: 60_000,
        }),
      );
      expect((await listService.listTools(context, undefined)).tools).toEqual([
        { ...railwayTool, name: "Railway__deploy" },
        { ...statusTool, name: "Railway__status" },
      ]);
      expect(upstream.requests).toEqual(["tools/list", "tools/list"]);
      expect(post).toHaveBeenCalledOnce();
      expect(transport.onPrepared).toHaveBeenCalledWith(
        expect.objectContaining({
          params: expect.objectContaining({
            oauth_tokens: expect.objectContaining({ access_token: "access-2" }),
          }),
        }),
      );

      const restartedOAuth = oauthServices();
      transport.prepare.mockImplementation((params) =>
        restartedOAuth.credentialManager.prepare({
          params,
          deadlineAt: Date.now() + 5_000,
          refreshWindowMs: 0,
        }),
      );
      const restartedCoordinator = harness.makeService().coordinator;
      const callService = new ToolCatalogCallService({
        loadSources,
        coordinator: restartedCoordinator,
        liveDiscovery: async () => {
          throw new Error("unexpected live discovery");
        },
        adminTools: () => [],
        adminContext: () => undefined,
        executeAdmin: async () => ({ content: [] }),
        execute: executeMcpOperation,
        options: async () => ({ timeout: 5_000 }),
      });
      await callService.callTool(
        {
          method: "tools/call",
          params: { name: "Railway__deploy", arguments: {} },
        },
        { ...context, sessionId: "restarted-session" },
      );
      expect(upstream.requests).toEqual([
        "tools/list",
        "tools/list",
        "tools/call",
      ]);
      expect(upstream.authorizations).toEqual([
        "access-2",
        "access-2",
        "access-2",
      ]);
      expect(transport.onPrepared).toHaveBeenLastCalledWith(
        expect.objectContaining({
          tokenGeneration: 8,
          params: expect.objectContaining({
            oauth_tokens: expect.objectContaining({ access_token: "access-2" }),
          }),
        }),
      );
      expect(post).toHaveBeenCalledOnce();
    });

    it("hides a catalog immediately after terminal OAuth revocation", async () => {
      await seedOAuth();
      const oauth = oauthServices();
      const source = await oauthSource(oauth);
      await harness.seed(source, [railwayTool]);
      const coordinator = harness.makeService().coordinator;
      const listService = new ToolCatalogListService({
        loadSources: async () =>
          (await oauth.getCanonical())?.state === "AUTHORIZED" ? [source] : [],
        coordinator,
        liveDiscovery: async () => {
          throw new Error("unexpected discovery");
        },
        adminTools: () => [],
      });
      expect(
        (await listService.listTools(context, undefined)).tools,
      ).toHaveLength(1);
      await expect(
        oauth.lifecycle.markTerminal({
          key: { mcp_server_uuid: railwayUuid, user_id: userId },
          observedGeneration: 7,
          deadlineAt: Date.now() + 5_000,
          reason: "revoked",
        }),
      ).resolves.toMatchObject({ kind: "terminal" });
      expect((await listService.listTools(context, undefined)).tools).toEqual(
        [],
      );
      expect(
        await harness.repository.findByKey(catalogSource(source).key),
      ).toMatchObject({
        state: "invalidated",
      });
      expect(upstream.requests).toEqual([]);
    });

    it("commits a successful empty catalog", async () => {
      await harness.seed(harness.railway, [railwayTool]);
      upstream.pages = [[]];
      const service = harness.makeService();
      await service.coordinator.forceRefresh(catalogSource(harness.railway));
      expect(
        await harness.repository.findByKey(catalogSource(harness.railway).key),
      ).toMatchObject({
        state: "fresh",
        tools: [],
        failure_count: 0,
        next_refresh_at: null,
      });
      expect(
        (await service.listService.listTools(context, undefined)).tools,
      ).toEqual([]);
    });

    it("omits both owners of an exposed-name collision", async () => {
      harness.setSources([harness.railway, harness.reclaim]);
      harness.railway.mappings.push({
        toolName: "deploy",
        overrideName: "shared",
      });
      harness.reclaim.mappings.push({
        toolName: "deploy",
        overrideName: "shared",
      });
      await harness.seed(harness.railway, [railwayTool]);
      await harness.seed(harness.reclaim, [railwayTool]);
      // Identical override names still carry distinct server prefixes.
      harness.reclaim.serverName = "Railway";
      const service = harness.makeService();
      expect(
        (await service.listService.listTools(context, undefined)).tools,
      ).toEqual([]);
      expect(
        resolveEffectiveToolSurface([
          { ...harness.railway, tools: [railwayTool] },
          { ...harness.reclaim, tools: [railwayTool] },
        ]).collisions,
      ).toHaveLength(1);
      await expect(
        service.callService.callTool(
          {
            method: "tools/call",
            params: { name: "Railway__shared", arguments: {} },
          },
          context,
        ),
      ).rejects.toMatchObject({ name: "ToolNameCollisionError" });
    });

    it("rejects a catalog beyond the 24-hour hard horizon", async () => {
      await harness.seed(harness.railway, [railwayTool]);
      await harness.age(harness.railway, 86_400_001);
      upstream.offline = true;
      await expect(
        harness.makeService().listService.listTools(context, undefined),
      ).rejects.toBeInstanceOf(CatalogUnavailableError);
    });

    it("preserves InvalidParams and schedules one refresh for an unknown tool", async () => {
      await harness.seed(harness.railway, [railwayTool]);
      upstream.callError = new McpError(
        ErrorCode.InvalidParams,
        "unknown tool",
      );
      const service = harness.makeService();
      const schedule = vi.spyOn(service.coordinator, "scheduleRefresh");
      await expect(
        service.callService.callTool(
          {
            method: "tools/call",
            params: { name: "Railway__deploy", arguments: {} },
          },
          context,
        ),
      ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });
      expect(schedule).toHaveBeenCalledOnce();
      expect(
        upstream.requests.filter((method) => method === "tools/call"),
      ).toHaveLength(1);
    });

    it("emits one list_changed for one effective hash change", async () => {
      const service = harness.makeService();
      const initial = await service.listService.listEffectiveTools(
        context,
        undefined,
        { mode: "serve" },
      );
      const send = vi.fn(async () => undefined);
      const subscription = subscribeToToolListChanges({
        events: harness.events,
        namespaceUuid,
        listToolsNoRefresh: () =>
          service.listService.listEffectiveTools(context, undefined, {
            mode: "no-refresh",
          }),
        sendToolListChanged: send,
      });
      subscription.recordReturnedHash(initial.hash);
      upstream.pages = [[railwayTool, statusTool]];
      await service.coordinator.forceRefresh(catalogSource(harness.railway));
      await vi.waitFor(() => expect(send).toHaveBeenCalledOnce());
      expect(
        (await service.listService.listTools(context, undefined)).tools.map(
          (tool) => tool.name,
        ),
      ).toEqual(["Railway__deploy", "Railway__status"]);
      subscription.unsubscribe();
    });
  },
);
