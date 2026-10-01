import { describe, expect, it, vi } from "vitest";

vi.mock("../../../db", () => ({ pool: {} }));
vi.mock("../../../db/index", () => ({ db: { select: vi.fn() }, pool: {} }));
vi.mock("../fetch-metamcp", () => ({ getMcpServers: vi.fn() }));
vi.mock("../../oauth-upstream/credential-manager", () => ({
  getCanonicalAuthorization: vi.fn(),
}));
vi.mock("../../../db/repositories/tool-catalogs.repo", () => ({
  toolCatalogsRepository: {},
}));
vi.mock("../operation-executor", () => ({ executeMcpOperation: vi.fn() }));
vi.mock("./legacy-projection", () => ({
  legacyToolProjection: { enqueue: vi.fn() },
}));
vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn() },
}));

import type { Tool } from "@modelcontextprotocol/sdk/types.js";

import { db } from "../../../db/index";
import { getCanonicalAuthorization } from "../../oauth-upstream/credential-manager";
import { getMcpServers } from "../fetch-metamcp";
import type { MetaMCPHandlerContext } from "../metamcp-middleware/functional-middleware";
import { CatalogUnavailableError } from "./coordinator";
import { subscribeToToolListChanges, ToolCatalogEvents } from "./events";
import {
  catalogAuthMode,
  type ListSource,
  loadCatalogListSources,
  ToolCatalogListService,
} from "./list-service";
import { hashCompleteTools } from "./revision";

const tool: Tool = { name: "search", inputSchema: { type: "object" } };
const context: MetaMCPHandlerContext = {
  namespaceUuid: "namespace-a",
  sessionId: "session-a",
  endpointName: "endpoint",
};

function fixture() {
  const source: ListSource = {
    namespaceUuid: "namespace-a",
    serverUuid: "server-a",
    serverName: "Search",
    mappings: [],
    catalogSource: {} as never,
  };
  const getCatalog = vi.fn(
    async (
      _source: NonNullable<ListSource["catalogSource"]>,
    ): Promise<{ tools: Tool[]; state: "fresh" | "stale" }> => ({
      tools: [tool],
      state: "fresh",
    }),
  );
  const ingestCompleteCatalog = vi.fn(async () => undefined);
  const loadSources = vi.fn(async () => [source]);
  const liveDiscovery = vi.fn(async () => [tool]);
  const service = new ToolCatalogListService({
    loadSources,
    coordinator: { getCatalog, ingestCompleteCatalog },
    liveDiscovery,
    adminTools: () => [],
  });
  return { service, getCatalog, loadSources, liveDiscovery, source };
}

describe("ToolCatalogListService", () => {
  it("uses the request principal and excludes a missing required OAuth grant", async () => {
    const rows = [
      [{ serverUuid: "server-a", serverRevision: 4, mappingRevision: 2 }],
      [],
    ];
    vi.mocked(db.select).mockImplementation(() => {
      const data = rows.shift() ?? [];
      const query = {
        from: () => query,
        innerJoin: () => query,
        where: async () => data,
      };
      return query as never;
    });
    vi.mocked(getMcpServers).mockResolvedValue({
      "server-a": {
        uuid: "server-a",
        name: "Search",
        type: "STREAMABLE_HTTP",
        url: "https://example.com/mcp",
        status: "active",
        created_at: "2026-01-01",
        stderr: "inherit",
        description: "",
        oauth_required: true,
        oauth_user_id: "namespace-owner",
        oauth_credential_uuid: "owner-credential",
      },
    } as never);
    vi.mocked(getCanonicalAuthorization).mockResolvedValue(undefined);
    const caller = {
      ...context,
      auth: { method: "oauth" as const, oauthUserId: "caller" },
    };
    await expect(loadCatalogListSources(caller)).resolves.toEqual([]);
    expect(getCanonicalAuthorization).toHaveBeenCalledWith({
      mcpServerUuid: "server-a",
      userId: "caller",
    });
  });
  it("fails closed when a required OAuth credential is deleted or terminal", () => {
    const params = { oauth_required: true } as never;
    expect(catalogAuthMode(params, undefined)).toBeUndefined();
    expect(
      catalogAuthMode(params, {
        credentialUuid: "credential",
        state: "REAUTHORIZATION_REQUIRED",
        authSurfaceRevision: 3,
        authorizationEpoch: "epoch",
        tokenGeneration: 2,
        providerSubject: null,
      }),
    ).toBeUndefined();
    expect(catalogAuthMode({ oauth_required: false } as never, undefined)).toBe(
      "static",
    );
    expect(catalogAuthMode({} as never, undefined)).toBeUndefined();
  });
  it("serves fresh catalogs without discovery", async () => {
    const f = fixture();
    expect((await f.service.listTools(context, undefined)).tools).toEqual([
      expect.objectContaining({ name: "Search__search" }),
    ]);
    expect(f.liveDiscovery).not.toHaveBeenCalled();
  });

  it("computes the content hash of the effective list including admin tools", async () => {
    const f = fixture();
    const admin = { ...tool, name: "admin_search" };
    const service = new ToolCatalogListService({
      loadSources: f.loadSources,
      coordinator: { getCatalog: f.getCatalog, ingestCompleteCatalog: vi.fn() },
      liveDiscovery: f.liveDiscovery,
      adminTools: () => [admin],
    });
    const result = await service.listEffectiveTools(context, undefined, {
      mode: "no-refresh",
    });
    expect(result.hash).toBe(hashCompleteTools(result.tools));
    expect(result.tools).toContainEqual(admin);
    expect(f.getCatalog).toHaveBeenCalledWith(f.source.catalogSource, {
      mode: "no-refresh",
    });
  });

  it("does not discover in no-refresh mode and rejects incomplete surfaces", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      f.source,
      { ...f.source, serverUuid: "server-b", catalogSource: undefined },
    ]);
    await expect(
      f.service.listEffectiveTools(context, undefined, { mode: "no-refresh" }),
    ).rejects.toBeInstanceOf(CatalogUnavailableError);
    expect(f.liveDiscovery).not.toHaveBeenCalled();
  });

  it("notifies from the remaining visible tools after a catalog is invalidated", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      f.source,
      { ...f.source, serverUuid: "server-b", catalogSource: {} as never },
    ]);
    f.getCatalog.mockImplementation(async (source) => {
      if (source === f.source.catalogSource)
        throw new CatalogUnavailableError();
      return { tools: [tool], state: "fresh" };
    });
    const surface = await f.service.listEffectiveTools(context, undefined, {
      mode: "notification",
    });
    expect(surface.tools.map((item) => item.name)).toEqual(["Search__search"]);
    expect(f.liveDiscovery).not.toHaveBeenCalled();
  });

  it("notifies with an empty surface after the only catalog is invalidated", async () => {
    const f = fixture();
    const events = new ToolCatalogEvents();
    const initial = await f.service.listEffectiveTools(context, undefined, {
      mode: "serve",
    });
    const send = vi.fn(async () => undefined);
    const subscription = subscribeToToolListChanges({
      events,
      namespaceUuid: context.namespaceUuid,
      listToolsNoRefresh: () =>
        f.service.listEffectiveTools(context, undefined, {
          mode: "notification",
        }),
      sendToolListChanged: send,
    });
    subscription.recordReturnedHash(initial.hash);
    f.getCatalog.mockRejectedValue(new CatalogUnavailableError());
    events.emitChanged(context.namespaceUuid);
    await vi.waitFor(() => expect(send).toHaveBeenCalledOnce());
    const surface = await f.service.listEffectiveTools(context, undefined, {
      mode: "notification",
    });
    expect(surface.tools).toEqual([]);
    expect(surface.hash).not.toBe(initial.hash);
    f.getCatalog.mockResolvedValue({ tools: [tool], state: "fresh" });
    events.emitChanged(context.namespaceUuid);
    await vi.waitFor(() => expect(send).toHaveBeenCalledTimes(2));
    expect(subscription.currentHash()).toBe(initial.hash);
    subscription.unsubscribe();
  });

  it("includes live forwarded-header sources in a notification snapshot", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      { ...f.source, catalogSource: undefined, liveParams: {} as never },
    ]);
    const surface = await f.service.listEffectiveTools(context, undefined, {
      mode: "notification",
    });
    expect(surface.tools.map((item) => item.name)).toEqual(["Search__search"]);
    expect(f.liveDiscovery).toHaveBeenCalledOnce();
  });

  it("omits an unavailable forwarded-header source from the notification snapshot", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      { ...f.source, catalogSource: undefined, liveParams: {} as never },
    ]);
    f.liveDiscovery.mockRejectedValue(new CatalogUnavailableError());
    const surface = await f.service.listEffectiveTools(context, undefined, {
      mode: "notification",
    });
    expect(surface.tools).toEqual([]);
  });

  it("notifies when a forwarded-header source becomes unavailable", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      { ...f.source, catalogSource: undefined, liveParams: {} as never },
    ]);
    const initial = await f.service.listEffectiveTools(context, undefined, {
      mode: "serve",
    });
    const events = new ToolCatalogEvents();
    const send = vi.fn(async () => undefined);
    const subscription = subscribeToToolListChanges({
      events,
      namespaceUuid: context.namespaceUuid,
      listToolsNoRefresh: () =>
        f.service.listEffectiveTools(context, undefined, {
          mode: "notification",
        }),
      sendToolListChanged: send,
    });
    subscription.recordReturnedHash(initial.hash);
    f.liveDiscovery.mockRejectedValue(new CatalogUnavailableError());
    events.emitChanged(context.namespaceUuid);
    await vi.waitFor(() => expect(send).toHaveBeenCalledOnce());
    events.emitChanged(context.namespaceUuid);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(send).toHaveBeenCalledOnce();
    subscription.unsubscribe();
  });

  it("does not turn catalog read failures into an empty notification surface", async () => {
    const f = fixture();
    f.getCatalog.mockRejectedValue(new Error("database unavailable"));
    await expect(
      f.service.listEffectiveTools(context, undefined, {
        mode: "notification",
      }),
    ).rejects.toBeInstanceOf(CatalogUnavailableError);
  });

  it("treats a complete empty catalog as servable", async () => {
    const f = fixture();
    f.getCatalog.mockResolvedValue({ tools: [], state: "fresh" });
    await expect(f.service.listTools(context, undefined)).resolves.toEqual({
      tools: [],
    });
  });

  it("fails retryably when every eligible source fails", async () => {
    const f = fixture();
    f.getCatalog.mockRejectedValue(new CatalogUnavailableError());
    await expect(f.service.listTools(context, undefined)).rejects.toMatchObject(
      { retryable: true },
    );
  });

  it("fails retryably when current mappings cannot be loaded", async () => {
    const f = fixture();
    f.loadSources.mockRejectedValue(new Error("database unavailable"));
    await expect(f.service.listTools(context, undefined)).rejects.toMatchObject(
      { retryable: true },
    );
  });

  it("keeps a stale catalog when another source fails", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      f.source,
      { ...f.source, serverUuid: "server-b" },
    ]);
    f.getCatalog.mockResolvedValueOnce({ tools: [tool], state: "stale" });
    f.getCatalog.mockRejectedValueOnce(new CatalogUnavailableError());
    expect((await f.service.listTools(context, undefined)).tools).toHaveLength(
      1,
    );
  });

  it("uses live discovery for a forwarded identity without reading the catalog", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      { ...f.source, catalogSource: undefined, liveParams: {} as never },
    ]);
    expect((await f.service.listTools(context, undefined)).tools).toHaveLength(
      1,
    );
    expect(f.liveDiscovery).toHaveBeenCalledOnce();
    expect(f.getCatalog).not.toHaveBeenCalled();
  });

  it("returns an empty list when no server is eligible", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([]);
    await expect(f.service.listTools(context, undefined)).resolves.toEqual({
      tools: [],
    });
  });

  it("omits a collision with an admin tool", async () => {
    const f = fixture();
    const admin = { ...tool, name: "Search__search" };
    const service = new ToolCatalogListService({
      loadSources: f.loadSources,
      coordinator: { getCatalog: f.getCatalog, ingestCompleteCatalog: vi.fn() },
      liveDiscovery: f.liveDiscovery,
      adminTools: () => [admin],
    });
    expect(await service.listTools(context, undefined)).toEqual({ tools: [] });
  });
});
