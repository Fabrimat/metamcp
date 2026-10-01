import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  findByUuid: vi.fn(),
  findByUuidForUpdate: vi.fn(),
  update: vi.fn(),
  deleteByUuid: vi.fn(),
  findNamespacesByServerUuid: vi.fn(),
  bumpAuthSurfaceForServer: vi.fn(),
  invalidateByServer: vi.fn(),
  emitChanged: vi.fn(),
  transaction: vi.fn(),
}));

vi.mock("../db", () => ({ db: { transaction: mocks.transaction } }));
vi.mock("../db/repositories", () => ({
  mcpServersRepository: {
    findByUuid: mocks.findByUuid,
    findByUuidForUpdate: mocks.findByUuidForUpdate,
    update: mocks.update,
    deleteByUuid: mocks.deleteByUuid,
  },
  namespaceMappingsRepository: {
    findNamespacesByServerUuid: mocks.findNamespacesByServerUuid,
  },
  oauthSessionsRepository: {
    bumpAuthSurfaceForServer: mocks.bumpAuthSurfaceForServer,
  },
}));
vi.mock("../db/repositories/tool-catalogs.repo", () => ({
  ToolCatalogRepository: class {
    invalidateByServer = mocks.invalidateByServer;
  },
}));
vi.mock("../db/serializers", () => ({
  McpServersSerializer: { serializeMcpServer: (server: unknown) => server },
}));
vi.mock("../lib/metamcp/tool-catalog/events", () => ({
  toolCatalogEvents: { emitChanged: mocks.emitChanged },
}));
vi.mock("../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: {
    invalidateIdleSession: vi.fn(async () => undefined),
    cleanupIdleSession: vi.fn(async () => undefined),
  },
}));
vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {
    invalidateIdleServers: vi.fn(async () => undefined),
    invalidateOpenApiSessions: vi.fn(async () => undefined),
  },
}));
vi.mock("../lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  clearOverrideCache: vi.fn(),
}));
vi.mock("../lib/metamcp/server-error-tracker", () => ({
  serverErrorTracker: { resetServerErrorState: vi.fn(async () => undefined) },
}));
vi.mock("../lib/metamcp/utils", () => ({
  convertDbServerToParams: vi.fn(async () => null),
}));
vi.mock("./pre-registered-oauth", () => ({
  hasOAuthAuthSurfaceChanged: vi.fn(
    (before: { bearerToken: string }, after: { bearerToken: string }) =>
      before.bearerToken !== after.bearerToken,
  ),
  persistPreRegisteredOAuthClient: vi.fn(async () => undefined),
}));
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), error: vi.fn() },
}));

import { mcpServersImplementations } from "./mcp-servers.impl";

const serverUuid = "00000000-0000-4000-8000-000000000020";
const namespaceUuid = "00000000-0000-4000-8000-000000000010";
const tx = { marker: "transaction" };
const server = {
  uuid: serverUuid,
  name: "railway",
  type: "STREAMABLE_HTTP",
  user_id: "owner",
  oauth_required: false,
  redirect_uri: null,
  bearerToken: "0",
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.findByUuid.mockResolvedValue(server);
  mocks.findByUuidForUpdate.mockResolvedValue(server);
  mocks.update.mockResolvedValue({ ...server, bearerToken: "1" });
  mocks.deleteByUuid.mockResolvedValue(server);
  mocks.findNamespacesByServerUuid.mockResolvedValue([namespaceUuid]);
  mocks.bumpAuthSurfaceForServer.mockResolvedValue([]);
  mocks.invalidateByServer.mockResolvedValue(undefined);
  mocks.transaction.mockImplementation(
    async (callback: (executor: typeof tx) => Promise<unknown>) => callback(tx),
  );
});

describe("server catalog mutation hooks", () => {
  it("uses the locked current row when a concurrent update changed the authentication surface", async () => {
    const concurrentServer = {
      ...server,
      bearerToken: "1",
      redirect_uri: "http://127.0.0.1:4001/callback",
      oauth_required: true,
    };
    mocks.findByUuid.mockResolvedValue(server);
    mocks.findByUuidForUpdate.mockResolvedValue(concurrentServer);
    mocks.update.mockResolvedValue({ ...concurrentServer, bearerToken: "0" });

    const response = await mcpServersImplementations.update(
      {
        uuid: serverUuid,
        name: "railway",
        type: "STREAMABLE_HTTP",
        bearerToken: "0",
        oauth_client_info: { client_id: "current-client" },
      },
      "owner",
    );

    expect(response.success).toBe(true);
    expect(mocks.findByUuidForUpdate).toHaveBeenCalledWith(serverUuid, tx);
    expect(mocks.update).toHaveBeenCalledWith(
      expect.objectContaining({ oauth_required: true }),
      tx,
    );
    expect(mocks.bumpAuthSurfaceForServer).toHaveBeenCalledWith(serverUuid, tx);
    const { persistPreRegisteredOAuthClient } =
      await import("./pre-registered-oauth");
    expect(persistPreRegisteredOAuthClient).toHaveBeenCalledWith(
      serverUuid,
      "owner",
      expect.anything(),
      expect.anything(),
      concurrentServer.redirect_uri,
      tx,
    );
  });

  it("emits for affected namespaces only after a successful cascade delete", async () => {
    const response = await mcpServersImplementations.delete(
      { uuid: serverUuid },
      "owner",
    );
    expect(response.success).toBe(true);
    expect(mocks.findNamespacesByServerUuid).toHaveBeenCalledWith(serverUuid);
    expect(mocks.deleteByUuid).toHaveBeenCalledWith(serverUuid);
    expect(mocks.emitChanged).toHaveBeenCalledWith(namespaceUuid);
    expect(mocks.deleteByUuid.mock.invocationCallOrder[0]).toBeLessThan(
      mocks.emitChanged.mock.invocationCallOrder[0],
    );
  });

  it("updates authentication revision and invalidates before emitting after commit", async () => {
    const response = await mcpServersImplementations.update(
      {
        uuid: serverUuid,
        name: "railway",
        type: "STREAMABLE_HTTP",
        bearerToken: "1",
      },
      "owner",
    );
    expect(response.success).toBe(true);
    expect(mocks.update).toHaveBeenCalledWith(
      expect.objectContaining({ uuid: serverUuid }),
      tx,
    );
    expect(mocks.bumpAuthSurfaceForServer).toHaveBeenCalledWith(serverUuid, tx);
    expect(mocks.invalidateByServer).toHaveBeenCalledWith(serverUuid);
    expect(mocks.emitChanged).toHaveBeenCalledWith(namespaceUuid);
    expect(mocks.transaction.mock.invocationCallOrder[0]).toBeLessThan(
      mocks.emitChanged.mock.invocationCallOrder[0],
    );
  });

  it("reports failure and emits nothing if catalog invalidation rejects", async () => {
    mocks.invalidateByServer.mockRejectedValueOnce(
      new Error("catalog unavailable"),
    );
    const response = await mcpServersImplementations.update(
      {
        uuid: serverUuid,
        name: "railway",
        type: "STREAMABLE_HTTP",
        bearerToken: "1",
      },
      "owner",
    );
    expect(response.success).toBe(false);
    expect(mocks.emitChanged).not.toHaveBeenCalled();
  });
});
