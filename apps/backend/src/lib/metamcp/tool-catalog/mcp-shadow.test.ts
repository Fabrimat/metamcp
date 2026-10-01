import { beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  handlers: new Map<string, (request: unknown) => Promise<unknown>>(),
  getServers: vi.fn(),
  execute: vi.fn(),
  capture: vi.fn(),
  ingest: vi.fn(),
  request: vi.fn(),
}));

vi.mock("@modelcontextprotocol/sdk/server/index.js", () => ({
  Server: class {
    setRequestHandler(
      schema: { shape: { method: { value: string } } },
      handler: (request: unknown) => Promise<unknown>,
    ) {
      h.handlers.set(schema.shape.method.value, handler);
    }
  },
}));
vi.mock("../../../db/index", () => ({ db: {}, pool: {} }));
vi.mock("../../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: { findByUuid: vi.fn(async () => ({})) },
}));
vi.mock("../fetch-metamcp", () => ({ getMcpServers: h.getServers }));
vi.mock("../operation-executor", () => ({ executeMcpOperation: h.execute }));
vi.mock("../mcp-server-pool", () => ({
  mcpServerPool: {
    getPoolStatus: () => ({ idle: 1, active: 1 }),
  },
}));
vi.mock("./list-service", () => ({
  toolCatalogListService: {
    listTools: vi.fn(),
    captureLiveSources: h.capture,
    ingestLiveDiscovery: h.ingest,
  },
}));
vi.mock("../../admin-mcp/admin-session-context", () => ({
  getAdminToolsContext: () => undefined,
}));
vi.mock("../../admin-mcp/tools-registry", () => ({
  executeAdminTool: vi.fn(),
  getAdminToolsForMcp: () => [],
  isExposedAdminToolName: () => false,
}));
vi.mock("../../config.service", () => ({
  configService: {
    getMcpTimeout: async () => 1000,
    getMcpMaxTotalTimeout: async () => 5000,
    getMcpResetTimeoutOnProgress: async () => true,
  },
}));
vi.mock("../metamcp-middleware/audit-requests.functional", () => ({
  createAuditCallToolMiddleware: () => (handler: unknown) => handler,
}));
vi.mock("../metamcp-middleware/filter-tools.functional", () => ({
  createFilterCallToolMiddleware: () => (handler: unknown) => handler,
  createFilterListToolsMiddleware: () => (handler: unknown) => handler,
}));
vi.mock("../metamcp-middleware/tool-overrides.functional", () => ({
  createToolOverridesCallToolMiddleware: () => (handler: unknown) => handler,
  createToolOverridesListToolsMiddleware: () => (handler: unknown) => handler,
}));
vi.mock("../metamcp-middleware/tool-identity", () => ({
  resolveToolIdentity: vi.fn(),
}));
vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn() },
}));

import { createServer } from "../metamcp-proxy";

const tool = { name: "deploy", inputSchema: { type: "object" } };
const ownerParams = {
  uuid: "server",
  name: "railway",
  type: "STREAMABLE_HTTP",
  url: "https://owner.example/mcp",
  oauth_user_id: "owner",
  oauth_required: true,
  description: "",
  status: "active",
  stderr: "inherit",
  created_at: "2026-09-30",
};

async function list() {
  const handler = h.handlers.get("tools/list");
  if (!handler) throw new Error("Missing tools/list handler");
  return handler({ method: "tools/list", params: {} });
}

describe("MCP shadow catalog discovery", () => {
  beforeEach(async () => {
    vi.unstubAllEnvs();
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.clearAllMocks();
    h.handlers.clear();
    h.getServers.mockResolvedValue({ server: ownerParams });
    h.capture.mockResolvedValue(new Map());
    h.request.mockResolvedValue({ tools: [tool] });
    h.execute.mockImplementation(async (input) =>
      input.attempt({
        client: {
          request: h.request,
          getServerCapabilities: () => ({ tools: {} }),
          getServerVersion: () => ({ name: "railway" }),
        },
      }),
    );
    await createServer("namespace", "session", false, undefined, {
      auth: { method: "oauth", oauthUserId: "caller" },
      endpointName: "endpoint",
    });
  });

  it("discovers with the captured caller params and ingests only that source", async () => {
    const callerParams = {
      ...ownerParams,
      url: "https://caller.example/mcp",
      oauth_user_id: "caller",
      oauth_tokens: null,
    };
    const source = {
      serverUuid: "server",
      catalogSource: { params: callerParams },
    };
    h.capture.mockResolvedValue(new Map([["server", source]]));
    await list();
    expect(h.capture.mock.invocationCallOrder[0]).toBeLessThan(
      h.getServers.mock.invocationCallOrder[0],
    );
    expect(h.execute).toHaveBeenCalledWith(
      expect.objectContaining({
        operation: "tools/list",
        params: callerParams,
      }),
    );
    expect(h.ingest).toHaveBeenCalledWith(source, [tool]);
  });

  it("never shadow-ingests owner discovery when caller has no source", async () => {
    await list();
    expect(h.ingest).not.toHaveBeenCalled();
  });
});
