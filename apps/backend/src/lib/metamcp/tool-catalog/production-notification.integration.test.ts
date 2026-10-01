import { beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  handlers: new Map<string, (request: unknown) => Promise<unknown>>(),
  send: vi.fn(async () => undefined),
  listEffectiveTools: vi.fn(),
  capabilities: undefined as unknown,
}));

vi.mock("@modelcontextprotocol/sdk/server/index.js", () => ({
  Server: class {
    constructor(_identity: unknown, options: { capabilities: unknown }) {
      h.capabilities = options.capabilities;
    }
    setRequestHandler(
      schema: { shape: { method: { value: string } } },
      handler: (request: unknown) => Promise<unknown>,
    ) {
      h.handlers.set(schema.shape.method.value, handler);
    }
    sendToolListChanged() {
      return h.send();
    }
  },
}));
vi.mock("../../../db/index", () => ({ db: {}, pool: {} }));
vi.mock("../../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: { findByUuid: vi.fn(async () => ({})) },
}));
vi.mock("../mcp-server-pool", () => ({
  mcpServerPool: { cleanupSession: vi.fn(async () => undefined) },
}));
vi.mock("../fetch-metamcp", () => ({ getMcpServers: vi.fn() }));
vi.mock("../operation-executor", () => ({ executeMcpOperation: vi.fn() }));
vi.mock("./list-service", () => ({
  toolCatalogListService: { listEffectiveTools: h.listEffectiveTools },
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

import { createServer } from "../metamcp-proxy";
import { resolveEffectiveToolSurface } from "./effective-surface";
import { toolCatalogEvents } from "./events";

const namespaceUuid = "notification-integration-namespace";
const tool = { name: "deploy", inputSchema: { type: "object" as const } };

async function clientList() {
  const handler = h.handlers.get("tools/list");
  if (!handler) throw new Error("Missing production tools/list handler");
  return handler({ method: "tools/list", params: {} });
}

describe("production MCP tool-list adapter", () => {
  beforeEach(() => {
    vi.unstubAllEnvs();
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.stubEnv("MCP_TOOL_CATALOG_READS_ENABLED", "true");
    vi.stubEnv("MCP_TOOL_LIST_CHANGED_ENABLED", "true");
    h.handlers.clear();
    h.listEffectiveTools.mockReset();
    h.send.mockClear();
  });

  it("sends exactly one MCP list_changed notification for a changed returned list", async () => {
    const first = resolveEffectiveToolSurface([
      {
        namespaceUuid,
        serverUuid: "railway",
        serverName: "Railway",
        mappings: [],
        tools: [tool],
      },
    ]);
    const changed = resolveEffectiveToolSurface([
      {
        namespaceUuid,
        serverUuid: "railway",
        serverName: "Railway",
        mappings: [],
        tools: [tool, { ...tool, name: "status" }],
      },
    ]);
    h.listEffectiveTools
      .mockResolvedValueOnce(first)
      .mockResolvedValue(changed);
    const { cleanup } = await createServer(namespaceUuid, "client-session");
    try {
      expect(h.capabilities).toMatchObject({ tools: { listChanged: true } });
      expect(await clientList()).toMatchObject({ tools: first.tools });
      toolCatalogEvents.emitChanged(namespaceUuid);
      toolCatalogEvents.emitChanged(namespaceUuid);
      await vi.waitFor(() => expect(h.send).toHaveBeenCalledOnce());
      expect(h.listEffectiveTools).toHaveBeenCalledWith(
        expect.objectContaining({ namespaceUuid, sessionId: "client-session" }),
        undefined,
        { mode: "notification" },
      );
    } finally {
      await cleanup();
    }
    toolCatalogEvents.emitChanged(namespaceUuid);
    await Promise.resolve();
    expect(h.send).toHaveBeenCalledOnce();
  });

  it("omits both collision owners from the client-visible tools/list response", async () => {
    const collision = resolveEffectiveToolSurface([
      {
        namespaceUuid,
        serverUuid: "railway",
        serverName: "Shared",
        mappings: [],
        tools: [tool],
      },
      {
        namespaceUuid,
        serverUuid: "reclaim",
        serverName: "Shared",
        mappings: [],
        tools: [tool],
      },
    ]);
    expect(collision.collisions).toHaveLength(1);
    h.listEffectiveTools.mockResolvedValue(collision);
    const { cleanup } = await createServer(namespaceUuid, "collision-session");
    try {
      expect(await clientList()).toEqual({ tools: [] });
    } finally {
      await cleanup();
    }
  });
});
