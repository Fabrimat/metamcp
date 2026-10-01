import type { ServerParameters } from "@repo/zod-types";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { createFilterCallToolMiddleware } from "../../../lib/metamcp/metamcp-middleware/filter-tools.functional";
import { resolveToolIdentity } from "../../../lib/metamcp/metamcp-middleware/tool-identity";
import { executeMcpOperation } from "../../../lib/metamcp/operation-executor";
import { toolCatalogCallService } from "../../../lib/metamcp/tool-catalog/call-service";
import { toolCatalogListService } from "../../../lib/metamcp/tool-catalog/list-service";
import {
  createMiddlewareEnabledHandlers,
  createOriginalCallToolHandler,
  createOriginalListToolsHandler,
} from "./handlers";

const h = vi.hoisted(() => ({
  acquire: vi.fn(),
  legacy: vi.fn(),
  stale: vi.fn(),
  replacement: vi.fn(),
  discard: vi.fn(),
  getServers: vi.fn(),
  auditOptions: undefined as
    | undefined
    | {
        resolveToolIdentity?: (
          name: string,
          namespace: string,
        ) => Promise<{ mcpServerUuid?: string }>;
      },
}));
vi.mock("../../../db/index", () => ({ db: {}, pool: {} }));
vi.mock("../../../lib/metamcp/operation-executor", async (original) => {
  const actual =
    await original<typeof import("../../../lib/metamcp/operation-executor")>();
  return { ...actual, executeMcpOperation: vi.fn(actual.executeMcpOperation) };
});
vi.mock("../../../lib/metamcp/mcp-server-pool", () => ({
  mcpServerPool: {
    withConnectionModeLease: async (
      _server: string,
      _user: string,
      _mode: string,
      task: () => Promise<unknown>,
    ) => task(),
    evictIncompatibleConnectionsForKey: vi.fn().mockResolvedValue(undefined),
    getSession: h.legacy,
    getLegacySession: h.legacy,
    getCredentialAwareSession: h.acquire,
    discardConnection: h.discard,
  },
}));
vi.mock("../../../lib/metamcp/fetch-metamcp", () => ({
  getMcpServers: h.getServers,
}));
vi.mock("../../../lib/metamcp/tool-catalog/list-service", () => ({
  loadCatalogListSources: vi.fn(),
  toolCatalogListService: {
    listTools: vi.fn(),
    captureLiveSources: vi.fn(),
    ingestLiveDiscovery: vi.fn(),
  },
}));
vi.mock("../../../lib/metamcp/tool-catalog/call-service", () => ({
  toolCatalogCallService: { callTool: vi.fn() },
}));
vi.mock("../../../lib/config.service", () => ({
  configService: {
    getMcpTimeout: async () => 1000,
    getMcpMaxTotalTimeout: async () => 5000,
    getMcpResetTimeoutOnProgress: async () => true,
  },
}));
vi.mock(
  "../../../lib/metamcp/metamcp-middleware/audit-requests.functional",
  () => ({
    createAuditCallToolMiddleware: vi.fn((options) => {
      h.auditOptions = options;
      return (handler: unknown) => handler;
    }),
  }),
);
vi.mock(
  "../../../lib/metamcp/metamcp-middleware/filter-tools.functional",
  () => ({
    createFilterCallToolMiddleware: vi.fn(() => (handler: unknown) => handler),
    createFilterListToolsMiddleware: vi.fn(() => (handler: unknown) => handler),
  }),
);
vi.mock(
  "../../../lib/metamcp/metamcp-middleware/tool-overrides.functional",
  () => ({
    createToolOverridesCallToolMiddleware: vi.fn(
      () => (handler: unknown) => handler,
    ),
    createToolOverridesListToolsMiddleware: vi.fn(
      () => (handler: unknown) => handler,
    ),
  }),
);
vi.mock("../../../lib/metamcp/metamcp-middleware/tool-identity", () => ({
  resolveToolIdentity: vi.fn(),
}));

const context = {
  namespaceUuid: "namespace",
  sessionId: "session",
  endpointName: "test",
};
const serverParams = (uuid: string, name: string): ServerParameters => ({
  uuid,
  name,
  type: "STDIO",
  description: "",
  stderr: "inherit",
  created_at: "2026-09-30",
  status: "active",
});
const client = (request: typeof h.stale) => ({
  client: {
    request,
    getServerCapabilities: () => ({ tools: {} }),
    getServerVersion: () => ({ name: "railway" }),
  },
});
const response = {
  tools: [{ name: "deploy", inputSchema: { type: "object" } }],
  content: [{ type: "text", text: "deployed" }],
};
const invoke = (operation: string) =>
  operation === "tools/list"
    ? createOriginalListToolsHandler()(
        {
          method: "tools/list",
          params: { _meta: { progressToken: "progress" } },
        },
        context,
      )
    : createOriginalCallToolHandler()(
        {
          method: "tools/call",
          params: {
            name: "railway__deploy",
            arguments: { project: "app" },
            _meta: { progressToken: "progress" },
          },
        },
        context,
      );

describe("OpenAPI executor routing", () => {
  beforeEach(() => {
    vi.unstubAllEnvs();
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
    vi.clearAllMocks();
    h.stale.mockReset().mockResolvedValue(response);
    h.replacement.mockReset().mockResolvedValue(response);
    h.legacy.mockResolvedValue(client(h.stale));
    h.acquire.mockReset().mockResolvedValue(client(h.replacement));
    h.getServers.mockResolvedValue({
      server: serverParams("server", "railway"),
    });
    vi.mocked(toolCatalogListService.captureLiveSources).mockResolvedValue(
      new Map([
        [
          "server",
          {
            serverUuid: "server",
            catalogSource: { params: serverParams("server", "railway") },
          },
        ],
      ]) as never,
    );
  });
  it.each(["unavailable", "error"])(
    "skips an unidentified candidate when acquisition is %s",
    async (failure) => {
      h.getServers.mockResolvedValue({
        unknown: serverParams("unknown", ""),
        target: serverParams("target", "railway"),
      });
      if (failure === "unavailable") h.acquire.mockResolvedValueOnce(undefined);
      else h.acquire.mockRejectedValueOnce(new Error("connection reset"));

      await expect(invoke("tools/call")).resolves.toMatchObject({
        content: response.content,
      });

      expect(h.acquire.mock.calls.map(([, uuid]) => uuid)).toEqual([
        "unknown",
        "target",
      ]);
      expect(h.replacement).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          method: "tools/call",
          params: expect.objectContaining({ name: "deploy" }),
        }),
        expect.anything(),
        expect.anything(),
      );
      expect(h.stale).not.toHaveBeenCalled();
      expect(h.discard).not.toHaveBeenCalled();
    },
  );
  it.each(["", "railway"])(
    "propagates the target tool failure without trying another server (configured name=%s)",
    async (name) => {
      h.getServers.mockResolvedValue({
        target: serverParams("target", name),
        later: serverParams("later", "railway"),
      });
      h.acquire.mockResolvedValueOnce(client(h.stale));
      h.stale.mockRejectedValueOnce(new Error("connection reset"));

      await expect(invoke("tools/call")).rejects.toMatchObject({
        failureCode: "temporary_upstream_failure",
      });

      expect(h.acquire.mock.calls.map(([, uuid]) => uuid)).toEqual(["target"]);
      expect(h.stale).toHaveBeenCalledOnce();
      expect(h.replacement).not.toHaveBeenCalled();
      expect(h.discard).not.toHaveBeenCalled();
    },
  );
  it.each(["unavailable", "error"])(
    "does not fall through when a configured target acquisition is %s",
    async (failure) => {
      h.getServers.mockResolvedValue({
        target: serverParams("target", "railway"),
        later: serverParams("later", "railway"),
      });
      if (failure === "unavailable") h.acquire.mockResolvedValueOnce(undefined);
      else h.acquire.mockRejectedValueOnce(new Error("connection reset"));

      await expect(invoke("tools/call")).rejects.toMatchObject({
        failureCode: "temporary_upstream_failure",
      });

      expect(h.acquire.mock.calls.map(([, uuid]) => uuid)).toEqual(["target"]);
      expect(h.stale).not.toHaveBeenCalled();
      expect(h.replacement).not.toHaveBeenCalled();
    },
  );
  it.each([
    ["tools/list", true],
    ["tools/call", false],
  ] as const)(
    "routes %s through the executor",
    async (operation, retryOnTransportLoss) => {
      const result = await invoke(operation);
      expect(result).toBeDefined();
      expect(executeMcpOperation).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          operation,
          retryOnTransportLoss,
          sessionId: "session",
          namespaceUuid: "namespace",
          serverUuid: "server",
          deadlineAt: expect.any(Number),
        }),
      );
      expect(h.stale).not.toHaveBeenCalled();
      expect(h.replacement).toHaveBeenCalledWith(
        expect.objectContaining({
          method: operation,
          params: expect.objectContaining({
            _meta: { progressToken: "progress" },
          }),
        }),
        expect.anything(),
        expect.objectContaining({
          timeout: 1000,
          maxTotalTimeout: 5000,
          resetTimeoutOnProgress: true,
        }),
      );
      if (operation === "tools/list")
        expect(result).toMatchObject({ tools: [{ name: "railway__deploy" }] });
      else expect(result).toMatchObject({ content: response.content });
    },
  );
  it("restarts paginated list discovery on a replacement transport", async () => {
    h.acquire.mockResolvedValueOnce(client(h.stale));
    h.stale
      .mockResolvedValueOnce({ tools: [{ name: "discard" }], nextCursor: "p2" })
      .mockRejectedValueOnce(new Error("connection reset"));
    await expect(invoke("tools/list")).resolves.toMatchObject({
      tools: [{ name: "railway__deploy" }],
    });
    expect(
      h.stale.mock.calls.map(([request]) => request.params.cursor),
    ).toEqual([undefined, "p2"]);
    expect(h.replacement.mock.calls[0]?.[0]).toMatchObject({
      params: { cursor: undefined },
    });
    expect(h.discard).toHaveBeenCalledOnce();
  });
  it("does not retry an ambiguous tools/call network loss", async () => {
    h.acquire.mockResolvedValueOnce(client(h.stale));
    h.stale.mockRejectedValueOnce(new Error("connection reset"));
    await expect(invoke("tools/call")).rejects.toMatchObject({
      failureCode: "temporary_upstream_failure",
    });
    expect(h.stale).toHaveBeenCalledOnce();
    expect(h.replacement).not.toHaveBeenCalled();
    expect(h.discard).not.toHaveBeenCalled();
  });
  it("ingests the complete live response once when catalog writes are enabled", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    await expect(invoke("tools/list")).resolves.toMatchObject({
      tools: [{ name: "railway__deploy" }],
    });
    expect(h.replacement).toHaveBeenCalledOnce();
    expect(
      vi.mocked(toolCatalogListService.captureLiveSources).mock
        .invocationCallOrder[0],
    ).toBeLessThan(h.replacement.mock.invocationCallOrder[0]);
    expect(toolCatalogListService.ingestLiveDiscovery).toHaveBeenCalledWith(
      {
        serverUuid: "server",
        catalogSource: { params: serverParams("server", "railway") },
      },
      response.tools,
    );
  });
  it("uses the catalog result when reads are enabled", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.stubEnv("MCP_TOOL_CATALOG_READS_ENABLED", "true");
    vi.mocked(toolCatalogListService.listTools).mockResolvedValue({
      tools: [],
    });
    await expect(invoke("tools/list")).resolves.toEqual({ tools: [] });
    expect(toolCatalogListService.listTools).toHaveBeenCalledWith(context, {
      progressToken: "progress",
    });
    expect(h.getServers).not.toHaveBeenCalled();
    expect(h.acquire).not.toHaveBeenCalled();
  });
  it("uses direct catalog routing when its namespace flag is enabled", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.stubEnv("MCP_TOOL_CATALOG_READS_ENABLED", "true");
    vi.stubEnv("MCP_DIRECT_TOOL_ROUTING_ENABLED", "true");
    vi.mocked(toolCatalogCallService.callTool).mockResolvedValue({
      content: [{ type: "text", text: "deployed" }],
    });
    await expect(invoke("tools/call")).resolves.toMatchObject({
      content: response.content,
    });
    expect(toolCatalogCallService.callTool).toHaveBeenCalledWith(
      expect.objectContaining({
        params: expect.objectContaining({ name: "railway__deploy" }),
      }),
      context,
    );
    expect(h.getServers).not.toHaveBeenCalled();
    expect(h.acquire).not.toHaveBeenCalled();
  });
  it("keeps the selected audit identity when mappings change during a direct call", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.stubEnv("MCP_TOOL_CATALOG_READS_ENABLED", "true");
    vi.stubEnv("MCP_DIRECT_TOOL_ROUTING_ENABLED", "true");
    vi.mocked(resolveToolIdentity).mockResolvedValue({
      mcpServerUuid: "new-owner",
    });
    vi.mocked(toolCatalogCallService.callTool).mockImplementation(
      async (_request, _context, onSelectedRoute) => {
        onSelectedRoute?.({ mcpServerUuid: "selected-owner" });
        return { content: [{ type: "text", text: "done" }] };
      },
    );
    const handlers = createMiddlewareEnabledHandlers("session", "namespace");
    await handlers.callToolWithMiddleware(
      { method: "tools/call", params: { name: "railway__deploy" } },
      handlers.handlerContext,
    );
    expect(
      await h.auditOptions?.resolveToolIdentity?.(
        "railway__deploy",
        "namespace",
      ),
    ).toEqual({ mcpServerUuid: "selected-owner" });
    expect(resolveToolIdentity).not.toHaveBeenCalled();
  });
  it("lets the direct resolver validate a current alias without the legacy raw-name filter", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.stubEnv("MCP_TOOL_CATALOG_READS_ENABLED", "true");
    vi.stubEnv("MCP_DIRECT_TOOL_ROUTING_ENABLED", "true");
    vi.mocked(createFilterCallToolMiddleware).mockImplementationOnce(
      () => () => async () => ({
        content: [{ type: "text", text: "legacy filter rejected alias" }],
        isError: true,
      }),
    );
    vi.mocked(toolCatalogCallService.callTool).mockResolvedValue({
      content: [{ type: "text", text: "done" }],
    });
    const handlers = createMiddlewareEnabledHandlers("session", "namespace");
    await expect(
      handlers.callToolWithMiddleware(
        { method: "tools/call", params: { name: "railway__release" } },
        handlers.handlerContext,
      ),
    ).resolves.toMatchObject({ content: [{ type: "text", text: "done" }] });
    expect(toolCatalogCallService.callTool).toHaveBeenCalledWith(
      expect.objectContaining({
        params: expect.objectContaining({ name: "railway__release" }),
      }),
      handlers.handlerContext,
      expect.any(Function),
    );
  });
  it("discovers with captured revision and caller identity before shadow ingest", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    const capturedParams = {
      ...serverParams("server", "railway"),
      url: "https://caller.example/mcp",
      oauth_user_id: "caller",
      oauth_tokens: null,
    };
    vi.mocked(toolCatalogListService.captureLiveSources).mockResolvedValueOnce(
      new Map([
        [
          "server",
          { serverUuid: "server", catalogSource: { params: capturedParams } },
        ],
      ]) as never,
    );
    h.getServers.mockResolvedValue({
      server: {
        ...serverParams("server", "railway"),
        url: "https://owner.example/mcp",
        oauth_user_id: "owner",
      },
    });
    await invoke("tools/list");
    expect(executeMcpOperation).toHaveBeenCalledWith(
      expect.objectContaining({
        operation: "tools/list",
        params: capturedParams,
      }),
    );
    expect(toolCatalogListService.ingestLiveDiscovery).toHaveBeenCalledWith(
      { serverUuid: "server", catalogSource: { params: capturedParams } },
      response.tools,
    );
  });
  it("never shadow-ingests owner tools when caller has no catalog source", async () => {
    vi.stubEnv("MCP_TOOL_CATALOG_WRITES_ENABLED", "true");
    vi.mocked(toolCatalogListService.captureLiveSources).mockResolvedValueOnce(
      new Map(),
    );
    await invoke("tools/list");
    expect(toolCatalogListService.ingestLiveDiscovery).not.toHaveBeenCalled();
  });
});
