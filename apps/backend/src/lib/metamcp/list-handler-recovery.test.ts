import { readFile } from "node:fs/promises";

import type { ServerParameters } from "@repo/zod-types";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { createServer } from "./metamcp-proxy";
import { executeMcpOperation } from "./operation-executor";

const h = vi.hoisted(() => ({
  handlers: new Map<string, (request: unknown) => Promise<unknown>>(),
  acquire: vi.fn(),
  legacyAcquire: vi.fn(),
  staleRequest: vi.fn(),
  replacementRequest: vi.fn(),
  discard: vi.fn(),
  refresh: vi.fn(),
  getServers: vi.fn(),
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
vi.mock("./operation-executor", async (original) => {
  const actual = await original<typeof import("./operation-executor")>();
  return { ...actual, executeMcpOperation: vi.fn(actual.executeMcpOperation) };
});
vi.mock("./mcp-server-pool", () => ({
  mcpServerPool: {
    withConnectionModeLease: async (
      _server: string,
      _user: string,
      _mode: string,
      task: () => Promise<unknown>,
    ) => task(),
    evictIncompatibleConnectionsForKey: vi.fn().mockResolvedValue(undefined),
    getSession: h.legacyAcquire,
    getLegacySession: h.legacyAcquire,
    getCredentialAwareSession: h.acquire,
    discardConnection: h.discard,
    invalidateCredentialConnections: vi.fn(),
    getPoolStatus: () => ({ idle: 1, active: 1 }),
  },
}));
vi.mock("./fetch-metamcp", () => ({ getMcpServers: h.getServers }));
vi.mock("../../db/index", () => ({ db: {}, pool: {} }));
vi.mock("../../db/repositories", () => ({ oauthSessionsRepository: {} }));
vi.mock("../oauth-upstream/refresh-coordinator", () => ({
  OAuthRefreshCoordinator: class {
    refresh = h.refresh;
  },
}));
vi.mock("../oauth-upstream/provider", () => ({
  OAuthUpstreamClientProvider: class {},
}));
vi.mock("../oauth-upstream/token-exchange", () => ({
  resolveOAuthTokenContext: vi.fn(),
}));
vi.mock("../../db/repositories/namespaces.repo", () => ({
  namespacesRepository: { findByUuid: vi.fn().mockResolvedValue({}) },
}));
vi.mock("../../trpc/tools.impl", () => ({
  toolsImplementations: { sync: vi.fn() },
}));
vi.mock("../admin-mcp/admin-session-context", () => ({
  getAdminToolsContext: vi.fn(),
}));
vi.mock("../admin-mcp/tools-registry", () => ({
  executeAdminTool: vi.fn(),
  getAdminToolsForMcp: vi.fn(),
  isExposedAdminToolName: () => false,
}));
vi.mock("../config.service", () => ({
  configService: {
    getMcpTimeout: async () => 1000,
    getMcpMaxTotalTimeout: async () => 5000,
    getMcpResetTimeoutOnProgress: async () => true,
  },
}));
vi.mock("./tools-sync-cache", () => ({
  toolsSyncCache: { hasChanged: () => false },
}));
vi.mock("./metamcp-middleware/audit-requests.functional", () => ({
  createAuditCallToolMiddleware: () => (handler: unknown) => handler,
}));
vi.mock("./metamcp-middleware/filter-tools.functional", () => ({
  createFilterCallToolMiddleware: () => (handler: unknown) => handler,
  createFilterListToolsMiddleware: () => (handler: unknown) => handler,
}));
vi.mock("./metamcp-middleware/tool-overrides.functional", () => ({
  createToolOverridesCallToolMiddleware: () => (handler: unknown) => handler,
  createToolOverridesListToolsMiddleware: () => (handler: unknown) => handler,
  mapOverrideNameToOriginal: async (name: string) => name,
}));
vi.mock("./metamcp-middleware/tool-identity", () => ({
  resolveToolIdentity: vi.fn(),
}));

const params: ServerParameters = {
  uuid: "server",
  name: "railway",
  type: "STREAMABLE_HTTP",
  url: "https://provider.test/mcp",
  oauth_user_id: "user",
  description: "",
  stderr: "inherit",
  created_at: "2026-09-30",
  status: "active",
  headers: { "x-static": "static" },
  forward_headers: { "x-project": "x-project" },
};
const responseFor = (method: string) => {
  switch (method) {
    case "tools/list":
      return { tools: [{ name: "deploy", inputSchema: { type: "object" } }] };
    case "tools/call":
      return { content: [{ type: "text", text: "deployed" }] };
    case "prompts/list":
      return { prompts: [{ name: "review" }] };
    case "prompts/get":
      return { messages: [] };
    case "resources/list":
      return { resources: [{ uri: "file:///report", name: "report" }] };
    case "resources/templates/list":
      return {
        resourceTemplates: [{ name: "reports", uriTemplate: "file:///{id}" }],
      };
    case "resources/read":
      return { contents: [{ uri: "file:///report", text: "report" }] };
    default:
      throw new Error(`Unexpected method ${method}`);
  }
};
const client = (request: typeof h.staleRequest, generation: number) => ({
  client: {
    request,
    getServerCapabilities: () => ({ tools: {}, prompts: {}, resources: {} }),
    getServerVersion: () => ({ name: "railway" }),
  },
  tokenGeneration: generation,
  credentialUuid: "credential",
  cleanup: vi.fn(),
});
const invoke = (method: string, extra: Record<string, unknown> = {}) => {
  const handler = h.handlers.get(method);
  if (!handler) throw new Error(`Missing handler: ${method}`);
  return handler({
    method,
    params: {
      ...(method === "tools/call"
        ? { name: "railway__deploy", arguments: { project: "app" } }
        : {}),
      ...(method === "prompts/get"
        ? { name: "railway__review", arguments: { topic: "test" } }
        : {}),
      ...(method === "resources/read" ? { uri: "file:///report" } : {}),
      _meta: { progressToken: "progress", trace: "trace" },
      ...extra,
    },
  });
};

describe("aggregate operations through the OAuth executor", () => {
  beforeEach(async () => {
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
    vi.clearAllMocks();
    h.handlers.clear();
    h.getServers.mockResolvedValue({ server: params });
    h.staleRequest
      .mockReset()
      .mockImplementation(async ({ method }) => responseFor(method));
    h.replacementRequest
      .mockReset()
      .mockImplementation(async ({ method }) => responseFor(method));
    h.legacyAcquire.mockResolvedValue(client(h.staleRequest, 1));
    h.acquire.mockReset().mockResolvedValue(client(h.replacementRequest, 2));
    h.refresh.mockResolvedValue({
      kind: "refreshed",
      credential: { token_generation: 2 },
    });
    await createServer("namespace", "session", false, {
      "x-project": "forwarded",
    });
  });
  it.each([
    "tools/list",
    "prompts/list",
    "prompts/get",
    "resources/list",
    "resources/templates/list",
    "resources/read",
  ])(
    "routes %s through a newly acquired client with effective params",
    async (operation) => {
      if (operation === "prompts/get") await invoke("prompts/list");
      if (operation === "resources/read") await invoke("resources/list");
      vi.mocked(executeMcpOperation).mockClear();
      h.replacementRequest.mockClear();
      const start = Date.now();
      await invoke(operation);
      expect(executeMcpOperation).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          operation,
          retryOnTransportLoss: true,
          sessionId: "session",
          namespaceUuid: "namespace",
          serverUuid: "server",
          params: expect.objectContaining({
            headers: { "x-static": "static", "x-project": "forwarded" },
          }),
          deadlineAt: expect.any(Number),
        }),
      );
      expect(
        vi.mocked(executeMcpOperation).mock.calls[0]?.[0].deadlineAt,
      ).toBeGreaterThan(start);
      expect(h.replacementRequest).toHaveBeenCalledWith(
        expect.objectContaining({
          method: operation,
          params: expect.objectContaining({
            _meta: { progressToken: "progress", trace: "trace" },
          }),
        }),
        expect.anything(),
        expect.anything(),
      );
      expect(h.staleRequest).not.toHaveBeenCalled();
    },
  );
  it.each([
    "tools/list",
    "prompts/list",
    "prompts/get",
    "resources/list",
    "resources/templates/list",
    "resources/read",
  ])("retries safe %s on a replacement transport", async (operation) => {
    if (operation === "prompts/get") await invoke("prompts/list");
    if (operation === "resources/read") await invoke("resources/list");
    h.staleRequest.mockRejectedValueOnce(new Error("connection reset"));
    h.acquire.mockResolvedValueOnce(client(h.staleRequest, 1));
    expect(await invoke(operation)).toBeDefined();
    expect(h.discard).toHaveBeenCalledOnce();
    expect(h.replacementRequest).toHaveBeenCalledWith(
      expect.objectContaining({ method: operation }),
      expect.anything(),
      expect.anything(),
    );
  });
  it.each(["tools/list", "dynamic"])(
    "restarts paginated %s from cursor undefined after a structured 401",
    async (route) => {
      h.acquire.mockResolvedValueOnce(client(h.staleRequest, 1));
      h.staleRequest
        .mockResolvedValueOnce({
          tools: [{ name: "discard-me" }],
          nextCursor: "p2",
        })
        .mockRejectedValueOnce(Object.assign(new Error(""), { status: 401 }));
      const result = await invoke(
        route === "dynamic" ? "tools/call" : "tools/list",
      );
      expect(h.refresh).toHaveBeenCalledOnce();
      expect(
        h.staleRequest.mock.calls.map(([request]) => request.params.cursor),
      ).toEqual([undefined, "p2"]);
      expect(h.replacementRequest.mock.calls[0]?.[0]).toMatchObject({
        method: "tools/list",
        params: { cursor: undefined },
      });
      if (route === "tools/list")
        expect(result).toEqual({
          tools: [{ name: "railway__deploy", inputSchema: { type: "object" } }],
        });
      else expect(result).toEqual(responseFor("tools/call"));
    },
  );
  it.each([false, true])(
    "routes tools/call with stable metadata (dynamic=%s)",
    async (dynamic) => {
      if (!dynamic) await invoke("tools/list");
      await expect(invoke("tools/call")).resolves.toEqual(
        responseFor("tools/call"),
      );
      expect(executeMcpOperation).toHaveBeenLastCalledWith(
        expect.objectContaining({
          operation: "tools/call",
          retryOnTransportLoss: false,
          serverUuid: "server",
        }),
      );
      expect(h.staleRequest).not.toHaveBeenCalled();
      expect(h.replacementRequest).toHaveBeenLastCalledWith(
        expect.objectContaining({
          method: "tools/call",
          params: {
            name: "deploy",
            arguments: { project: "app" },
            _meta: { progressToken: "progress", trace: "trace" },
          },
        }),
        expect.anything(),
        expect.objectContaining({
          timeout: 1000,
          maxTotalTimeout: 5000,
          resetTimeoutOnProgress: true,
        }),
      );
    },
  );
  it.each(["tools/call", "prompts/get", "resources/read"])(
    "does not retain the discovered client for %s",
    async (operation) => {
      h.acquire.mockResolvedValueOnce(client(h.staleRequest, 1));
      await invoke(
        operation === "tools/call"
          ? "tools/list"
          : operation === "prompts/get"
            ? "prompts/list"
            : "resources/list",
      );
      h.staleRequest.mockClear();
      await invoke(operation);
      expect(h.staleRequest).not.toHaveBeenCalled();
      expect(h.replacementRequest).toHaveBeenCalledOnce();
    },
  );
  it("does not replay an ambiguous tools/call transport loss", async () => {
    await invoke("tools/list");
    h.acquire.mockResolvedValueOnce(client(h.staleRequest, 1));
    h.staleRequest.mockRejectedValueOnce(new Error("connection reset"));
    h.replacementRequest.mockClear();
    await expect(invoke("tools/call")).rejects.toMatchObject({
      failureCode: "temporary_upstream_failure",
    });
    expect(h.staleRequest).toHaveBeenCalledOnce();
    expect(h.replacementRequest).not.toHaveBeenCalled();
    expect(h.discard).not.toHaveBeenCalled();
  });
  it("contains no pooled request or message-based OAuth recovery bypass", async () => {
    for (const path of [
      "./metamcp-proxy.ts",
      "../../routers/public-metamcp/openapi/handlers.ts",
    ]) {
      const source = await readFile(new URL(path, import.meta.url), "utf8");
      expect(source).not.toMatch(/\.client\.request\(/);
      expect(source).not.toMatch(
        /isRejectedOAuthToken|requestWithSessionRecovery/,
      );
      expect(source).not.toMatch(/Record<string, ConnectedClient>/);
    }
    const recovery = await readFile(
      new URL("./list-handler-recovery.ts", import.meta.url),
      "utf8",
    ).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return "";
      throw error;
    });
    expect(recovery).not.toMatch(
      /isRejectedOAuthToken|tryRefreshUpstreamTokens/,
    );
  });
});
