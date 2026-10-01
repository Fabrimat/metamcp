import {
  ErrorCode,
  McpError,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../db", () => ({ pool: {} }));
vi.mock("../../../db/index", () => ({ db: {}, pool: {} }));
vi.mock("../../../db/repositories/tool-catalogs.repo", () => ({
  toolCatalogsRepository: {},
}));
vi.mock("../operation-executor", () => ({ executeMcpOperation: vi.fn() }));
vi.mock("./legacy-projection", () => ({
  legacyToolProjection: { enqueue: vi.fn() },
}));
vi.mock("@/utils/logger", () => ({
  default: { error: vi.fn(), warn: vi.fn(), debug: vi.fn() },
}));

import { executeMcpOperation } from "../operation-executor";
import { ToolCatalogCallService } from "./call-service";
import { CatalogUnavailableError } from "./coordinator";
import type { ListSource } from "./list-service";

const tool: Tool = { name: "deploy", inputSchema: { type: "object" } };
const params = { name: "railway", type: "STDIO" } as never;
const source: ListSource = {
  namespaceUuid: "namespace",
  serverUuid: "railway-id",
  serverName: "railway",
  mappings: [],
  catalogSource: { params } as never,
};
const context = {
  namespaceUuid: "namespace",
  sessionId: "session",
  endpointName: "test",
};
const request = {
  method: "tools/call" as const,
  params: { name: "railway__deploy", arguments: { project: "app" } },
};

function fixture() {
  const getCatalog = vi.fn(
    async (_catalogSource?: ListSource["catalogSource"]) => ({
      tools: [tool],
      state: "fresh" as const,
    }),
  );
  const scheduleRefresh = vi.fn();
  const loadSources = vi.fn(async (): Promise<ListSource[]> => [source]);
  const adminTools = vi.fn((): Tool[] => []);
  const adminContext = vi.fn(
    (): { enabled: boolean; userId?: string } | undefined => undefined,
  );
  const executeAdmin = vi.fn().mockResolvedValue({ content: [] });
  const liveDiscovery = vi.fn(async (): Promise<Tool[]> => [tool]);
  const service = new ToolCatalogCallService({
    loadSources,
    coordinator: { getCatalog, scheduleRefresh },
    liveDiscovery,
    adminTools,
    execute: executeMcpOperation,
    adminContext,
    executeAdmin,
    options: async () => ({
      timeout: 1000,
      maxTotalTimeout: 5000,
      resetTimeoutOnProgress: true,
    }),
  });
  return {
    service,
    getCatalog,
    scheduleRefresh,
    loadSources,
    adminTools,
    adminContext,
    executeAdmin,
    liveDiscovery,
  };
}

describe("ToolCatalogCallService", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(executeMcpOperation).mockImplementation(async ({ attempt }) =>
      attempt({
        client: { request: vi.fn().mockResolvedValue({ content: [] }) },
      } as never),
    );
  });

  it("targets one server without global discovery", async () => {
    const f = fixture();
    await f.service.callTool(request, context);
    expect(f.getCatalog).toHaveBeenCalledWith(source.catalogSource, {
      mode: "no-refresh",
    });
    expect(executeMcpOperation).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        operation: "tools/call",
        serverUuid: "railway-id",
        retryOnTransportLoss: false,
      }),
    );
  });

  it("routes a current alias to its exact original name", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValue([
      {
        ...source,
        mappings: [
          { toolName: "deploy", status: "ACTIVE", overrideName: "release" },
        ],
      },
    ]);
    const upstreamRequest = vi.fn().mockResolvedValue({ content: [] });
    vi.mocked(executeMcpOperation).mockImplementation(async ({ attempt }) =>
      attempt({ client: { request: upstreamRequest } } as never),
    );
    await f.service.callTool(
      { ...request, params: { ...request.params, name: "railway__release" } },
      context,
    );
    expect(upstreamRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        params: expect.objectContaining({ name: "deploy" }),
      }),
      expect.anything(),
      expect.anything(),
    );
  });

  it("records the selected owner before the upstream call can change mappings", async () => {
    const f = fixture();
    let selected: { mcpServerUuid?: string; mcpServerName?: string } = {};
    vi.mocked(executeMcpOperation).mockImplementation(async ({ attempt }) => {
      expect(selected).toEqual({
        mcpServerUuid: "railway-id",
        mcpServerName: "railway",
      });
      f.loadSources.mockResolvedValue([]);
      return attempt({
        client: { request: vi.fn().mockResolvedValue({ content: [] }) },
      } as never);
    });
    await f.service.callTool(request, context, (identity) => {
      selected = identity;
    });
    expect(selected).toEqual({
      mcpServerUuid: "railway-id",
      mcpServerName: "railway",
    });
  });

  it("rejects inactive tools and unavailable catalogs before upstream I/O", async () => {
    const f = fixture();
    f.loadSources.mockResolvedValueOnce([
      { ...source, mappings: [{ toolName: "deploy", status: "INACTIVE" }] },
    ]);
    await expect(f.service.callTool(request, context)).rejects.toThrow();
    f.getCatalog.mockRejectedValueOnce(new CatalogUnavailableError());
    await expect(f.service.callTool(request, context)).rejects.toBeInstanceOf(
      CatalogUnavailableError,
    );
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });

  it("routes cached tools while an unrelated expired catalog is unavailable", async () => {
    const f = fixture();
    const other = {
      ...source,
      serverUuid: "other-id",
      serverName: "other",
      catalogSource: { params: { name: "other" } } as never,
    };
    f.loadSources.mockResolvedValue([source, other]);
    f.getCatalog.mockImplementation(async (catalogSource) => {
      if (catalogSource === other.catalogSource)
        throw new CatalogUnavailableError();
      return { tools: [tool], state: "fresh" as const };
    });
    await expect(f.service.callTool(request, context)).resolves.toMatchObject({
      content: [],
    });
    expect(f.liveDiscovery).not.toHaveBeenCalled();
    expect(executeMcpOperation).toHaveBeenCalledOnce();
  });

  it("does not enumerate an unrelated forwarded server for a direct call", async () => {
    const f = fixture();
    const unrelated: ListSource = {
      ...source,
      serverUuid: "forwarded-id",
      serverName: "search",
      catalogSource: undefined,
      liveParams: {
        name: "search",
        type: "STDIO",
        forward_headers: { "x-tenant": "x-tenant" },
      } as never,
    };
    f.loadSources.mockResolvedValue([source, unrelated]);

    await expect(
      f.service.callTool(request, {
        ...context,
        clientRequestHeaders: { "x-tenant": "tenant-a" },
      }),
    ).resolves.toMatchObject({ content: [] });
    expect(f.liveDiscovery).not.toHaveBeenCalled();
    expect(executeMcpOperation).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ serverUuid: "railway-id" }),
    );
  });

  it("includes forwarded live tools in collision resolution using current headers", async () => {
    const f = fixture();
    const forwarded: ListSource = {
      ...source,
      serverUuid: "forwarded-id",
      serverName: "railway!",
      liveParams: {
        name: "railway",
        forward_headers: { "x-tenant": "x-tenant" },
      } as never,
      catalogSource: undefined,
    };
    f.loadSources.mockResolvedValue([source, forwarded]);
    await expect(
      f.service.callTool(request, {
        ...context,
        clientRequestHeaders: { "x-tenant": "tenant-a" },
      }),
    ).rejects.toThrow();
    expect(f.liveDiscovery).toHaveBeenCalledWith(
      forwarded,
      expect.objectContaining({
        clientRequestHeaders: { "x-tenant": "tenant-a" },
      }),
      undefined,
    );
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });

  it("routes a forwarded live source with the current request headers", async () => {
    const f = fixture();
    const forwarded: ListSource = {
      ...source,
      catalogSource: undefined,
      liveParams: {
        name: "railway",
        type: "STDIO",
        forward_headers: { "x-tenant": "x-tenant" },
      } as never,
    };
    f.loadSources.mockResolvedValue([forwarded]);
    const caller = {
      ...context,
      clientRequestHeaders: { "x-tenant": "tenant-a" },
    };
    await expect(f.service.callTool(request, caller)).resolves.toMatchObject({
      content: [],
    });
    expect(f.liveDiscovery).toHaveBeenCalledWith(forwarded, caller, undefined);
    expect(executeMcpOperation).toHaveBeenCalledWith(
      expect.objectContaining({
        params: expect.objectContaining({ headers: expect.any(Object) }),
      }),
    );
  });

  it("omits collisions including an admin tool shortcut", async () => {
    const f = fixture();
    f.adminTools.mockReturnValue([{ ...tool, name: request.params.name }]);
    await expect(f.service.callTool(request, context)).rejects.toThrow();
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });

  it("dispatches a currently exposed admin route locally", async () => {
    const f = fixture();
    const adminName = "metamcp-admin__status";
    f.adminTools.mockReturnValue([{ ...tool, name: adminName }]);
    f.adminContext.mockReturnValue({ enabled: true, userId: "admin-user" });
    await f.service.callTool(
      { ...request, params: { name: adminName, arguments: {} } },
      context,
    );
    expect(f.executeAdmin).toHaveBeenCalledWith(adminName, "admin-user", {});
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });

  it("refreshes only a confirmed unknown-tool InvalidParams without retry", async () => {
    const f = fixture();
    const unknown = new McpError(
      ErrorCode.InvalidParams,
      "Unknown tool: deploy",
    );
    vi.mocked(executeMcpOperation).mockRejectedValueOnce(unknown);
    await expect(f.service.callTool(request, context)).rejects.toBe(unknown);
    expect(f.scheduleRefresh).toHaveBeenCalledWith(
      source.catalogSource,
      "unknown_tool",
    );
    expect(executeMcpOperation).toHaveBeenCalledOnce();
  });

  it.each([
    "Invalid project argument",
    "Tool argument not found",
    "Unknown tool argument",
  ])("does not refresh for unrelated InvalidParams: %s", async (message) => {
    const f = fixture();
    const invalid = new McpError(ErrorCode.InvalidParams, message);
    vi.mocked(executeMcpOperation).mockRejectedValueOnce(invalid);
    await expect(f.service.callTool(request, context)).rejects.toBe(invalid);
    expect(f.scheduleRefresh).not.toHaveBeenCalled();
  });
});
