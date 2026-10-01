import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../db", () => ({
  db: {
    transaction: (callback: (tx: object) => Promise<unknown>) => callback({}),
  },
}));
vi.mock("../db/repositories/tool-catalogs.repo", () => ({
  ToolCatalogRepository: class {
    invalidateByServer = vi.fn().mockResolvedValue(undefined);
  },
}));
vi.mock("../db/repositories", () => ({
  mcpServersRepository: {
    create: vi.fn(),
    findByUuid: vi.fn(),
    findByUuidForUpdate: vi.fn(),
    update: vi.fn(),
  },
  namespaceMappingsRepository: { findNamespacesByServerUuid: vi.fn() },
  oauthSessionsRepository: { bumpAuthSurfaceForServer: vi.fn() },
}));
vi.mock("../db/serializers", () => ({
  McpServersSerializer: { serializeMcpServer: (server: unknown) => server },
}));
vi.mock("../lib/metamcp/utils", () => ({
  convertDbServerToParams: vi.fn().mockResolvedValue(null),
}));
vi.mock("../lib/metamcp/mcp-server-pool", () => ({ mcpServerPool: {} }));
vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {},
}));
vi.mock("../lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  clearOverrideCache: vi.fn(),
}));
vi.mock("../lib/metamcp/server-error-tracker", () => ({
  serverErrorTracker: {},
}));
vi.mock("./pre-registered-oauth", () => ({
  hasOAuthAuthSurfaceChanged: vi.fn().mockReturnValue(false),
  persistPreRegisteredOAuthClient: vi.fn(),
}));
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), error: vi.fn() },
}));

import {
  mcpServersRepository,
  namespaceMappingsRepository,
} from "../db/repositories";
import { mcpServersImplementations } from "./mcp-servers.impl";

const baseServer = {
  uuid: "00000000-0000-4000-8000-000000000001",
  user_id: "owner",
  type: "STREAMABLE_HTTP",
  redirect_uri: null,
  oauth_required: false,
};

describe("durable server OAuth marker", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(
      namespaceMappingsRepository.findNamespacesByServerUuid,
    ).mockResolvedValue([]);
    vi.mocked(mcpServersRepository.findByUuidForUpdate).mockResolvedValue({
      ...baseServer,
      oauth_required: true,
    } as never);
  });

  it("defaults new static servers to false and marks supplied OAuth configuration", async () => {
    vi.mocked(mcpServersRepository.create).mockImplementation(
      async (input) =>
        ({
          ...baseServer,
          oauth_required: input.oauth_required ?? false,
        }) as never,
    );

    await mcpServersImplementations.create(
      {
        name: "static",
        type: "STREAMABLE_HTTP",
        url: "https://example.test/mcp",
        forward_headers: {},
      },
      "owner",
    );
    await mcpServersImplementations.create(
      {
        name: "oauth",
        type: "STREAMABLE_HTTP",
        url: "https://example.test/mcp",
        forward_headers: {},
        oauth_client_info: { client_id: "client" },
      },
      "owner",
    );

    expect(
      vi.mocked(mcpServersRepository.create).mock.calls[0][0].oauth_required,
    ).toBe(false);
    expect(
      vi.mocked(mcpServersRepository.create).mock.calls[1][0].oauth_required,
    ).toBe(true);
  });

  it("retains the marker after OAuth configuration is cleared", async () => {
    vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue({
      ...baseServer,
      oauth_required: true,
    } as never);
    vi.mocked(mcpServersRepository.update).mockImplementation(
      async (input) =>
        ({
          ...baseServer,
          ...input,
        }) as never,
    );

    const result = await mcpServersImplementations.update(
      {
        uuid: baseServer.uuid,
        name: "renamed",
        type: "STREAMABLE_HTTP",
        url: "https://example.test/mcp",
        forward_headers: {},
        oauth_client_info: { client_id: "" },
      },
      "owner",
    );

    expect(result.success).toBe(true);
    expect(
      vi.mocked(mcpServersRepository.update).mock.calls[0][0].oauth_required,
    ).toBe(true);
  });
});
