import { beforeEach, describe, expect, it, vi } from "vitest";

// Mock logger to avoid path alias resolution issues in tests, and to keep
// the test output quiet.
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

// vi.mock factories are hoisted above all other top-level statements, so
// anything they reference must go through vi.hoisted() rather than a
// plain top-level const (see https://vitest.dev/api/vi.html#vi-hoisted).
const { findByMcpServerAndUser, queryRows, SERVER_ROW } = vi.hoisted(() => ({
  findByMcpServerAndUser: vi.fn(),
  queryRows: vi.fn(),
  SERVER_ROW: {
    uuid: "11111111-1111-1111-1111-111111111111",
    name: "reclaim",
    description: "test server",
    type: "STREAMABLE_HTTP" as const,
    command: null,
    args: null,
    env: null,
    url: "https://api.reclaim.ai/mcp",
    created_at: new Date("2026-01-01T00:00:00Z"),
    bearerToken: null,
    headers: {},
    forward_headers: {},
    oauth_required: false,
    status: "ACTIVE",
    error_status: "NONE",
    namespace_user_id: "user-1",
    server_user_id: null,
  },
}));

// getMcpServers reaches the real oauth_sessions row through
// oauthSessionsRepository.findByMcpServerAndUser — mock it directly instead
// of the underlying `db` client so we can control what a session's
// persisted tokens look like per test.
vi.mock("../../db/repositories/index", () => ({
  oauthSessionsRepository: { findByMcpServerAndUser },
}));

// getMcpServers' own DB query (mcp_servers JOIN namespace_server_mappings)
// goes through this chainable `db` client — stub the chain to resolve to a
// single fixed row so we can assert on the ServerParameters produced.
vi.mock("../../db/index", () => ({
  db: {
    select: () => ({
      from: () => {
        const query = {
          innerJoin: () => query,
          where: queryRows,
        };
        return query;
      },
    }),
  },
}));

import { getMcpServers } from "./fetch-metamcp";

describe("getMcpServers — expires_at must survive into ServerParameters.oauth_tokens", () => {
  it("keeps an ERROR-health server in aggregate discovery", async () => {
    queryRows.mockResolvedValue([{ ...SERVER_ROW, error_status: "ERROR" }]);
    findByMcpServerAndUser.mockResolvedValue(undefined);

    const servers = await getMcpServers("namespace-uuid");

    expect(Object.keys(servers)).toContain(SERVER_ROW.uuid);
    expect(servers[SERVER_ROW.uuid].error_status).toBe("error");
  });

  it("preserves OAuth-required policy when its credential row is missing", async () => {
    queryRows.mockResolvedValue([{ ...SERVER_ROW, oauth_required: true }]);
    findByMcpServerAndUser.mockResolvedValue(undefined);
    const servers = await getMcpServers("namespace-uuid");
    expect(servers[SERVER_ROW.uuid]).toMatchObject({
      oauth_required: true,
      oauth_credential_uuid: undefined,
    });
  });

  it("carries canonical credential identity, generation and authorization state", async () => {
    queryRows.mockResolvedValue([SERVER_ROW]);
    findByMcpServerAndUser.mockResolvedValue({
      uuid: "credential-a",
      token_generation: 7,
      authorization_state: "REVOKED",
      tokens: null,
    });
    const servers = await getMcpServers("namespace-uuid");
    expect(servers[SERVER_ROW.uuid]).toMatchObject({
      oauth_credential_uuid: "credential-a",
      oauth_token_generation: 7,
      oauth_authorization_state: "REVOKED",
    });
  });
  beforeEach(() => {
    vi.clearAllMocks();
    queryRows.mockResolvedValue([SERVER_ROW]);
  });
  // This pins the specific trap called out in the proactive-refresh design:
  // getMcpServers copies oauth_sessions.tokens into ServerParameters.oauth_tokens
  // field-by-field (not a spread). A test that only checks the arithmetic
  // helper (withExpiresAt) would stay green even if this copy silently
  // dropped the new field — client.ts's proactive-refresh gate would then
  // never see an expires_at and would never fire.
  it("carries a persisted expires_at through into ServerParameters.oauth_tokens.expires_at", async () => {
    findByMcpServerAndUser.mockResolvedValue({
      tokens: {
        access_token: "AT_1",
        token_type: "Bearer",
        expires_in: 3600,
        expires_at: 1893456000000,
        refresh_token: "RT_1",
      },
    });

    const servers = await getMcpServers("namespace-uuid");
    const server = servers[SERVER_ROW.uuid];

    expect(server).toBeDefined();
    expect(server.oauth_tokens?.expires_at).toBe(1893456000000);
    expect(server.oauth_tokens?.access_token).toBe("AT_1");
    expect(server.oauth_tokens?.refresh_token).toBe("RT_1");
  });

  it("leaves oauth_tokens.expires_at undefined when the session has none", async () => {
    findByMcpServerAndUser.mockResolvedValue({
      tokens: {
        access_token: "AT_2",
        token_type: "Bearer",
        refresh_token: "RT_2",
      },
    });

    const servers = await getMcpServers("namespace-uuid");
    expect(servers[SERVER_ROW.uuid].oauth_tokens?.expires_at).toBeUndefined();
  });

  it("returns oauth_tokens: null when there is no oauth_sessions row", async () => {
    findByMcpServerAndUser.mockResolvedValue(undefined);

    const servers = await getMcpServers("namespace-uuid");
    expect(servers[SERVER_ROW.uuid].oauth_tokens).toBeNull();
  });
});

describe("getMcpServers — namespace OAuth principal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("loads separate sessions when the same public server is mapped into two user-owned namespaces", async () => {
    queryRows
      .mockResolvedValueOnce([
        {
          ...SERVER_ROW,
          namespace_user_id: "namespace-owner-a",
          server_user_id: null,
        },
      ])
      .mockResolvedValueOnce([
        {
          ...SERVER_ROW,
          namespace_user_id: "namespace-owner-b",
          server_user_id: null,
        },
      ]);
    findByMcpServerAndUser
      .mockResolvedValueOnce({
        tokens: { access_token: "TOKEN_A", token_type: "Bearer" },
      })
      .mockResolvedValueOnce({
        tokens: { access_token: "TOKEN_B", token_type: "Bearer" },
      });

    const namespaceA = await getMcpServers("namespace-a");
    const namespaceB = await getMcpServers("namespace-b");

    expect(findByMcpServerAndUser).toHaveBeenNthCalledWith(
      1,
      SERVER_ROW.uuid,
      "namespace-owner-a",
    );
    expect(findByMcpServerAndUser).toHaveBeenNthCalledWith(
      2,
      SERVER_ROW.uuid,
      "namespace-owner-b",
    );
    expect(namespaceA[SERVER_ROW.uuid].oauth_user_id).toBe("namespace-owner-a");
    expect(namespaceA[SERVER_ROW.uuid].oauth_tokens?.access_token).toBe(
      "TOKEN_A",
    );
    expect(namespaceB[SERVER_ROW.uuid].oauth_user_id).toBe("namespace-owner-b");
    expect(namespaceB[SERVER_ROW.uuid].oauth_tokens?.access_token).toBe(
      "TOKEN_B",
    );
  });

  it("falls back to the private server owner when the namespace is public", async () => {
    queryRows.mockResolvedValue([
      {
        ...SERVER_ROW,
        namespace_user_id: null,
        server_user_id: "server-owner",
      },
    ]);
    findByMcpServerAndUser.mockResolvedValue({
      tokens: { access_token: "SERVER_TOKEN", token_type: "Bearer" },
    });

    const servers = await getMcpServers("public-namespace");

    expect(findByMcpServerAndUser).toHaveBeenCalledWith(
      SERVER_ROW.uuid,
      "server-owner",
    );
    expect(servers[SERVER_ROW.uuid].oauth_user_id).toBe("server-owner");
    expect(servers[SERVER_ROW.uuid].oauth_tokens?.access_token).toBe(
      "SERVER_TOKEN",
    );
  });

  it("does not query OAuth sessions when both namespace and server are public", async () => {
    queryRows.mockResolvedValue([
      {
        ...SERVER_ROW,
        namespace_user_id: null,
        server_user_id: null,
      },
    ]);

    const servers = await getMcpServers("public-namespace");

    expect(findByMcpServerAndUser).not.toHaveBeenCalled();
    expect(servers[SERVER_ROW.uuid].oauth_user_id).toBeUndefined();
    expect(servers[SERVER_ROW.uuid].oauth_tokens).toBeNull();
  });
});
