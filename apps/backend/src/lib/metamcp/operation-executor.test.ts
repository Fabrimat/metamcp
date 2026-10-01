import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { ServerParameters } from "@repo/zod-types";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { OAuthCredentialSnapshot } from "../../db/repositories/oauth-sessions.repo";
import { OAuthExecutionError } from "../oauth-upstream/oauth-errors";
import { executeMcpOperation } from "./operation-executor";

const h = vi.hoisted(() => ({
  acquire: vi.fn(),
  legacyAcquire: vi.fn(),
  cleanupServer: vi.fn(),
  evictIncompatible: vi.fn(),
  refresh: vi.fn(),
  markTerminal: vi.fn(),
  invalidate: vi.fn(),
  prepare: vi.fn(),
  catalogMarkTerminal: vi.fn(),
  afterTerminalResult: vi.fn(),
}));
vi.mock("./mcp-server-pool", () => ({
  mcpServerPool: {
    withConnectionModeLease: async (
      _server: string,
      _user: string,
      _mode: string,
      task: () => Promise<unknown>,
    ) => task(),
    evictIncompatibleConnectionsForKey: h.evictIncompatible,
    getCredentialAwareSession: h.acquire,
    getLegacySession: h.legacyAcquire,
    cleanupServerSessions: h.cleanupServer,
    invalidateCredentialConnections: h.invalidate,
    discardConnection: async (client: { cleanup(): Promise<void> }) => {
      await client.cleanup();
    },
  },
}));
vi.mock("../oauth-upstream/refresh-coordinator", () => ({
  OAuthRefreshCoordinator: class {
    refresh = h.refresh;
    markTerminal = h.markTerminal;
  },
}));
vi.mock("../oauth-upstream/credential-manager", () => ({
  credentialManager: { prepare: h.prepare },
}));
vi.mock("./tool-catalog/authorization-lifecycle", () => ({
  catalogAuthorizationLifecycleFor: () => ({
    markTerminal: h.catalogMarkTerminal,
    afterTerminalResult: h.afterTerminalResult,
  }),
}));
vi.mock("../oauth-upstream/provider", () => ({
  OAuthUpstreamClientProvider: class {},
}));
vi.mock("../oauth-upstream/token-exchange", () => ({
  resolveOAuthTokenContext: vi.fn(),
}));
vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

const params: ServerParameters = {
  uuid: "server",
  name: "server",
  description: "",
  status: "active",
  stderr: "inherit",
  created_at: "2026-09-30",
  type: "STREAMABLE_HTTP",
  url: "https://provider.test/mcp",
  oauth_user_id: "user",
};
const credential = (generation: number) => ({
  uuid: "credential",
  token_generation: generation,
  authorization_state: "AUTHORIZED",
});
const http = (status: number) => Object.assign(new Error(""), { status });
const target = {
  sessionId: "session",
  serverUuid: "server",
  params,
  retryOnTransportLoss: false,
};
const attempt = vi.fn();
const execute = (
  overrides: Partial<Parameters<typeof executeMcpOperation>[0]> = {},
) =>
  executeMcpOperation({
    ...target,
    operation: "tools/list",
    deadlineAt: Date.now() + 30_000,
    attempt,
    ...overrides,
  });

describe("pooled operation recovery", () => {
  beforeEach(() => {
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
    vi.clearAllMocks();
    attempt.mockReset().mockResolvedValue({ ok: true });
    h.prepare.mockReset().mockResolvedValue({ params });
    let generation = 4;
    h.acquire.mockReset().mockImplementation(async () => {
      await h.prepare();
      return {
        client: {},
        credentialUuid: "credential",
        tokenGeneration: generation++,
        oauthUserId: "user",
        cleanup: vi.fn(),
      };
    });
    h.legacyAcquire.mockReset().mockImplementation(async () => ({
      client: {},
      cleanup: vi.fn(),
    }));
    h.cleanupServer.mockReset().mockResolvedValue(undefined);
    h.evictIncompatible.mockReset().mockResolvedValue(undefined);
    h.refresh
      .mockReset()
      .mockResolvedValue({ kind: "refreshed", credential: credential(5) });
    h.markTerminal.mockReset().mockResolvedValue({
      kind: "terminal",
      credential: credential(6),
      error: new OAuthExecutionError("reauthorization_required"),
    });
    h.catalogMarkTerminal.mockReset().mockImplementation(h.markTerminal);
    h.afterTerminalResult.mockReset().mockResolvedValue(undefined);
  });

  it.each([
    ["off", "tools/list", false],
    ["list", "tools/list", true],
    ["list", "tools/call", false],
    ["all", "tools/call", true],
  ] as const)("enforces mode %s for %s", async (mode, operation, enabled) => {
    process.env.MCP_OAUTH_EXECUTOR_MODE = mode;
    await execute({ operation });
    expect(h.acquire).toHaveBeenCalledTimes(enabled ? 1 : 0);
    expect(h.legacyAcquire).toHaveBeenCalledTimes(enabled ? 0 : 1);
  });

  it("closes credential-aware connections before transitioning to legacy", async () => {
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
    await execute({ operation: "tools/call" });
    process.env.MCP_OAUTH_EXECUTOR_MODE = "list";
    await execute({ operation: "tools/call" });
    expect(h.evictIncompatible).toHaveBeenCalledWith(
      "server",
      "user",
      "legacy",
    );
    expect(h.evictIncompatible.mock.invocationCallOrder[0]).toBeLessThan(
      h.legacyAcquire.mock.invocationCallOrder[0],
    );
  });

  it("prepares canonical credentials before arbitrary operations", async () => {
    await expect(
      execute({ operation: "completion/complete" }),
    ).resolves.toEqual({ ok: true });
    expect(h.prepare).toHaveBeenCalledTimes(1);
    expect(h.prepare.mock.invocationCallOrder[0]).toBeLessThan(
      attempt.mock.invocationCallOrder[0],
    );
  });

  describe.each([
    [
      "StreamableHTTPError",
      (status: number) => new StreamableHTTPError(status, ""),
    ],
    [
      "SseError",
      (status: number) =>
        new SseError(
          status,
          "",
          Object.assign(new Event("error"), { code: status, message: "" }),
        ),
    ],
  ] as const)("real SDK %s", (_name, error) => {
    it("refreshes a structured 401 from its HTTP code and retries once", async () => {
      attempt.mockRejectedValueOnce(error(401));
      await expect(execute()).resolves.toEqual({ ok: true });
      expect(h.refresh).toHaveBeenCalledTimes(1);
      expect(attempt).toHaveBeenCalledTimes(2);
    });
    it.each([429, 503])(
      "maps HTTP %s to a temporary failure without refreshing",
      async (status) => {
        attempt.mockRejectedValue(error(status));
        await expect(execute()).rejects.toMatchObject({
          failureCode: "temporary_upstream_failure",
          diagnostic: { httpStatus: status },
        });
        expect(h.refresh).not.toHaveBeenCalled();
        expect(attempt).toHaveBeenCalledTimes(1);
      },
    );
  });

  it.each([401, 429, 503, -32603])(
    "does not classify generic error code %s as an HTTP status",
    async (code) => {
      const error = Object.assign(new Error(""), { code });
      attempt.mockRejectedValue(error);
      await expect(execute()).rejects.toBe(error);
      expect(h.refresh).not.toHaveBeenCalled();
      expect(attempt).toHaveBeenCalledTimes(1);
    },
  );
  it("proactively refreshes an expiring canonical credential before the first arbitrary operation", async () => {
    const { CredentialManager } = await vi.importActual<
      typeof import("../oauth-upstream/credential-manager")
    >("../oauth-upstream/credential-manager");
    const canonical: OAuthCredentialSnapshot = {
      uuid: "credential",
      mcp_server_uuid: "server",
      user_id: "user",
      authorization_state: "AUTHORIZED",
      token_generation: 4,
      auth_surface_revision: 1,
      authorization_epoch: "epoch",
      provider_subject: null,
      tokens: {
        access_token: "OLD",
        refresh_token: "RT",
        token_type: "Bearer",
        expires_at: Date.now() + 10_000,
      },
      tokens_issued_at: new Date(),
      client_information: { client_id: "client" },
      code_verifier: null,
      expected_state: null,
      discovery_state: null,
      created_at: new Date(),
      updated_at: new Date(),
    };
    const manager = new CredentialManager({
      repository: { findCredential: vi.fn().mockResolvedValue(canonical) },
      refreshCoordinator: { refresh: h.refresh },
    });
    h.refresh.mockResolvedValue({
      kind: "refreshed",
      credential: {
        ...canonical,
        token_generation: 5,
        tokens: {
          ...canonical.tokens,
          access_token: "NEW",
          expires_at: Date.now() + 120_000,
        },
      },
    });
    h.prepare.mockImplementation(manager.prepare.bind(manager));
    h.acquire.mockImplementation(
      async (_session, _server, params, _namespace, deadlineAt) => {
        const prepared = await h.prepare({
          params,
          deadlineAt,
          refreshWindowMs: 60_000,
        });
        return {
          ...prepared,
          client: {},
          cleanup: vi.fn().mockResolvedValue(undefined),
        };
      },
    );
    await expect(
      execute({ operation: "completion/complete" }),
    ).resolves.toEqual({ ok: true });
    expect(h.prepare).toHaveBeenCalledTimes(1);
    expect(h.refresh).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ expectedGeneration: 4, reason: "proactive" }),
    );
    expect(h.refresh.mock.invocationCallOrder[0]).toBeLessThan(
      attempt.mock.invocationCallOrder[0],
    );
    expect(attempt.mock.calls[0][0]).toMatchObject({ tokenGeneration: 5 });
  });
  it("refreshes a blank structured 401 and reacquires exactly once", async () => {
    attempt.mockRejectedValueOnce(http(401));
    await expect(execute()).resolves.toEqual({ ok: true });
    expect(h.refresh).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        key: { mcp_server_uuid: "server", user_id: "user" },
        expectedGeneration: 4,
        reason: "unauthorized",
      }),
    );
    expect(h.acquire).toHaveBeenCalledTimes(2);
    expect(attempt).toHaveBeenCalledTimes(2);
    expect(h.invalidate).toHaveBeenCalledWith("server", "user", 5);
  });
  it("marks a repeated 401 terminal using the retry generation", async () => {
    attempt.mockRejectedValue(http(401));
    await expect(execute()).rejects.toMatchObject({ status: 401 });
    expect(h.refresh).toHaveBeenCalledTimes(1);
    expect(attempt).toHaveBeenCalledTimes(2);
    expect(h.markTerminal).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        observedGeneration: 5,
        reason: "second_unauthorized",
      }),
    );
  });
  it("does not close a newer generation when terminal CAS loses", async () => {
    attempt.mockRejectedValue(http(401));
    h.markTerminal.mockResolvedValue({
      kind: "already_current",
      credential: credential(6),
    });
    await expect(execute()).rejects.toMatchObject({ status: 401 });
    expect(h.invalidate).toHaveBeenCalledTimes(1);
    expect(h.invalidate).not.toHaveBeenCalledWith("server", "user", 6);
  });
  it.each([new Error("HTTP 401 Unauthorized"), http(403)])(
    "never refreshes unstructured auth text or plain 403",
    async (error) => {
      attempt.mockRejectedValue(error);
      await expect(execute()).rejects.toBe(error);
      expect(h.refresh).not.toHaveBeenCalled();
      expect(attempt).toHaveBeenCalledTimes(1);
    },
  );
  it.each([http(429), http(500), http(503), new TypeError("fetch failed")])(
    "surfaces temporary upstream failures without refresh",
    async (error) => {
      attempt.mockRejectedValue(error);
      await expect(execute()).rejects.toMatchObject({
        failureCode: "temporary_upstream_failure",
      });
      expect(h.refresh).not.toHaveBeenCalled();
      expect(attempt).toHaveBeenCalledTimes(1);
    },
  );
  it("does not replay an ambiguous tool call", async () => {
    attempt.mockRejectedValue(new Error("connection reset"));
    await expect(execute({ operation: "tools/call" })).rejects.toMatchObject({
      failureCode: "temporary_upstream_failure",
    });
    expect(attempt).toHaveBeenCalledTimes(1);
  });
  it("retries a safe list once after transport loss", async () => {
    attempt.mockRejectedValueOnce(new Error("connection reset"));
    await expect(execute({ retryOnTransportLoss: true })).resolves.toEqual({
      ok: true,
    });
    expect(attempt).toHaveBeenCalledTimes(2);
    expect(h.acquire).toHaveBeenCalledTimes(2);
    expect(h.refresh).not.toHaveBeenCalled();
  });
  it("does not multiply transport and authorization retries", async () => {
    attempt
      .mockRejectedValueOnce(http(401))
      .mockRejectedValueOnce(new Error("connection reset"));
    await expect(execute({ retryOnTransportLoss: true })).rejects.toMatchObject(
      { failureCode: "temporary_upstream_failure" },
    );
    expect(attempt).toHaveBeenCalledTimes(2);
  });
  it("uses already_current without invalidating its generation", async () => {
    attempt.mockRejectedValueOnce(http(401));
    h.refresh.mockResolvedValue({
      kind: "already_current",
      credential: credential(9),
    });
    await execute();
    expect(h.invalidate).toHaveBeenCalledExactlyOnceWith("server", "user", 9);
    expect(attempt).toHaveBeenCalledTimes(2);
  });
  it.each(["refresh", "markTerminal"] as const)(
    "surfaces %s temporary failure without additional invalidation",
    async (method) => {
      attempt.mockRejectedValue(http(401));
      h[method].mockResolvedValue({
        kind: "temporary_failure",
        error: new OAuthExecutionError("timeout"),
      });
      await expect(execute()).rejects.toMatchObject({ failureCode: "timeout" });
      expect(h.invalidate).toHaveBeenCalledTimes(method === "refresh" ? 0 : 1);
    },
  );
  it("bounds a pending attempt by the operation deadline", async () => {
    attempt.mockImplementation(() => new Promise(() => {}));
    await expect(
      execute({ deadlineAt: Date.now() + 30 }),
    ).rejects.toMatchObject({ failureCode: "timeout" });
  });
});
