import type { ServerParameters } from "@repo/zod-types";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { OAuthCredentialSnapshot } from "../../db/repositories/oauth-sessions.repo";

vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

// Canonical DB preparation is covered by credential-manager.test.ts.
// Stub the transitive DB import; these tests exercise transport construction.
vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

const { prepare } = vi.hoisted(() => ({ prepare: vi.fn() }));
const { transportClose } = vi.hoisted(() => ({
  transportClose: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("../oauth-upstream/credential-manager", () => ({
  credentialManager: { prepare },
  getCanonicalAuthorization: vi.fn().mockResolvedValue({ state: "AUTHORIZED" }),
}));
vi.mock("./tool-catalog/authorization-lifecycle", () => ({
  catalogAuthorizationLifecycleFor: (coordinator: {
    markTerminal: unknown;
  }) => ({
    markTerminal: coordinator.markTerminal,
    afterTerminalResult: vi.fn().mockResolvedValue(undefined),
  }),
}));
beforeEach(() => {
  prepare
    .mockReset()
    .mockImplementation(async ({ params }) => ({ params: { ...params } }));
});

const { refresh, markTerminal } = vi.hoisted(() => ({
  refresh: vi.fn(),
  markTerminal: vi.fn(),
}));
vi.mock("../oauth-upstream/refresh-coordinator", () => ({
  OAuthRefreshCoordinator: class {
    refresh = refresh;
    markTerminal = markTerminal;
  },
}));

// Capture what createMetaMcpClient hands to the SDK transports so tests
// can assert on the Authorization header without depending on the real
// SDK transport's internal (unexported) state.
vi.mock("@modelcontextprotocol/sdk/client/streamableHttp.js", async () => {
  const actual = await vi.importActual<
    typeof import("@modelcontextprotocol/sdk/client/streamableHttp.js")
  >("@modelcontextprotocol/sdk/client/streamableHttp.js");
  class StreamableHTTPClientTransport {
    static instances: StreamableHTTPClientTransport[] = [];
    url: URL;
    opts?: Record<string, unknown>;
    constructor(url: URL, opts?: Record<string, unknown>) {
      this.url = url;
      this.opts = opts;
      StreamableHTTPClientTransport.instances.push(this);
    }
    async close() {
      await transportClose();
    }
  }
  return { ...actual, StreamableHTTPClientTransport };
});

vi.mock("@modelcontextprotocol/sdk/client/sse.js", async () => {
  const actual = await vi.importActual<
    typeof import("@modelcontextprotocol/sdk/client/sse.js")
  >("@modelcontextprotocol/sdk/client/sse.js");
  class SSEClientTransport {
    static instances: SSEClientTransport[] = [];
    url: URL;
    opts?: Record<string, unknown>;
    constructor(url: URL, opts?: Record<string, unknown>) {
      this.url = url;
      this.opts = opts;
      SSEClientTransport.instances.push(this);
    }
    async close() {}
  }
  return { ...actual, SSEClientTransport };
});

// Controls what `client.connect(transport)` does per attempt, so tests can
// drive connectMetaMcpClient's reactive 401-refresh cascade without a real
// SDK handshake.
const clientConnect = vi.fn();
vi.mock("@modelcontextprotocol/sdk/client/index.js", () => {
  class Client {
    connect(...args: unknown[]) {
      return clientConnect(...args);
    }
    async close() {}
  }
  return { Client };
});

import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { credentialTransportRegistry } from "../oauth-upstream/credential-transport-registry";
import { type ConnectedClient, connectMetaMcpClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";
import { executeMcpOperation } from "./operation-executor";

// The import above resolves, at runtime, to the mock class defined in the
// vi.mock factory (same module instance createMetaMcpClient constructs
// against) — but its *type* still comes from the real SDK's .d.ts, which
// has neither `instances` nor `opts`. Cast to the shape our mock actually
// has instead of asserting against the real SDK type.
interface MockTransport {
  url: URL;
  opts?: Record<string, unknown>;
}
interface MockTransportClass {
  instances: MockTransport[];
}
const MockStreamableHTTPClientTransport =
  StreamableHTTPClientTransport as unknown as MockTransportClass;

function authHeaderOf(
  transport: MockTransport | undefined,
): string | undefined {
  const requestInit = transport?.opts?.requestInit as
    | { headers?: Record<string, string> }
    | undefined;
  return requestInit?.headers?.Authorization;
}

function makeServer(
  overrides: Partial<ServerParameters> = {},
): ServerParameters {
  return {
    uuid: "server-1",
    name: "reclaim",
    description: "",
    type: "STREAMABLE_HTTP",
    created_at: new Date().toISOString(),
    status: "active",
    stderr: "inherit" as const,
    url: "https://api.reclaim.ai/mcp",
    headers: {},
    ...overrides,
  };
}

function makePool(maxConnectionsPerServer = 5): McpServerPool {
  const PoolConstructor = McpServerPool as unknown as new (
    defaultIdleCount: number,
    maxTotalConnections: number,
    maxConnectionsPerServer: number,
  ) => McpServerPool;
  return new PoolConstructor(0, 100, maxConnectionsPerServer);
}

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let release: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { promise, resolve: () => release?.() };
}

describe("canonical HTTP client preparation", () => {
  beforeEach(() => {
    prepare
      .mockReset()
      .mockImplementation(async ({ params }) => ({ params: { ...params } }));
    clientConnect.mockReset().mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
  });
  it("opens the transport with canonical tokens and tags the connection", async () => {
    const params = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "STALE", token_type: "Bearer" },
    });
    prepare.mockResolvedValue({
      params: {
        ...params,
        oauth_tokens: { access_token: "CANONICAL", token_type: "Bearer" },
      },
      credentialUuid: "credential-a",
      tokenGeneration: 7,
      authorizationState: "AUTHORIZED",
    });
    const connected = await connectMetaMcpClient(params);
    expect(authHeaderOf(MockStreamableHTTPClientTransport.instances[0])).toBe(
      "Bearer CANONICAL",
    );
    expect(connected).toMatchObject({
      credentialUuid: "credential-a",
      tokenGeneration: 7,
      oauthUserId: "user-a",
    });
    expect(params.oauth_tokens?.access_token).toBe("STALE");
  });
  it("does not open a transport when canonical authorization is terminal", async () => {
    prepare.mockRejectedValue(new Error("terminal"));
    await expect(connectMetaMcpClient(makeServer())).rejects.toThrow(
      "terminal",
    );
    expect(MockStreamableHTTPClientTransport.instances).toHaveLength(0);
  });
  it.each(["resolve", "reject"] as const)(
    "terminal invalidation closes a pending transport immediately and suppresses late %s and retry",
    async (outcome) => {
      const pool = makePool();
      const params = makeServer({ oauth_user_id: "user-a" });
      prepare.mockResolvedValue({
        params,
        credentialUuid: "credential-pending",
        tokenGeneration: 7,
        authorizationState: "AUTHORIZED",
      });
      transportClose.mockClear();
      let finish!: () => void;
      let started!: () => void;
      const connecting = new Promise<void>((resolve) => {
        started = resolve;
      });
      const handshake = new Promise<void>((resolve, reject) => {
        finish = () =>
          outcome === "resolve" ? resolve() : reject(new Error("HTTP 401"));
      });
      clientConnect.mockImplementationOnce(() => {
        started();
        return handshake;
      });
      try {
        const acquisition = pool.getSession("same", params.uuid, params);
        await connecting;
        await credentialTransportRegistry.invalidate("credential-pending");
        // This assertion runs while the handshake promise is still unresolved.
        expect(transportClose).toHaveBeenCalledTimes(1);
        finish();
        await expect(acquisition).resolves.toBeUndefined();
        expect(clientConnect).toHaveBeenCalledTimes(1);
        expect(prepare).toHaveBeenCalledTimes(1);
        expect(transportClose).toHaveBeenCalledTimes(1);
        expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
      } finally {
        finish();
        await pool.cleanupAll();
      }
    },
  );
});

describe("initialization shares the operation recovery budget", () => {
  beforeEach(() => {
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
  });

  it.each(["operation", "normal"] as const)(
    "preserves the current credential and normal prewarm through %s acquisition",
    async (entry) => {
      const { CredentialManager } = await vi.importActual<
        typeof import("../oauth-upstream/credential-manager")
      >("../oauth-upstream/credential-manager");
      let canonical: OAuthCredentialSnapshot = {
        uuid: "credential-a",
        mcp_server_uuid: "server-1",
        user_id: "user-a",
        authorization_state: "AUTHORIZED",
        token_generation: 4,
        auth_surface_revision: 1,
        authorization_epoch: "epoch",
        provider_subject: null,
        tokens: {
          access_token: "TOKEN_4",
          refresh_token: "RT",
          token_type: "Bearer",
          expires_at: Date.now() + 120_000,
        },
        tokens_issued_at: new Date(),
        client_information: { client_id: "client" },
        code_verifier: null,
        expected_state: null,
        discovery_state: null,
        created_at: new Date(),
        updated_at: new Date(),
      };
      refresh.mockImplementation(async () => {
        canonical = {
          ...canonical,
          token_generation: canonical.token_generation + 1,
          tokens: {
            access_token: "ROTATED",
            refresh_token: "RT",
            token_type: "Bearer",
            expires_at: Date.now() + 10_000,
          },
        };
        return { kind: "refreshed", credential: canonical };
      });
      const manager = new CredentialManager({
        repository: {
          findCredential: vi.fn().mockImplementation(async () => canonical),
        },
        refreshCoordinator: { refresh },
      });
      prepare.mockImplementation(manager.prepare.bind(manager));
      clientConnect.mockResolvedValue(undefined);
      const params = makeServer({ oauth_user_id: "user-a" });
      const pool = makePool();
      const state = pool as unknown as { creatingIdleSessions: Set<string> };
      const attempt = vi
        .fn()
        .mockImplementationOnce(async () => {
          await vi.waitFor(() =>
            expect(state.creatingIdleSessions.size).toBe(0),
          );
          throw Object.assign(new Error(""), { status: 401 });
        })
        .mockImplementationOnce(async (client: ConnectedClient) => {
          const cleanup = vi.spyOn(client, "cleanup");
          await vi.waitFor(() =>
            expect(state.creatingIdleSessions.size).toBe(0),
          );
          expect(canonical.token_generation).toBe(5);
          expect(client.tokenGeneration).toBe(canonical.token_generation);
          expect(cleanup).not.toHaveBeenCalled();
          return { ok: true };
        });
      try {
        if (entry !== "operation") {
          // Direct pool acquisition: no external recovery context or forwarded headers.
          const client = await pool.getSession(
            "raw-acquisition",
            params.uuid,
            params,
          );
          if (!client) throw new Error("expected a connected client");
          const cleanup = vi.spyOn(client, "cleanup");
          await vi.waitFor(() =>
            expect(state.creatingIdleSessions.size).toBe(0),
          );
          expect(refresh).not.toHaveBeenCalled();
          expect(canonical.token_generation).toBe(4);
          expect(client.tokenGeneration).toBe(canonical.token_generation);
          expect(cleanup).not.toHaveBeenCalled();
          expect(
            Object.values(pool.getSessionConnections("raw-acquisition") ?? {}),
          ).toContain(client);
          expect(clientConnect).toHaveBeenCalledTimes(2);
          expect(pool.getPoolStatus()).toMatchObject({
            active: 1,
            idle: 1,
          });
          return;
        }
        await expect(
          executeMcpOperation(
            {
              operation: "tools/list",
              sessionId: "refresh-prewarm",
              serverUuid: params.uuid,
              params,
              deadlineAt: Date.now() + 5000,
              retryOnTransportLoss: true,
              attempt,
            },
            { pool },
          ),
        ).resolves.toEqual({ ok: true });
        expect(refresh).toHaveBeenCalledTimes(1);
        expect(attempt).toHaveBeenCalledTimes(2);
      } finally {
        await vi.waitFor(() => expect(state.creatingIdleSessions.size).toBe(0));
        await pool.cleanupAll();
      }
    },
  );

  it("does not run a second auth-recovery cascade during direct pool acquisition", async () => {
    const params = makeServer({
      oauth_user_id: "user-a",
      forward_headers: { authorization: "forwarded" },
    });
    let reads = 0;
    prepare.mockImplementation(async ({ params }) => ({
      params,
      credentialUuid: "credential-a",
      tokenGeneration: ++reads < 3 ? 4 : 5,
    }));
    const unauthorized = Object.assign(new Error(""), { status: 401 });
    clientConnect.mockRejectedValue(unauthorized);
    const pool = makePool();
    try {
      await expect(pool.getSession("new", params.uuid, params)).rejects.toBe(
        unauthorized,
      );
      expect(clientConnect).toHaveBeenCalledTimes(1);
      expect(refresh).not.toHaveBeenCalled();
    } finally {
      await pool.cleanupAll();
    }
  });

  it("propagates a raw acquisition deadline to initialization", async () => {
    vi.useFakeTimers();
    const gate = deferred();
    const started = deferred();
    clientConnect.mockImplementation(() => {
      started.resolve();
      return gate.promise;
    });
    const params = makeServer({
      forward_headers: { authorization: "forwarded" },
    });
    const pool = makePool();
    let failure: unknown;
    const acquisition = pool
      .getCredentialAwareSession(
        "deadline",
        params.uuid,
        params,
        undefined,
        Date.now() + 50,
      )
      .catch((error) => {
        failure = error;
      });
    try {
      await started.promise;
      await vi.advanceTimersByTimeAsync(51);
      expect(failure).toMatchObject({ failureCode: "timeout" });
    } finally {
      gate.resolve();
      await acquisition;
      await pool.cleanupAll();
      vi.useRealTimers();
    }
  });

  beforeEach(() => {
    clientConnect.mockReset();
    refresh.mockReset().mockResolvedValue({
      kind: "refreshed",
      credential: { uuid: "credential-a", token_generation: 5 },
    });
    markTerminal
      .mockReset()
      .mockResolvedValue({ kind: "terminal", error: new Error("terminal") });
    MockStreamableHTTPClientTransport.instances.length = 0;
    let generation = 4;
    prepare.mockImplementation(async ({ params }) => ({
      params: {
        ...params,
        oauth_tokens: {
          access_token: "TOKEN_" + generation,
          token_type: "Bearer",
        },
      },
      credentialUuid: "credential-a",
      tokenGeneration: generation++,
    }));
  });

  it("bounds pooled initialize to one coordinator refresh and one retry", async () => {
    const params = makeServer({
      oauth_user_id: "user-a",
      forward_headers: { authorization: "forwarded" },
    });
    const error = Object.assign(new Error(""), { status: 401 });
    clientConnect.mockRejectedValue(error);
    const pool = makePool();
    try {
      const result = executeMcpOperation(
        {
          operation: "tools/list",
          sessionId: "test",
          serverUuid: params.uuid,
          params,
          deadlineAt: Date.now() + 5000,
          retryOnTransportLoss: true,
          attempt: vi.fn(),
        },
        { pool },
      );
      await expect(result).rejects.toBe(error);
      expect(prepare).toHaveBeenCalledTimes(2);
      expect(clientConnect).toHaveBeenCalledTimes(2);
      expect(refresh).toHaveBeenCalledTimes(1);
      // A freshly rotated short-lived token must not trigger a second proactive refresh.
      expect(prepare.mock.calls[1][0].allowProactiveRefresh).toBe(false);
      expect(markTerminal).toHaveBeenCalledWith(
        expect.objectContaining({
          observedGeneration: 5,
          reason: "second_unauthorized",
        }),
      );
    } finally {
      await pool.cleanupAll();
    }
  });

  it("does not refresh a standalone initialize failure", async () => {
    const error = Object.assign(new Error(""), { status: 401 });
    clientConnect.mockRejectedValue(error);
    await expect(
      connectMetaMcpClient(makeServer({ oauth_user_id: "user-a" })),
    ).rejects.toBe(error);
    expect(prepare).toHaveBeenCalledTimes(1);
    expect(clientConnect).toHaveBeenCalledTimes(1);
    expect(refresh).not.toHaveBeenCalled();
  });

  it("does not prepare twice before a pooled handshake and arbitrary call", async () => {
    clientConnect.mockResolvedValue(undefined);
    const params = makeServer({
      oauth_user_id: "user-a",
      forward_headers: { authorization: "forwarded" },
    });
    const pool = makePool();
    const attempt = vi.fn().mockResolvedValue({ ok: true });
    try {
      await expect(
        executeMcpOperation(
          {
            operation: "completion/complete",
            sessionId: "test",
            serverUuid: params.uuid,
            params,
            deadlineAt: Date.now() + 5000,
            retryOnTransportLoss: false,
            attempt,
          },
          { pool },
        ),
      ).resolves.toEqual({ ok: true });
      expect(prepare).toHaveBeenCalledTimes(1);
      expect(clientConnect).toHaveBeenCalledTimes(1);
      expect(attempt).toHaveBeenCalledTimes(1);
    } finally {
      await pool.cleanupAll();
    }
  });

  it("does not mutate caller params after a standalone initialization failure", async () => {
    const error = Object.assign(new Error(""), { status: 401 });
    clientConnect.mockRejectedValue(error);
    const params = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "OLD", token_type: "Bearer" },
    });
    await expect(connectMetaMcpClient(params)).rejects.toBe(error);
    expect(MockStreamableHTTPClientTransport.instances).toHaveLength(1);
    expect(params.oauth_tokens?.access_token).toBe("OLD");
  });

  it("does not refresh message-only initialize 401 text", async () => {
    const error = new Error("HTTP 401 Unauthorized");
    clientConnect.mockRejectedValue(error);
    await expect(
      connectMetaMcpClient(makeServer({ oauth_user_id: "user-a" })),
    ).rejects.toBe(error);
    expect(refresh).not.toHaveBeenCalled();
    expect(clientConnect).toHaveBeenCalledTimes(1);
  });

  it("does not open a pooled transport when preparation finishes after the deadline", async () => {
    const gate = deferred();
    const started = deferred();
    prepare.mockImplementation(async ({ params }) => {
      started.resolve();
      await gate.promise;
      return { params };
    });
    const params = makeServer({
      forward_headers: { authorization: "forwarded" },
    });
    const pool = makePool();
    try {
      const operation = executeMcpOperation(
        {
          operation: "tools/list",
          sessionId: "timeout",
          serverUuid: params.uuid,
          params,
          deadlineAt: Date.now() + 50,
          retryOnTransportLoss: false,
          attempt: vi.fn(),
        },
        { pool },
      );
      await started.promise;
      await expect(operation).rejects.toMatchObject({ failureCode: "timeout" });
      gate.resolve();
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(clientConnect).not.toHaveBeenCalled();
    } finally {
      gate.resolve();
      await pool.cleanupAll();
    }
  });

  it("bounds standalone preparation by the initialization deadline", async () => {
    vi.useFakeTimers();
    const gate = deferred();
    const started = deferred();
    prepare.mockImplementation(async ({ params }) => {
      started.resolve();
      await gate.promise;
      return { params };
    });
    let failure: unknown;
    const operation = connectMetaMcpClient(makeServer()).catch((error) => {
      failure = error;
    });
    try {
      await started.promise;
      await vi.advanceTimersByTimeAsync(30_001);
      expect(failure).toMatchObject({ failureCode: "timeout" });
      expect(clientConnect).not.toHaveBeenCalled();
    } finally {
      gate.resolve();
      await operation;
      vi.useRealTimers();
    }
  });
});

describe("McpServerPool — OAuth principal cache identity", () => {
  it("does not exceed the per-server cap when existing connections belong to another principal", async () => {
    clientConnect.mockReset();
    clientConnect.mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
    const pool = makePool(1);
    const userA = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "TOKEN_A", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });
    const userB = makeServer({
      oauth_user_id: "user-b",
      oauth_tokens: { access_token: "TOKEN_B", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });

    try {
      const first = await pool.getSession(
        "session-a",
        userA.uuid,
        userA,
        "namespace-a",
      );
      const blocked = await pool.getSession(
        "session-b",
        userB.uuid,
        userB,
        "namespace-b",
      );

      expect(first).toBeDefined();
      expect(blocked).toBeUndefined();
      expect(clientConnect).toHaveBeenCalledTimes(1);
      expect(MockStreamableHTTPClientTransport.instances).toHaveLength(1);
    } finally {
      await pool.cleanupAll();
    }
  });

  it("does not reuse a connection for another principal sharing the same session and server UUID", async () => {
    clientConnect.mockReset();
    clientConnect.mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
    const pool = makePool();
    const userA = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "TOKEN_A", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });
    const userB = makeServer({
      oauth_user_id: "user-b",
      oauth_tokens: { access_token: "TOKEN_B", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });

    try {
      const first = await pool.getSession(
        "shared-session",
        userA.uuid,
        userA,
        "namespace-a",
      );
      const second = await pool.getSession(
        "shared-session",
        userB.uuid,
        userB,
        "namespace-b",
      );

      expect(first).toBeDefined();
      expect(second).toBeDefined();
      expect(second).not.toBe(first);
      expect(MockStreamableHTTPClientTransport.instances).toHaveLength(2);
      expect(authHeaderOf(MockStreamableHTTPClientTransport.instances[0])).toBe(
        "Bearer TOKEN_A",
      );
      expect(authHeaderOf(MockStreamableHTTPClientTransport.instances[1])).toBe(
        "Bearer TOKEN_B",
      );
    } finally {
      await pool.cleanupAll();
    }
  });

  it("administrative invalidation cleans active connections for every principal", async () => {
    clientConnect.mockReset();
    clientConnect.mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
    const pool = makePool();
    const userA = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "TOKEN_A", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });
    const userB = makeServer({
      oauth_user_id: "user-b",
      oauth_tokens: { access_token: "TOKEN_B", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });

    try {
      const firstA = await pool.getSession(
        "session-a",
        userA.uuid,
        userA,
        "namespace-a",
      );
      const firstB = await pool.getSession(
        "session-b",
        userB.uuid,
        userB,
        "namespace-b",
      );
      expect(firstA).toBeDefined();
      expect(firstB).toBeDefined();
      if (!firstA || !firstB) {
        throw new Error("expected both principal-scoped connections");
      }
      const cleanupA = vi.spyOn(firstA, "cleanup");
      const cleanupB = vi.spyOn(firstB, "cleanup");

      await pool.invalidateIdleSession(userA.uuid, userA, "namespace-a");

      expect(cleanupA).toHaveBeenCalledTimes(1);
      expect(cleanupB).toHaveBeenCalledTimes(1);

      const nextA = await pool.getSession(
        "session-a",
        userA.uuid,
        userA,
        "namespace-a",
      );
      const nextB = await pool.getSession(
        "session-b",
        userB.uuid,
        userB,
        "namespace-b",
      );
      expect(nextA).toBeDefined();
      expect(nextB).toBeDefined();
      expect(nextA).not.toBe(firstA);
      expect(nextB).not.toBe(firstB);
    } finally {
      await pool.cleanupAll();
    }
  });

  it("atomically detaches old active and idle generations before administrative cleanup awaits", async () => {
    clientConnect.mockReset();
    clientConnect.mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
    const pool = makePool();
    const oldParams = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "OLD_TOKEN", token_type: "Bearer" },
    });
    const newParams = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "NEW_TOKEN", token_type: "Bearer" },
    });
    const poolState = pool as unknown as {
      idleSessions: Record<string, { cleanup: () => Promise<void> }>;
    };
    const cleanupGate = deferred();
    let invalidation: Promise<void> | undefined;

    try {
      await pool.ensureIdleSessions(
        { [oldParams.uuid]: oldParams },
        "namespace-a",
      );
      const active = await pool.getSession(
        "active-session",
        oldParams.uuid,
        oldParams,
        "namespace-a",
      );
      expect(active).toBeDefined();
      if (!active) {
        throw new Error("expected an active old-generation connection");
      }

      await vi.waitFor(() => {
        expect(Object.values(poolState.idleSessions)).toHaveLength(1);
      });
      const oldIdle = Object.values(poolState.idleSessions)[0];
      const activeCleanup = vi
        .spyOn(active, "cleanup")
        .mockImplementation(() => cleanupGate.promise);
      const idleCleanup = vi.spyOn(oldIdle, "cleanup");

      invalidation = pool.invalidateIdleSession(
        oldParams.uuid,
        newParams,
        "namespace-a",
      );
      await vi.waitFor(() => {
        expect(activeCleanup).toHaveBeenCalledTimes(1);
      });

      const raced = await pool.getSession(
        "racing-session",
        oldParams.uuid,
        oldParams,
        "namespace-a",
      );

      cleanupGate.resolve();
      await invalidation;

      expect(raced).toBeUndefined();
      expect(idleCleanup).toHaveBeenCalledTimes(1);

      const next = await pool.getSession(
        "next-session",
        newParams.uuid,
        newParams,
        "namespace-a",
      );
      expect(next).toBeDefined();
      expect(next).not.toBe(active);
      expect(next).not.toBe(oldIdle);
      expect(
        authHeaderOf(MockStreamableHTTPClientTransport.instances.at(-1)),
      ).toBe("Bearer NEW_TOKEN");
    } finally {
      cleanupGate.resolve();
      await invalidation?.catch(() => undefined);
      await pool.cleanupAll();
    }
  });

  it("discards an old connection whose creation began before administrative invalidation", async () => {
    const oldCreationGate = deferred();
    clientConnect.mockReset();
    clientConnect
      .mockImplementationOnce(() => oldCreationGate.promise)
      .mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
    const pool = makePool();
    const oldParams = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "OLD_TOKEN", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });
    const newParams = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "NEW_TOKEN", token_type: "Bearer" },
      forward_headers: { authorization: "x-forwarded-authorization" },
    });
    let oldRequest: Promise<unknown> | undefined;

    try {
      oldRequest = pool.getSession(
        "old-session",
        oldParams.uuid,
        oldParams,
        "namespace-a",
      );
      await vi.waitFor(() => {
        expect(clientConnect).toHaveBeenCalledTimes(1);
      });
      const oldTransport = MockStreamableHTTPClientTransport.instances[0] as
        | (MockTransport & { close: () => Promise<void> })
        | undefined;
      expect(oldTransport).toBeDefined();
      if (!oldTransport) {
        throw new Error("expected the pending old transport");
      }
      const oldTransportCleanup = vi.spyOn(oldTransport, "close");

      await pool.invalidateIdleSession(
        oldParams.uuid,
        newParams,
        "namespace-a",
      );
      oldCreationGate.resolve();
      const staleResult = await oldRequest;

      expect(staleResult).toBeUndefined();
      expect(oldTransportCleanup).toHaveBeenCalledTimes(1);
      expect(
        Object.values(pool.getSessionConnections("old-session") ?? {}),
      ).toHaveLength(0);
    } finally {
      oldCreationGate.resolve();
      await oldRequest?.catch(() => undefined);
      await pool.cleanupAll();
    }
  });

  it("serializes overlapping administrative invalidations and keeps acquisition blocked through the last update", async () => {
    const firstUpdateGate = deferred();
    const secondUpdateGate = deferred();
    clientConnect.mockReset();
    clientConnect
      .mockImplementationOnce(() => firstUpdateGate.promise)
      .mockImplementationOnce(() => secondUpdateGate.promise)
      .mockResolvedValue(undefined);
    MockStreamableHTTPClientTransport.instances.length = 0;
    const pool = makePool();
    const firstParams = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "TOKEN_1", token_type: "Bearer" },
    });
    const secondParams = makeServer({
      oauth_user_id: "user-a",
      oauth_tokens: { access_token: "TOKEN_2", token_type: "Bearer" },
    });
    const poolState = pool as unknown as {
      serverParamsCache: Record<string, ServerParameters>;
    };
    let firstUpdate: Promise<void> | undefined;
    let secondUpdate: Promise<void> | undefined;

    try {
      firstUpdate = pool.invalidateIdleSession(
        firstParams.uuid,
        firstParams,
        "namespace-a",
      );
      await vi.waitFor(() => {
        expect(clientConnect).toHaveBeenCalledTimes(1);
      });

      secondUpdate = pool.invalidateIdleSession(
        secondParams.uuid,
        secondParams,
        "namespace-a",
      );
      // Give an incorrectly-concurrent second update enough time to reach its
      // connection attempt; a serialized update remains queued behind gate 1.
      await new Promise<void>((resolve) => setTimeout(resolve, 25));
      const callsWhileSecondWasQueued = clientConnect.mock.calls.length;

      firstUpdateGate.resolve();
      await firstUpdate;
      await vi.waitFor(() => {
        expect(clientConnect.mock.calls.length).toBeGreaterThanOrEqual(2);
      });

      const blocked = await pool.getSession(
        "between-updates",
        firstParams.uuid,
        firstParams,
        "namespace-a",
      );

      secondUpdateGate.resolve();
      await secondUpdate;

      expect(callsWhileSecondWasQueued).toBe(1);
      expect(blocked).toBeUndefined();
      expect(Object.values(poolState.serverParamsCache)).toEqual([
        secondParams,
      ]);
      expect(authHeaderOf(MockStreamableHTTPClientTransport.instances[1])).toBe(
        "Bearer TOKEN_2",
      );
    } finally {
      firstUpdateGate.resolve();
      secondUpdateGate.resolve();
      await Promise.allSettled(
        [firstUpdate, secondUpdate].filter(
          (update): update is Promise<void> => update !== undefined,
        ),
      );
      await pool.cleanupAll();
    }
  });
});
