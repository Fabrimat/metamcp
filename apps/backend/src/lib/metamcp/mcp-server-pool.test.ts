import type { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { credentialTransportRegistry } from "../oauth-upstream/credential-transport-registry";
import { ConnectedClient, connectMetaMcpClient } from "./client";
import { McpServerPool } from "./mcp-server-pool";
import { executeMcpOperation } from "./operation-executor";
import { serverErrorTracker } from "./server-error-tracker";

vi.mock("../config.service", () => ({
  configService: { getSessionLifetime: vi.fn().mockResolvedValue(null) },
}));
vi.mock("./client", () => ({ connectMetaMcpClient: vi.fn() }));
vi.mock("./server-error-tracker", () => ({
  serverErrorTracker: {
    resetServerErrorState: vi.fn().mockResolvedValue(undefined),
    isServerInErrorState: vi.fn().mockResolvedValue(false),
  },
}));
const { prepare } = vi.hoisted(() => ({ prepare: vi.fn() }));
vi.mock("../oauth-upstream/credential-manager", () => ({
  credentialManager: { prepare },
}));
vi.mock("./tool-catalog/authorization-lifecycle", () => ({
  catalogAuthorizationLifecycleFor: (coordinator: {
    markTerminal: unknown;
  }) => ({
    markTerminal: coordinator.markTerminal,
    afterTerminalResult: vi.fn().mockResolvedValue(undefined),
  }),
}));

const makePool = () =>
  new (McpServerPool as unknown as new (
    idleCount: number,
    totalLimit: number,
    perServerLimit: number,
  ) => McpServerPool)(1, 2, 2);

const key = "server-1\u0000";

describe("real pool rollout transition", () => {
  it("does not create blocking idle sessions while rollout mode is off", async () => {
    const pool = makePool();
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
    };
    process.env.MCP_OAUTH_EXECUTOR_MODE = "off";
    vi.mocked(connectMetaMcpClient).mockReset();
    await pool.ensureIdleSessions({ [params.uuid]: params });
    await pool.ensureIdleSessionForNewServer(params.uuid, params);
    await pool.invalidateIdleSession(params.uuid, params);
    expect(connectMetaMcpClient).not.toHaveBeenCalled();
    expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
    await pool.cleanupAll();
  });

  it("does not close another principal while a legacy operation transitions modes", async () => {
    const pool = makePool();
    const base = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      forward_headers: { authorization: "forwarded" },
    } as const;
    const userA = { ...base, oauth_user_id: "user-a" } as ServerParameters;
    const userB = { ...base, oauth_user_id: "user-b" } as ServerParameters;
    const cleanupB = vi.fn().mockResolvedValue(undefined);
    const clientB = {
      client: {},
      cleanup: cleanupB,
    } as unknown as ConnectedClient;
    const legacyA = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    prepare.mockImplementation(async ({ params: prepared }) => ({
      params: prepared,
    }));
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockResolvedValueOnce(clientB)
      .mockResolvedValueOnce(legacyA);
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
    await executeMcpOperation(
      {
        operation: "tools/call",
        sessionId: "b",
        serverUuid: base.uuid,
        params: userB,
        deadlineAt: Date.now() + 5_000,
        retryOnTransportLoss: false,
        attempt: async () => ({}),
      },
      { pool },
    );
    process.env.MCP_OAUTH_EXECUTOR_MODE = "off";
    await executeMcpOperation(
      {
        operation: "tools/call",
        sessionId: "a",
        serverUuid: base.uuid,
        params: userA,
        deadlineAt: Date.now() + 5_000,
        retryOnTransportLoss: false,
        attempt: async () => ({}),
      },
      { pool },
    );
    expect(cleanupB).not.toHaveBeenCalled();
    await pool.cleanupAll();
  });

  it("does not close a same-mode legacy transport while a concurrent attempt is in flight", async () => {
    const pool = makePool();
    const params = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
      forward_headers: { authorization: "forwarded" },
    } as ServerParameters;
    const firstCleanup = vi.fn().mockResolvedValue(undefined);
    const clients = [
      { client: {}, cleanup: firstCleanup },
      { client: {}, cleanup: vi.fn().mockResolvedValue(undefined) },
    ] as unknown as ConnectedClient[];
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockResolvedValueOnce(clients[0])
      .mockResolvedValueOnce(clients[1]);
    process.env.MCP_OAUTH_EXECUTOR_MODE = "off";
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const first = executeMcpOperation(
      {
        operation: "tools/call",
        sessionId: "one",
        serverUuid: params.uuid,
        params,
        deadlineAt: Date.now() + 5_000,
        retryOnTransportLoss: false,
        attempt: async () => {
          await held;
          return {};
        },
      },
      { pool },
    );
    await vi.waitFor(() =>
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
    );
    const second = executeMcpOperation(
      {
        operation: "tools/call",
        sessionId: "two",
        serverUuid: params.uuid,
        params,
        deadlineAt: Date.now() + 5_000,
        retryOnTransportLoss: false,
        attempt: async () => ({}),
      },
      { pool },
    );
    await vi.waitFor(() =>
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(2),
    );
    expect(firstCleanup).not.toHaveBeenCalled();
    release();
    await Promise.all([first, second]);
    await pool.cleanupAll();
  });

  it("drains blocking credential-aware idle before legacy transition", async () => {
    const pool = makePool();
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
    };
    prepare.mockReset().mockResolvedValue({ params });
    const idleCleanup = vi.fn().mockResolvedValue(undefined);
    const idle = {
      client: {},
      cleanup: idleCleanup,
    } as unknown as ConnectedClient;
    const legacy = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const releases: Array<(client: ConnectedClient) => void> = [];
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockImplementation(
        () => new Promise<ConnectedClient>((resolve) => releases.push(resolve)),
      );
    process.env.MCP_OAUTH_EXECUTOR_MODE = "list";
    const idlePending = pool.ensureIdleSessions({ [params.uuid]: params });
    await vi.waitFor(() =>
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
    );
    const legacyPending = pool.getLegacySession("session", params.uuid, params);
    expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
    releases[0](idle);
    await idlePending;
    await vi.waitFor(() =>
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(2),
    );
    expect(idleCleanup).toHaveBeenCalledTimes(1);
    expect(idleCleanup.mock.invocationCallOrder[0]).toBeLessThan(
      vi.mocked(connectMetaMcpClient).mock.invocationCallOrder[1],
    );
    releases[1](legacy);
    await expect(legacyPending).resolves.toBe(legacy);
    await pool.cleanupAll();
    expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
  });

  it.each(["legacy-first", "credential-first"] as const)(
    "holds the %s mode lease through a suspended operation attempt",
    async (order) => {
      const pool = makePool();
      const params: ServerParameters = {
        uuid: "server-1",
        name: "server",
        description: "",
        status: "active",
        stderr: "inherit",
        created_at: "2026-09-30",
        type: "STREAMABLE_HTTP",
        url: "https://provider.test/mcp",
        oauth_user_id: "user-1",
        forward_headers: { authorization: "forwarded" },
      };
      prepare.mockReset().mockResolvedValue({ params });
      const firstCleanup = vi.fn().mockResolvedValue(undefined);
      const clients = [
        { client: {}, cleanup: firstCleanup },
        { client: {}, cleanup: vi.fn().mockResolvedValue(undefined) },
      ] as unknown as ConnectedClient[];
      vi.mocked(connectMetaMcpClient)
        .mockReset()
        .mockResolvedValueOnce(clients[0])
        .mockResolvedValueOnce(clients[1]);
      let releaseAttempt!: () => void;
      const suspended = new Promise<void>((resolve) => {
        releaseAttempt = resolve;
      });
      const run = (operation: "tools/list" | "tools/call", hold: boolean) =>
        executeMcpOperation(
          {
            operation,
            sessionId: "session",
            serverUuid: params.uuid,
            params,
            deadlineAt: Date.now() + 5_000,
            retryOnTransportLoss: operation === "tools/list",
            attempt: async () => {
              if (hold) await suspended;
              return { ok: true };
            },
          },
          { pool },
        );
      process.env.MCP_OAUTH_EXECUTOR_MODE = "list";
      const firstOperation = run(
        order === "legacy-first" ? "tools/call" : "tools/list",
        true,
      );
      await vi.waitFor(() =>
        expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
      );
      const secondOperation = run(
        order === "legacy-first" ? "tools/list" : "tools/call",
        false,
      );
      await Promise.resolve();
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
      expect(firstCleanup).not.toHaveBeenCalled();
      releaseAttempt();
      await expect(firstOperation).resolves.toEqual({ ok: true });
      await expect(secondOperation).resolves.toEqual({ ok: true });
      expect(firstCleanup).toHaveBeenCalledTimes(1);
      await pool.cleanupAll();
    },
  );

  it("does not health-prewarm a key owned by legacy mode", async () => {
    const pool = makePool();
    const legacy = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
    };
    vi.mocked(connectMetaMcpClient).mockReset().mockResolvedValue(legacy);
    try {
      await pool.getLegacySession("session", params.uuid, params);
      await (
        pool as unknown as { checkIdleSessionHealth(): Promise<void> }
      ).checkIdleSessionHealth();
      await Promise.resolve();
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
    } finally {
      await pool.cleanupAll();
    }
  });

  it("cancels and drains pending credential-aware idle before legacy handshake", async () => {
    const pool = makePool();
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
    };
    prepare.mockReset().mockResolvedValue({
      params,
      credentialUuid: "pending-idle-credential",
    });
    const idleCleanup = vi.fn().mockResolvedValue(undefined);
    const pendingIdle = {
      client: {},
      cleanup: idleCleanup,
    } as unknown as ConnectedClient;
    const legacy = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const releases: Array<(client: ConnectedClient) => void> = [];
    const unregister = vi.fn();
    const registerSpy = vi
      .spyOn(credentialTransportRegistry, "register")
      .mockReturnValue(unregister);
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockImplementation(
        () => new Promise<ConnectedClient>((resolve) => releases.push(resolve)),
      );
    const state = pool as unknown as {
      createIdleSessionAsync(uuid: string, value: ServerParameters): void;
      getTotalConnectionCount(): number;
    };

    try {
      state.createIdleSessionAsync(params.uuid, params);
      await vi.waitFor(() =>
        expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
      );
      const legacyPending = pool.getLegacySession(
        "session",
        params.uuid,
        params,
      );
      await Promise.resolve();
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);
      releases[0](pendingIdle);
      await vi.waitFor(() => {
        expect(idleCleanup).toHaveBeenCalledTimes(1);
        expect(connectMetaMcpClient).toHaveBeenCalledTimes(2);
      });
      expect(idleCleanup.mock.invocationCallOrder[0]).toBeLessThan(
        vi.mocked(connectMetaMcpClient).mock.invocationCallOrder[1],
      );
      releases[1](legacy);
      await expect(legacyPending).resolves.toBe(legacy);
      expect(idleCleanup).toHaveBeenCalledTimes(1);
      expect(registerSpy).toHaveBeenCalledTimes(1);
      expect(unregister).toHaveBeenCalledTimes(1);
    } finally {
      for (const release of releases.slice(2)) release(legacy);
      await pool.cleanupAll();
      registerSpy.mockRestore();
    }
    expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
    expect(state.getTotalConnectionCount()).toBe(0);
  });

  it("releases pending idle ownership after handshake failure", async () => {
    const pool = makePool();
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
    };
    prepare.mockReset().mockResolvedValue({ params });
    const legacy = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    let rejectIdle!: (error: Error) => void;
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockImplementationOnce(
        () =>
          new Promise<ConnectedClient>((_resolve, reject) => {
            rejectIdle = reject;
          }),
      )
      .mockResolvedValueOnce(legacy);
    const state = pool as unknown as {
      createIdleSessionAsync(uuid: string, value: ServerParameters): void;
    };
    try {
      state.createIdleSessionAsync(params.uuid, params);
      await vi.waitFor(() =>
        expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
      );
      const legacyPending = pool.getLegacySession(
        "session",
        params.uuid,
        params,
      );
      rejectIdle(new Error("idle handshake failed"));
      await expect(legacyPending).resolves.toBe(legacy);
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(2);
    } finally {
      await pool.cleanupAll();
    }
  });

  it("releases the mode gate when the first handshake fails", async () => {
    const pool = makePool();
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
      forward_headers: { authorization: "forwarded" },
    };
    prepare.mockReset().mockResolvedValue({ params });
    const credentialAware = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    let rejectLegacy!: (error: Error) => void;
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockImplementationOnce(
        () =>
          new Promise<ConnectedClient>((_resolve, reject) => {
            rejectLegacy = reject;
          }),
      )
      .mockResolvedValueOnce(credentialAware);

    try {
      const legacyPending = pool.getLegacySession(
        "session",
        params.uuid,
        params,
      );
      await vi.waitFor(() =>
        expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
      );
      const credentialPending = pool.getCredentialAwareSession(
        "session",
        params.uuid,
        params,
        undefined,
        Date.now() + 5_000,
      );
      rejectLegacy(new Error("handshake failed"));
      await expect(legacyPending).rejects.toThrow("handshake failed");
      await expect(credentialPending).resolves.toBe(credentialAware);
      expect(connectMetaMcpClient).toHaveBeenCalledTimes(2);
    } finally {
      await pool.cleanupAll();
    }
    expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
  });

  it.each(["legacy-first", "credential-first"] as const)(
    "serializes incompatible concurrent acquisition: %s",
    async (order) => {
      const pool = makePool();
      const params: ServerParameters = {
        uuid: "server-1",
        name: "server",
        description: "",
        status: "active",
        stderr: "inherit",
        created_at: "2026-09-30",
        type: "STREAMABLE_HTTP",
        url: "https://provider.test/mcp",
        oauth_user_id: "user-1",
        forward_headers: { authorization: "forwarded" },
      };
      prepare.mockReset().mockResolvedValue({ params });
      const cleanup = [
        vi.fn().mockResolvedValue(undefined),
        vi.fn().mockResolvedValue(undefined),
      ];
      const clients = cleanup.map(
        (close) =>
          ({ client: {}, cleanup: close }) as unknown as ConnectedClient,
      );
      const releases: Array<(client: ConnectedClient) => void> = [];
      vi.mocked(connectMetaMcpClient)
        .mockReset()
        .mockImplementation(
          () =>
            new Promise<ConnectedClient>((resolve) => releases.push(resolve)),
        );
      const acquireLegacy = () =>
        pool.getLegacySession("session", params.uuid, params);
      const acquireCredential = () =>
        pool.getCredentialAwareSession(
          "session",
          params.uuid,
          params,
          undefined,
          Date.now() + 5_000,
        );
      const firstAcquire =
        order === "legacy-first" ? acquireLegacy : acquireCredential;
      const secondAcquire =
        order === "legacy-first" ? acquireCredential : acquireLegacy;

      try {
        const firstPending = firstAcquire();
        await vi.waitFor(() =>
          expect(connectMetaMcpClient).toHaveBeenCalledTimes(1),
        );
        const secondPending = secondAcquire();
        await Promise.resolve();
        expect(connectMetaMcpClient).toHaveBeenCalledTimes(1);

        releases[0](clients[0]);
        await expect(firstPending).resolves.toBe(clients[0]);
        await vi.waitFor(() =>
          expect(connectMetaMcpClient).toHaveBeenCalledTimes(2),
        );
        expect(cleanup[0]).toHaveBeenCalledTimes(1);
        expect(cleanup[0].mock.invocationCallOrder[0]).toBeLessThan(
          vi.mocked(connectMetaMcpClient).mock.invocationCallOrder[1],
        );
        releases[1](clients[1]);
        await expect(secondPending).resolves.toBe(clients[1]);
      } finally {
        for (const release of releases.slice(2)) release(clients[1]);
        await pool.cleanupAll();
      }
      expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
      expect(
        (
          pool as unknown as {
            getTotalConnectionCount(): number;
          }
        ).getTotalConnectionCount(),
      ).toBe(0);
    },
  );

  it("closes a legacy active entry before credential-aware acquisition in list mode", async () => {
    const pool = makePool();
    const legacyCleanup = vi.fn().mockResolvedValue(undefined);
    const legacy = {
      client: {},
      cleanup: legacyCleanup,
    } as unknown as ConnectedClient;
    const credentialAware = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
      forward_headers: { authorization: "forwarded" },
    };
    prepare.mockReset().mockResolvedValue({ params });
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockResolvedValueOnce(legacy)
      .mockResolvedValueOnce(credentialAware);
    const attempt = vi.fn().mockResolvedValue({ ok: true });

    try {
      process.env.MCP_OAUTH_EXECUTOR_MODE = "list";
      await executeMcpOperation(
        {
          operation: "tools/call",
          sessionId: "session",
          serverUuid: params.uuid,
          params,
          deadlineAt: Date.now() + 5_000,
          retryOnTransportLoss: false,
          attempt,
        },
        { pool },
      );
      await executeMcpOperation(
        {
          operation: "tools/list",
          sessionId: "session",
          serverUuid: params.uuid,
          params,
          deadlineAt: Date.now() + 5_000,
          retryOnTransportLoss: true,
          attempt,
        },
        { pool },
      );

      expect(legacyCleanup).toHaveBeenCalledTimes(1);
      expect(legacyCleanup.mock.invocationCallOrder[0]).toBeLessThan(
        vi.mocked(connectMetaMcpClient).mock.invocationCallOrder[1],
      );
      expect(prepare).toHaveBeenCalledTimes(1);
      expect(attempt.mock.calls[1][0]).toBe(credentialAware);
      expect(attempt.mock.calls[1][0]).not.toBe(legacy);
    } finally {
      await pool.cleanupAll();
    }
    expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
    expect(
      (
        pool as unknown as {
          getTotalConnectionCount(): number;
        }
      ).getTotalConnectionCount(),
    ).toBe(0);
  });

  it("cleans credential-aware state before genuinely legacy acquisition", async () => {
    const pool = makePool();
    const firstCleanup = vi.fn().mockResolvedValue(undefined);
    const first = {
      client: {},
      cleanup: firstCleanup,
    } as unknown as ConnectedClient;
    const legacy = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
      oauth_user_id: "user-1",
      forward_headers: { authorization: "forwarded" },
    };
    prepare.mockReset().mockResolvedValue({ params });
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce(legacy);
    const attempt = vi.fn().mockResolvedValue({ ok: true });

    try {
      process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
      await executeMcpOperation(
        {
          operation: "tools/call",
          sessionId: "session",
          serverUuid: params.uuid,
          params,
          deadlineAt: Date.now() + 5_000,
          retryOnTransportLoss: false,
          attempt,
        },
        { pool },
      );

      process.env.MCP_OAUTH_EXECUTOR_MODE = "off";
      await executeMcpOperation(
        {
          operation: "tools/call",
          sessionId: "session",
          serverUuid: params.uuid,
          params,
          deadlineAt: Date.now() + 5_000,
          retryOnTransportLoss: false,
          attempt,
        },
        { pool },
      );

      expect(prepare).toHaveBeenCalledTimes(1);
      expect(firstCleanup).toHaveBeenCalledTimes(1);
      expect(firstCleanup.mock.invocationCallOrder[0]).toBeLessThan(
        vi.mocked(connectMetaMcpClient).mock.invocationCallOrder[1],
      );
      expect(vi.mocked(connectMetaMcpClient).mock.calls[1][5]).toBe(true);
      expect(attempt.mock.calls[1][0]).toBe(legacy);
    } finally {
      await pool.cleanupAll();
    }
  });
});

describe("idle health credential-aware operations", () => {
  beforeEach(() => {
    process.env.MCP_OAUTH_EXECUTOR_MODE = "all";
    delete process.env.MCP_OAUTH_REFRESH_SAFETY_WINDOW_MS;
  });
  it("cleans the pinged replacement while the captured idle client belongs to a concurrent request", async () => {
    const pool = new (McpServerPool as unknown as new (
      idle: number,
      total: number,
      perServer: number,
    ) => McpServerPool)(1, 100, 100);
    const captured = {
      client: { ping: vi.fn().mockResolvedValue({}) },
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const replacementCleanup = vi.fn().mockResolvedValue(undefined);
    const replacement = {
      client: {
        ping: vi
          .fn()
          .mockRejectedValue(Object.assign(new Error(""), { status: 503 })),
      },
      cleanup: replacementCleanup,
    } as unknown as ConnectedClient;
    const next = {
      client: { ping: vi.fn().mockResolvedValue({}) },
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
    };
    const state = pool as unknown as {
      idleSessions: Record<string, ConnectedClient>;
      serverParamsCache: Record<string, ServerParameters>;
      creatingIdleSessions: Set<string>;
      checkIdleSessionHealth(): Promise<void>;
    };
    state.idleSessions[key] = captured;
    state.serverParamsCache[key] = params;
    let release!: () => void;
    let entered!: () => void;
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const preparing = new Promise<void>((resolve) => {
      entered = resolve;
    });
    prepare
      .mockReset()
      .mockImplementationOnce(async () => {
        entered();
        await blocked;
        return { params };
      })
      .mockResolvedValue({ params });
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockResolvedValueOnce(replacement)
      .mockResolvedValue(next);
    const monitor = state.checkIdleSessionHealth();
    try {
      await preparing;
      await expect(
        pool.getSession("request", params.uuid, params),
      ).resolves.toBe(captured);
      await vi.waitFor(() => expect(state.idleSessions[key]).toBe(replacement));
      release();
      await monitor;
      expect(replacement.client.ping).toHaveBeenCalledTimes(1);
      expect(captured.client.ping).not.toHaveBeenCalled();
      expect(replacementCleanup).toHaveBeenCalledTimes(1);
      expect(captured.cleanup).not.toHaveBeenCalled();
      expect(pool.getSessionConnections("request")?.[key]).toBe(captured);
    } finally {
      release();
      await monitor;
      await vi.waitFor(() => expect(state.creatingIdleSessions.size).toBe(0));
      await pool.cleanupAll();
    }
  });

  it("discards a failed STDIO connection before replaying a safe operation", async () => {
    const pool = makePool();
    const first = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const second = {
      client: {},
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    vi.mocked(connectMetaMcpClient)
      .mockReset()
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce(second);
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STDIO",
      command: "test",
      forward_headers: { authorization: "forwarded" },
    };
    const attempt = vi
      .fn()
      .mockRejectedValueOnce(new Error("connection reset"))
      .mockResolvedValueOnce({ ok: true });
    try {
      await expect(
        executeMcpOperation(
          {
            operation: "tools/list",
            sessionId: "retry",
            serverUuid: params.uuid,
            params,
            deadlineAt: Date.now() + 5000,
            retryOnTransportLoss: true,
            attempt,
          },
          { pool },
        ),
      ).resolves.toEqual({ ok: true });
      expect(attempt.mock.calls[0][0]).toBe(first);
      expect(attempt.mock.calls[1][0]).toBe(second);
      expect(first.cleanup).toHaveBeenCalledTimes(1);
    } finally {
      await pool.cleanupAll();
    }
  });

  it("prepares before ping and preserves the idle slot with a five-second deadline", async () => {
    process.env.MCP_OAUTH_REFRESH_SAFETY_WINDOW_MS = "300000";
    const pool = makePool();
    const ping = vi.fn().mockResolvedValue({});
    const idle = {
      client: { ping },
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const params: ServerParameters = {
      uuid: "server-1",
      name: "server",
      description: "",
      status: "active",
      stderr: "inherit",
      created_at: "2026-09-30",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
    };
    const state = pool as unknown as {
      idleSessions: Record<string, ConnectedClient>;
      serverParamsCache: Record<string, ServerParameters>;
      checkIdleSessionHealth(): Promise<void>;
    };
    state.idleSessions[key] = idle;
    state.serverParamsCache[key] = params;
    prepare.mockReset().mockResolvedValue({ params });
    const now = Date.now();
    try {
      await state.checkIdleSessionHealth();
      expect(prepare).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          params,
          deadlineAt: expect.any(Number),
          refreshWindowMs: 300_000,
        }),
      );
      const deadline = prepare.mock.calls[0][0].deadlineAt;
      expect(deadline).toBeGreaterThanOrEqual(now + 5000);
      expect(deadline).toBeLessThanOrEqual(Date.now() + 5000);
      expect(prepare.mock.invocationCallOrder[0]).toBeLessThan(
        ping.mock.invocationCallOrder[0],
      );
      expect(ping).toHaveBeenCalledExactlyOnceWith({
        timeout: expect.any(Number),
      });
      expect(ping.mock.calls[0][0].timeout).toBeLessThanOrEqual(5000);
      expect(state.idleSessions[key]).toBe(idle);
      expect(pool.getPoolStatus()).toMatchObject({ active: 0, idle: 1 });
    } finally {
      await pool.cleanupAll();
    }
  });

  it("recreates an ERROR-health cached server instead of treating health as eligibility", async () => {
    const pool = makePool();
    const params = {
      uuid: "server-1",
      name: "server",
      type: "STREAMABLE_HTTP",
      url: "https://provider.test/mcp",
    } as ServerParameters;
    const state = pool as unknown as {
      serverParamsCache: Record<string, ServerParameters>;
      checkIdleSessionHealth(): Promise<void>;
      createIdleSessionAsync(
        serverUuid: string,
        params: ServerParameters,
      ): void;
    };
    state.serverParamsCache[key] = params;
    const create = vi
      .spyOn(state, "createIdleSessionAsync")
      .mockImplementation(() => undefined);
    vi.mocked(serverErrorTracker.isServerInErrorState).mockResolvedValue(true);
    await state.checkIdleSessionHealth();
    expect(create).toHaveBeenCalledWith("server-1", params);
    expect(serverErrorTracker.isServerInErrorState).not.toHaveBeenCalled();
  });
});

describe("McpServerPool canonical generations", () => {
  const pools: McpServerPool[] = [];
  const params: ServerParameters = {
    uuid: "server-1",
    name: "server",
    description: "",
    status: "active",
    stderr: "inherit",
    type: "STREAMABLE_HTTP",
    url: "https://provider.test/mcp",
    created_at: "2026-09-29",
    oauth_user_id: "user-a",
  };
  const aKey = "server-1\u0000user-a";
  const bKey = "server-1\u0000user-b";
  function client(generation: number, user = "user-a") {
    return {
      credentialUuid: user === "user-a" ? "credential-a" : "credential-b",
      tokenGeneration: generation,
      oauthUserId: user,
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
  }
  function prepared(generation: number) {
    return {
      params: {
        ...params,
        oauth_credential_uuid: "credential-a",
        oauth_token_generation: generation,
        oauth_authorization_state: "AUTHORIZED",
      },
      credentialUuid: "credential-a",
      tokenGeneration: generation,
      authorizationState: "AUTHORIZED",
    };
  }
  function pool() {
    const p = new (McpServerPool as unknown as new (
      idle: number,
      total: number,
      per: number,
    ) => McpServerPool)(0, 100, 100);
    pools.push(p);
    // Deterministic tests explicitly own the idle slots instead of background prewarming.
    vi.spyOn(
      p as unknown as { createIdleSessionAsync: () => void },
      "createIdleSessionAsync",
    ).mockImplementation(() => {});
    return p;
  }
  beforeEach(() => {
    prepare.mockReset();
    vi.mocked(connectMetaMcpClient).mockReset();
  });
  afterEach(async () => {
    await Promise.all(pools.map((p) => p.cleanupAll()));
    pools.length = 0;
  });

  it("closes active and idle older generations only for the matching principal before returning", async () => {
    const p = pool();
    const activeA = client(6);
    const idleA = client(6);
    const activeB = client(6, "user-b");
    const current = client(7);
    const state = p as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
      idleSessions: Record<string, ConnectedClient>;
    };
    state.activeSessions = {
      old: { [aKey]: activeA },
      other: { [bKey]: activeB },
    };
    state.idleSessions = { [aKey]: idleA };
    prepare.mockResolvedValue(prepared(7));
    vi.mocked(connectMetaMcpClient).mockResolvedValue(current);
    const returned = await p.getCredentialAwareSession(
      "new",
      params.uuid,
      params,
      undefined,
      Date.now() + 1000,
    );
    expect(returned).toBe(current);
    expect(activeA.cleanup).toHaveBeenCalledTimes(1);
    expect(idleA.cleanup).toHaveBeenCalledTimes(1);
    expect(activeB.cleanup).not.toHaveBeenCalled();
  });
  it("discards generation six finishing after generation seven and returns the winner", async () => {
    const p = pool();
    let resolve!: (value: ConnectedClient) => void;
    const pending = new Promise<ConnectedClient>((res) => {
      resolve = res;
    });
    let started!: () => void;
    const creationStarted = new Promise<void>((res) => {
      started = res;
    });
    const stale = client(6);
    const current = client(7);
    const staleClose = stale.cleanup;
    prepare.mockResolvedValueOnce(prepared(6)).mockResolvedValue(prepared(7));
    vi.mocked(connectMetaMcpClient)
      .mockImplementationOnce(() => {
        started();
        return pending;
      })
      .mockResolvedValue(current);
    const old = p.getCredentialAwareSession(
      "session",
      params.uuid,
      params,
      undefined,
      Date.now() + 1000,
    );
    await creationStarted;
    expect(
      await p.getCredentialAwareSession(
        "session",
        params.uuid,
        params,
        undefined,
        Date.now() + 1000,
      ),
    ).toBe(current);
    resolve(stale);
    await expect(old).resolves.toBe(current);
    expect(staleClose).toHaveBeenCalledTimes(1);
  });
  it("reloads canonical state before active reuse and rejects terminal state", async () => {
    const p = pool();
    const current = client(7);
    prepare
      .mockResolvedValueOnce(prepared(7))
      .mockRejectedValueOnce(new Error("terminal"));
    vi.mocked(connectMetaMcpClient).mockResolvedValue(current);
    await p.getSession("session", params.uuid, params);
    await expect(p.getSession("session", params.uuid, params)).rejects.toThrow(
      "terminal",
    );
  });
  it.each(["active", "idle", "background"] as const)(
    "does not publish a closed %s client when invalidation follows handshake resolution in the same turn",
    async (mode) => {
      const p = pool();
      const late = client(7);
      const rawClose = late.cleanup;
      let finish!: (value: ConnectedClient) => void;
      let started!: () => void;
      const connecting = new Promise<void>((resolve) => {
        started = resolve;
      });
      const handshake = new Promise<ConnectedClient>((resolve) => {
        finish = resolve;
      });
      prepare.mockResolvedValue(prepared(7));
      vi.mocked(connectMetaMcpClient).mockImplementation(() => {
        started();
        return handshake;
      });
      let acquisition: Promise<unknown>;
      if (mode === "active")
        acquisition = p.getSession("same", params.uuid, params);
      else if (mode === "idle")
        acquisition = p.ensureIdleSessions({ [params.uuid]: params });
      else {
        const state = p as unknown as {
          createIdleSessionAsync: (
            uuid: string,
            params: ServerParameters,
          ) => void;
        };
        vi.mocked(state.createIdleSessionAsync).mockRestore();
        state.createIdleSessionAsync(params.uuid, params);
        acquisition = connecting;
      }
      await connecting;
      finish(late);
      await credentialTransportRegistry.invalidate("credential-a");
      const result = await acquisition;
      if (mode === "active") expect(result).toBeUndefined();
      await vi.waitFor(() => expect(rawClose).toHaveBeenCalledTimes(1));
      expect(p.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
    },
  );
  it("retries canonical acquisition when generation seven wins during the second invalidation await", async () => {
    const p = pool();
    const current = client(7);
    let release!: () => void;
    let entered!: () => void;
    const secondInvalidation = new Promise<void>((resolve) => {
      entered = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const invalidate = p.invalidateCredentialConnections.bind(p);
    let sixCalls = 0;
    vi.spyOn(p, "invalidateCredentialConnections").mockImplementation(
      async (...args) => {
        await invalidate(...args);
        if (args[2] === 6 && ++sixCalls === 2) {
          entered();
          await gate;
        }
      },
    );
    prepare.mockResolvedValueOnce(prepared(6)).mockResolvedValue(prepared(7));
    vi.mocked(connectMetaMcpClient).mockResolvedValue(current);
    const deadlineAt = Date.now() + 1000;
    const first = p.getCredentialAwareSession(
      "same",
      params.uuid,
      params,
      undefined,
      deadlineAt,
    );
    await secondInvalidation;
    expect(
      await p.getCredentialAwareSession(
        "same",
        params.uuid,
        params,
        undefined,
        deadlineAt,
      ),
    ).toBe(current);
    release();
    await expect(first).resolves.toBe(current);
    expect(
      prepare.mock.calls.every(([input]) => input.deadlineAt === deadlineAt),
    ).toBe(true);
  });
  it("rechecks a prepared generation overtaken while old transports are closing", async () => {
    const p = pool();
    const old = client(5);
    const current = client(7);
    let release!: () => void;
    let started!: () => void;
    const startedClosing = new Promise<void>((resolve) => {
      started = resolve;
    });
    const closing = new Promise<void>((resolve) => {
      release = resolve;
    });
    old.cleanup = vi.fn(async () => {
      started();
      await closing;
    });
    (
      p as unknown as { idleSessions: Record<string, ConnectedClient> }
    ).idleSessions = { [aKey]: old };
    prepare.mockResolvedValueOnce(prepared(6)).mockResolvedValue(prepared(7));
    vi.mocked(connectMetaMcpClient)
      .mockResolvedValueOnce(current)
      .mockImplementation(async () => client(7));
    const first = p.getSession("same", params.uuid, params);
    await startedClosing;
    const second = p.getSession("same", params.uuid, params);
    await vi.waitFor(() => expect(prepare).toHaveBeenCalledTimes(2));
    release();
    const results = await Promise.all([first, second]);
    expect(results).toEqual([current, current]);
  });
  it("closes a pending handshake when its credential was invalidated before it finished", async () => {
    const p = pool();
    const late = client(7);
    const rawClose = late.cleanup;
    let finish!: (client: ConnectedClient) => void;
    let started!: () => void;
    const startedConnecting = new Promise<void>((resolve) => {
      started = resolve;
    });
    const pending = new Promise<ConnectedClient>((resolve) => {
      finish = resolve;
    });
    prepare.mockResolvedValue(prepared(7));
    vi.mocked(connectMetaMcpClient).mockImplementation(() => {
      started();
      return pending;
    });
    const acquisition = p.getSession("same", params.uuid, params);
    await startedConnecting;
    await credentialTransportRegistry.invalidate("credential-a");
    finish(late);
    await expect(acquisition).resolves.toBeUndefined();
    expect(rawClose).toHaveBeenCalledTimes(1);
    expect(p.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
  });
  it("registers active and idle clients and unregisters normal closes", async () => {
    const p = pool();
    const active = client(7);
    const idle = client(7);
    const activeClose = active.cleanup;
    const idleClose = idle.cleanup;
    prepare.mockResolvedValue(prepared(7));
    vi.mocked(connectMetaMcpClient)
      .mockResolvedValueOnce(active)
      .mockResolvedValueOnce(idle);
    await p.getSession("session", params.uuid, params);
    await p.ensureIdleSessions({ [params.uuid]: params });
    await credentialTransportRegistry.invalidate("credential-a");
    expect(activeClose).toHaveBeenCalledTimes(1);
    expect(idleClose).toHaveBeenCalledTimes(1);
    expect(p.getPoolStatus()).toMatchObject({ active: 0, idle: 0 });
    const normal = client(7);
    const rawClose = normal.cleanup;
    vi.mocked(connectMetaMcpClient).mockResolvedValue(normal);
    await p.getSession("next", params.uuid, params);
    const wrappedClose = vi.spyOn(normal, "cleanup");
    await normal.cleanup();
    await credentialTransportRegistry.invalidate("credential-a");
    expect(rawClose).toHaveBeenCalledTimes(1);
    expect(wrappedClose).toHaveBeenCalledTimes(1);
  });
  it("does not share forwarded credentials at the per-server cap", async () => {
    const p = new (McpServerPool as unknown as new (
      idle: number,
      total: number,
      per: number,
    ) => McpServerPool)(0, 100, 1);
    pools.push(p);
    const forwarded = {
      ...params,
      forward_headers: { authorization: "x-auth" },
    };
    prepare.mockImplementation(async ({ params }) => ({
      ...prepared(7),
      params,
    }));
    vi.mocked(connectMetaMcpClient).mockResolvedValue(client(7));
    await p.getSession("first", params.uuid, forwarded);
    await expect(
      p.getSession("second", params.uuid, forwarded),
    ).resolves.toBeUndefined();
  });
});

describe("McpServerPool shared connections", () => {
  const pools: McpServerPool[] = [];

  afterEach(async () => {
    await Promise.all(pools.map((pool) => pool.cleanupAll()));
    pools.length = 0;
  });

  it("counts one shared client once across sessions", () => {
    const pool = makePool();
    pools.push(pool);
    const client = {
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const state = pool as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
      serverParamsCache: Record<string, unknown>;
    };
    state.activeSessions = {
      first: { [key]: client },
      second: { [key]: client },
    };
    state.serverParamsCache = { [key]: { uuid: "server-1" } };

    expect(pool.getPoolStatus().perServerCounts?.["server-1"]).toBe(1);
  });

  it("does not recycle or close a client still used by another session", async () => {
    const pool = makePool();
    pools.push(pool);
    const cleanup = vi.fn().mockResolvedValue(undefined);
    const client = { cleanup } as unknown as ConnectedClient;
    const state = pool as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
      idleSessions: Record<string, ConnectedClient>;
    };
    state.activeSessions = {
      first: { [key]: client },
      second: { [key]: client },
    };

    await pool.cleanupSession("first");

    expect(cleanup).not.toHaveBeenCalled();
    expect(state.idleSessions[key]).toBeUndefined();
    expect(state.activeSessions.second[key]).toBe(client);
  });

  it("closes a shared client only once when clearing the pool", async () => {
    const pool = makePool();
    pools.push(pool);
    const cleanup = vi.fn().mockResolvedValue(undefined);
    const client = { cleanup } as unknown as ConnectedClient;
    const state = pool as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
    };
    state.activeSessions = {
      first: { [key]: client },
      second: { [key]: client },
    };

    await pool.cleanupAll();

    expect(cleanup).toHaveBeenCalledTimes(1);
  });

  it("closes a shared client only once when invalidating a server", async () => {
    const pool = makePool();
    pools.push(pool);
    const cleanup = vi.fn().mockResolvedValue(undefined);
    const client = { cleanup } as unknown as ConnectedClient;
    const state = pool as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
      idleSessions: Record<string, ConnectedClient>;
    };
    state.activeSessions = {
      first: { [key]: client },
      second: { [key]: client },
    };
    state.idleSessions = { [key]: client };

    await pool.invalidateServerConnection("first", "server-1");

    expect(cleanup).toHaveBeenCalledTimes(1);
    expect(state.activeSessions.first[key]).toBeUndefined();
    expect(state.activeSessions.second[key]).toBeUndefined();
    expect(state.idleSessions[key]).toBeUndefined();
  });

  it("retains a shared client when two sessions clean up concurrently", async () => {
    const pool = makePool();
    pools.push(pool);
    const shared = {
      cleanup: vi.fn().mockResolvedValue(undefined),
    } as unknown as ConnectedClient;
    const makeExtra = () =>
      ({
        cleanup: vi
          .fn()
          .mockImplementation(
            () => new Promise((resolve) => setTimeout(resolve, 0)),
          ),
      }) as unknown as ConnectedClient;
    const extraA = makeExtra();
    const extraB = makeExtra();
    const state = pool as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
      idleSessions: Record<string, ConnectedClient>;
    };
    state.activeSessions = {
      first: { [key]: shared, "extra-a\u0000": extraA },
      second: { [key]: shared, "extra-b\u0000": extraB },
    };
    state.idleSessions = {
      "extra-a\u0000": makeExtra(),
      "extra-b\u0000": makeExtra(),
    };

    await Promise.all([
      pool.cleanupSession("first"),
      pool.cleanupSession("second"),
    ]);

    expect(state.idleSessions[key]).toBe(shared);
  });

  it("keeps another OAuth principal connected when one token is rejected", async () => {
    const pool = makePool();
    pools.push(pool);
    const aliceKey = "server-1\u0000alice";
    const bobKey = "server-1\u0000bob";
    const aliceCleanup = vi.fn().mockResolvedValue(undefined);
    const bobCleanup = vi.fn().mockResolvedValue(undefined);
    const alice = { cleanup: aliceCleanup } as unknown as ConnectedClient;
    const bob = { cleanup: bobCleanup } as unknown as ConnectedClient;
    const state = pool as unknown as {
      activeSessions: Record<string, Record<string, ConnectedClient>>;
    };
    state.activeSessions = {
      first: { [aliceKey]: alice },
      second: { [bobKey]: bob },
    };

    await pool.invalidateServerConnection("first", "server-1", "alice");

    expect(aliceCleanup).toHaveBeenCalledTimes(1);
    expect(bobCleanup).not.toHaveBeenCalled();
    expect(state.activeSessions.first[aliceKey]).toBeUndefined();
    expect(state.activeSessions.second[bobKey]).toBe(bob);
  });
});
