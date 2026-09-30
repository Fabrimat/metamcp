import { EventEmitter } from "node:events";

import type { Pool, PoolClient } from "pg";
import { afterEach, describe, expect, it, vi } from "vitest";

import type {
  OAuthCredentialSnapshot,
  OAuthSessionsRepository,
} from "../../db/repositories/oauth-sessions.repo";
import { CredentialTransportRegistry } from "./credential-transport-registry";
import { OAuthExecutionError } from "./oauth-errors";
import { OAuthRefreshCoordinator } from "./refresh-coordinator";

vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

const key = { mcp_server_uuid: "server", user_id: "user" };
function credential(
  overrides: Partial<OAuthCredentialSnapshot> = {},
): OAuthCredentialSnapshot {
  return {
    ...key,
    uuid: "credential-a",
    authorization_state: "AUTHORIZED",
    token_generation: 3,
    auth_surface_revision: 1,
    authorization_epoch: "epoch",
    provider_subject: null,
    tokens_issued_at: new Date(),
    tokens: {
      access_token: "access",
      token_type: "Bearer",
      refresh_token: "refresh",
    },
    client_information: { client_id: "client" },
    code_verifier: null,
    expected_state: null,
    discovery_state: null,
    created_at: new Date(),
    updated_at: new Date(),
    ...overrides,
  };
}
function response(body: object, status = 200) {
  return Response.json(body, { status });
}
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}
function makeRefreshHarness() {
  const query = vi.fn(async (_sql: string, _params?: unknown[]) => ({
    rows: [{ unlocked: true }],
  }));
  const release = vi.fn();
  const events = Object.assign(new EventEmitter(), { query, release });
  const client = events as unknown as PoolClient;
  const pool = { connect: vi.fn(async () => client) };
  const repository = {
    findCredential: vi.fn<OAuthSessionsRepository["findCredential"]>(async () =>
      credential(),
    ),
    compareAndSetRefreshedTokens: vi.fn<
      OAuthSessionsRepository["compareAndSetRefreshedTokens"]
    >(async () => credential({ token_generation: 4 })),
    compareAndSetTerminalAuthorization: vi.fn<
      OAuthSessionsRepository["compareAndSetTerminalAuthorization"]
    >(async () =>
      credential({
        token_generation: 4,
        tokens: null,
        authorization_state: "REAUTHORIZATION_REQUIRED",
      }),
    ),
  };
  const fetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(
    response({
      access_token: "next",
      token_type: "Bearer",
      refresh_token: "rotated",
    }),
  );
  const registry = new CredentialTransportRegistry();
  const invalidate = vi.spyOn(registry, "invalidate");
  const context = {
    tokenEndpoint: "https://provider.test/token",
    discovered: { token_endpoint_auth_methods_supported: ["none"] },
    resource: undefined,
  };
  const coordinator = new OAuthRefreshCoordinator({
    pool: pool as unknown as Pool,
    repository,
    transportRegistry: registry,
    fetchImpl: fetch,
    resolveTokenContext: async () => context,
  });
  return {
    coordinator,
    repository,
    fetch,
    registry,
    invalidate,
    context,
    pool,
    query,
    release,
    events,
    run: (options = {}) =>
      coordinator.refresh({
        key,
        expectedGeneration: 3,
        deadlineAt: Date.now() + 10_000,
        reason: "unauthorized",
        ...options,
      }),
  };
}
type Harness = ReturnType<typeof makeRefreshHarness>;

afterEach(() => vi.useRealTimers());
describe("OAuthRefreshCoordinator decisions", () => {
  it.each([
    {
      name: "missing session",
      arrange: (h: Harness) =>
        h.repository.findCredential.mockResolvedValue(undefined),
      expected: { kind: "not_oauth" },
      posts: 0,
    },
    {
      name: "advanced generation",
      arrange: (h: Harness) =>
        h.repository.findCredential.mockResolvedValue(
          credential({ token_generation: 4 }),
        ),
      expected: {
        kind: "already_current",
        credential: { token_generation: 4 },
      },
      posts: 0,
    },
    {
      name: "missing refresh token",
      arrange: (h: Harness) =>
        h.repository.findCredential.mockResolvedValue(
          credential({
            tokens: { access_token: "access", token_type: "Bearer" },
          }),
        ),
      expected: {
        kind: "terminal",
        error: { failureCode: "reauthorization_required" },
      },
      posts: 0,
    },
    {
      name: "missing confidential authentication",
      arrange: (h: Harness) => {
        h.context.discovered.token_endpoint_auth_methods_supported = [
          "client_secret_basic",
        ];
      },
      expected: {
        kind: "terminal",
        error: { failureCode: "reauthorization_required" },
      },
      posts: 0,
    },
    {
      name: "rotating refresh success",
      arrange: () => {},
      expected: { kind: "refreshed", credential: { token_generation: 4 } },
      posts: 1,
    },
    {
      name: "temporary provider failure",
      arrange: (h: Harness) =>
        h.fetch.mockRejectedValue(
          new OAuthExecutionError("temporary_upstream_failure"),
        ),
      expected: {
        kind: "temporary_failure",
        error: { failureCode: "temporary_upstream_failure" },
      },
      posts: 1,
    },
    {
      name: "invalid_grant",
      arrange: (h: Harness) =>
        h.fetch.mockResolvedValue(response({ error: "invalid_grant" }, 400)),
      expected: {
        kind: "terminal",
        error: { failureCode: "reauthorization_required" },
      },
      posts: 1,
    },
  ])("returns $name", async ({ arrange, expected, posts }) => {
    const h = makeRefreshHarness();
    arrange(h);
    await expect(h.run()).resolves.toMatchObject(expected);
    expect(h.fetch).toHaveBeenCalledTimes(posts);
    expect(h.invalidate).toHaveBeenCalledTimes(
      expected.kind === "terminal" ? 1 : 0,
    );
  });

  it.each([
    "invalid_grant",
    "revoked",
    "missing_client_auth",
    "second_unauthorized",
  ] as const)(
    "awaits all transport closes after committed %s",
    async (reason) => {
      const h = makeRefreshHarness();
      const gate = deferred();
      const closes = [vi.fn(() => gate.promise), vi.fn(async () => {})];
      closes.forEach((close, i) =>
        h.registry.register("credential-a", String(i), close),
      );
      h.fetch.mockResolvedValue(response({ error: "invalid_grant" }, 400));
      let settled = false;
      const pending = (
        reason === "invalid_grant"
          ? h.run()
          : h.coordinator.markTerminal({
              key,
              observedGeneration: 3,
              deadlineAt: Date.now() + 1_000,
              reason,
            })
      ).then((r) => {
        settled = true;
        return r;
      });
      await vi.waitFor(() => expect(h.invalidate).toHaveBeenCalledOnce());
      expect(h.query.mock.calls.map(([sql]) => sql)).toContain("COMMIT");
      expect(settled).toBe(false);
      expect(h.fetch).toHaveBeenCalledTimes(reason === "invalid_grant" ? 1 : 0);
      gate.resolve();
      await expect(pending).resolves.toMatchObject({ kind: "terminal" });
      closes.forEach((close) => expect(close).toHaveBeenCalledOnce());
    },
  );

  it("loses terminal CAS without invalidating newer transports", async () => {
    const h = makeRefreshHarness();
    h.repository.compareAndSetTerminalAuthorization.mockResolvedValue(
      undefined,
    );
    h.repository.findCredential
      .mockResolvedValueOnce(credential())
      .mockResolvedValueOnce(credential())
      .mockResolvedValue(credential({ token_generation: 12 }));
    const close = vi.fn(async () => {});
    h.registry.register("credential-a", "newer", close);
    await expect(
      h.coordinator.markTerminal({
        key,
        observedGeneration: 3,
        deadlineAt: Date.now() + 1000,
        reason: "second_unauthorized",
      }),
    ).resolves.toMatchObject({
      kind: "already_current",
      credential: { token_generation: 12 },
    });
    expect(h.invalidate).not.toHaveBeenCalled();
    expect(close).not.toHaveBeenCalled();
  });

  it.each([
    ["revoked", "REVOKED"],
    ["invalid_grant", "REAUTHORIZATION_REQUIRED"],
    ["missing_client_auth", "REAUTHORIZATION_REQUIRED"],
    ["second_unauthorized", "REAUTHORIZATION_REQUIRED"],
  ] as const)("persists %s as %s", async (reason, state) => {
    const h = makeRefreshHarness();
    await h.coordinator.markTerminal({
      key,
      observedGeneration: 3,
      deadlineAt: Date.now() + 1_000,
      reason,
    });
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).toHaveBeenCalledWith(
      expect.objectContaining({ state }),
      expect.anything(),
    );
  });

  it("promotes an existing reauthorization-required credential to revoked", async () => {
    const h = makeRefreshHarness();
    h.repository.findCredential.mockResolvedValue(
      credential({ authorization_state: "REAUTHORIZATION_REQUIRED" }),
    );
    h.repository.compareAndSetTerminalAuthorization.mockResolvedValue(
      credential({ authorization_state: "REVOKED", tokens: null }),
    );
    await expect(
      h.coordinator.markTerminal({
        key,
        observedGeneration: 3,
        deadlineAt: Date.now() + 1_000,
        reason: "revoked",
      }),
    ).resolves.toMatchObject({
      kind: "terminal",
      credential: { authorization_state: "REVOKED" },
    });
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).toHaveBeenCalledWith(
      expect.objectContaining({ state: "REVOKED", observedGeneration: 3 }),
      expect.anything(),
    );
  });

  it("keeps an existing revoked credential idempotently revoked", async () => {
    const h = makeRefreshHarness();
    h.repository.findCredential.mockResolvedValue(
      credential({ authorization_state: "REVOKED", tokens: null }),
    );
    await expect(
      h.coordinator.markTerminal({
        key,
        observedGeneration: 3,
        deadlineAt: Date.now() + 1_000,
        reason: "revoked",
      }),
    ).resolves.toMatchObject({
      kind: "terminal",
      credential: { authorization_state: "REVOKED" },
    });
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).not.toHaveBeenCalled();
  });

  it("never posts for terminal canonical state even with an older observed generation", async () => {
    const h = makeRefreshHarness();
    h.repository.findCredential.mockResolvedValue(
      credential({
        authorization_state: "REAUTHORIZATION_REQUIRED",
        token_generation: 4,
      }),
    );
    await expect(h.run()).resolves.toMatchObject({ kind: "terminal" });
    expect(h.fetch).not.toHaveBeenCalled();
    expect(h.invalidate).not.toHaveBeenCalled();
  });

  it.each([undefined, credential({ uuid: "replacement-credential" })])(
    "does not refresh a missing or recreated identity after locking",
    async (canonical) => {
      const h = makeRefreshHarness();
      h.repository.findCredential
        .mockResolvedValueOnce(credential())
        .mockResolvedValue(canonical);
      await expect(h.run()).resolves.toMatchObject({
        kind: canonical ? "temporary_failure" : "not_oauth",
      });
      expect(h.fetch).not.toHaveBeenCalled();
      expect(h.repository.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
      expect(
        h.repository.compareAndSetTerminalAuthorization,
      ).not.toHaveBeenCalled();
    },
  );

  it("uses canonical auth and refresh token values instead of pre-lock values", async () => {
    const h = makeRefreshHarness();
    h.repository.findCredential
      .mockResolvedValueOnce(credential())
      .mockResolvedValue(
        credential({
          client_information: { client_id: "canonical-client" },
          tokens: {
            access_token: "canonical-access",
            token_type: "Bearer",
            refresh_token: "canonical-refresh",
          },
        }),
      );
    await h.run();
    const body = h.fetch.mock.calls[0]?.[1]?.body as URLSearchParams;
    expect(body.get("client_id")).toBe("canonical-client");
    expect(body.get("refresh_token")).toBe("canonical-refresh");
  });

  it("bounds body parsing when fetch returns headers but its body stalls", async () => {
    vi.useFakeTimers();
    const h = makeRefreshHarness();
    h.fetch.mockResolvedValue({
      ok: true,
      json: () => new Promise(() => {}),
      headers: new Headers(),
    } as unknown as Response);
    const pending = h.run();
    await vi.advanceTimersByTimeAsync(10_001);
    await expect(pending).resolves.toMatchObject({
      kind: "temporary_failure",
      error: { failureCode: "timeout" },
    });
    expect(h.repository.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
  });

  it("expires a pool waiter and destroys its eventual late connection", async () => {
    vi.useFakeTimers();
    const h = makeRefreshHarness();
    const gate = deferred();
    const release = vi.fn();
    h.pool.connect.mockImplementation(async () => {
      await gate.promise;
      return { release } as unknown as PoolClient;
    });
    const pending = h.run({ deadlineAt: Date.now() + 100 });
    await vi.advanceTimersByTimeAsync(101);
    await expect(pending).resolves.toMatchObject({
      kind: "temporary_failure",
      error: { failureCode: "timeout" },
    });
    gate.resolve();
    await vi.advanceTimersByTimeAsync(1);
    expect(release).toHaveBeenCalledWith(true);
    expect(h.fetch).not.toHaveBeenCalled();
  });

  it("persists rotation through the dedicated executor and commits before unlocking", async () => {
    const h = makeRefreshHarness();
    await h.run();
    expect(h.repository.compareAndSetRefreshedTokens).toHaveBeenCalledWith(
      expect.objectContaining({
        credentialUuid: "credential-a",
        observedGeneration: 3,
        tokens: expect.objectContaining({ refresh_token: "rotated" }),
      }),
      expect.any(Object),
    );
    const sql = h.query.mock.calls.map(([sql]) => sql);
    expect(sql.findIndex((s) => s.includes("pg_advisory_lock"))).toBeLessThan(
      sql.indexOf("BEGIN"),
    );
    expect(sql.indexOf("COMMIT")).toBeLessThan(
      sql.findIndex((s) => s.includes("pg_advisory_unlock")),
    );
    expect(h.release).toHaveBeenCalledWith(false);
  });

  it("destroys a connection after failed acquisition without unlocking or posting", async () => {
    const h = makeRefreshHarness();
    h.query.mockImplementation(async (sql) => {
      if (sql.includes("pg_advisory_lock")) throw { code: "57014" };
      return { rows: [{ unlocked: true }] };
    });
    await expect(h.run()).resolves.toMatchObject({
      kind: "temporary_failure",
      error: { failureCode: "timeout" },
    });
    expect(
      h.query.mock.calls.some(([sql]) => sql.includes("pg_advisory_unlock")),
    ).toBe(false);
    expect(h.fetch).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledWith(true);
  });

  it("destroys a connection on unlock failure", async () => {
    const h = makeRefreshHarness();
    h.query.mockImplementation(async (sql) => {
      if (sql.includes("pg_advisory_unlock"))
        throw new Error("lost connection");
      return { rows: [{ unlocked: true }] };
    });
    await expect(h.run()).resolves.toMatchObject({ kind: "refreshed" });
    expect(h.release).toHaveBeenCalledWith(true);
  });

  it("does not treat a transient HTTP failure as definitive invalid_grant", async () => {
    const h = makeRefreshHarness();
    h.fetch.mockResolvedValue(response({ error: "invalid_grant" }, 503));
    await expect(h.run()).resolves.toMatchObject({
      kind: "temporary_failure",
      error: { failureCode: "temporary_upstream_failure" },
    });
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).not.toHaveBeenCalled();
    expect(h.invalidate).not.toHaveBeenCalled();
  });

  it("a lost success is followed by only one terminal CAS, never a refresh loop", async () => {
    const h = makeRefreshHarness();
    const crashing = new OAuthRefreshCoordinator({
      pool: h.pool as unknown as Pool,
      repository: h.repository,
      transportRegistry: h.registry,
      fetchImpl: h.fetch,
      resolveTokenContext: async () => h.context,
      afterProviderResponse: () => {
        throw new Error("simulated process loss");
      },
    });
    await expect(
      crashing.refresh({
        key,
        expectedGeneration: 3,
        reason: "unauthorized",
        deadlineAt: Date.now() + 1000,
      }),
    ).rejects.toThrow("simulated process loss");
    expect(h.repository.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
    h.fetch.mockResolvedValue(response({ error: "invalid_grant" }, 400));
    await expect(h.run()).resolves.toMatchObject({ kind: "terminal" });
    h.repository.findCredential.mockResolvedValue(
      credential({
        authorization_state: "REAUTHORIZATION_REQUIRED",
        token_generation: 4,
        tokens: null,
      }),
    );
    await expect(h.run()).resolves.toMatchObject({ kind: "terminal" });
    expect(h.fetch).toHaveBeenCalledTimes(2);
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).toHaveBeenCalledOnce();
  });

  it("a stale refreshed-token CAS returns current without another POST or invalidation", async () => {
    const h = makeRefreshHarness();
    h.repository.compareAndSetRefreshedTokens.mockResolvedValue(undefined);
    h.repository.findCredential
      .mockResolvedValueOnce(credential())
      .mockResolvedValueOnce(credential())
      .mockResolvedValue(credential({ token_generation: 12 }));
    await expect(h.run()).resolves.toMatchObject({
      kind: "already_current",
      credential: { token_generation: 12 },
    });
    expect(h.fetch).toHaveBeenCalledOnce();
    expect(h.invalidate).not.toHaveBeenCalled();
  });

  it("destroys a connection when PostgreSQL reports the lock was not owned", async () => {
    const h = makeRefreshHarness();
    h.query.mockImplementation(async (sql) => ({
      rows: [{ unlocked: !sql.includes("pg_advisory_unlock") }],
    }));
    await expect(h.run()).resolves.toMatchObject({ kind: "refreshed" });
    expect(h.release).toHaveBeenCalledWith(true);
  });

  it("rolls back a failed commit without closing transports", async () => {
    const h = makeRefreshHarness();
    h.query.mockImplementation(async (sql) => {
      if (sql === "COMMIT") throw new Error("db unavailable");
      return { rows: [{ unlocked: true }] };
    });
    h.fetch.mockResolvedValue(response({ error: "invalid_grant" }, 400));
    await expect(h.run()).resolves.toMatchObject({ kind: "temporary_failure" });
    expect(h.query.mock.calls.map(([sql]) => sql)).toContain("ROLLBACK");
    expect(h.invalidate).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledExactlyOnceWith(true);
    expect(h.release).not.toHaveBeenCalledWith(false);
  });

  it.each([200, 400])(
    "contains a client error during suspended POST (%i) without persistence or listener leak",
    async (status) => {
      const h = makeRefreshHarness();
      const entered = deferred();
      const gate = deferred();
      h.fetch.mockImplementation(async () => {
        entered.resolve();
        await gate.promise;
        return status === 200
          ? response({ access_token: "next", token_type: "Bearer" })
          : response({ error: "invalid_grant" }, 400);
      });
      const pending = h.run();
      await entered.promise;
      let emittedError: unknown;
      try {
        h.events.emit("error", new Error("connection-secret-sentinel"));
      } catch (error) {
        emittedError = error;
      } finally {
        gate.resolve();
      }
      const result = await pending;
      expect(emittedError).toBeUndefined();
      expect(result).toMatchObject({
        kind: "temporary_failure",
        error: { failureCode: "temporary_upstream_failure" },
      });
      expect(JSON.stringify(result)).not.toContain(
        "connection-secret-sentinel",
      );
      expect(h.repository.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
      expect(
        h.repository.compareAndSetTerminalAuthorization,
      ).not.toHaveBeenCalled();
      expect(h.query.mock.calls.map(([sql]) => sql)).not.toContain("BEGIN");
      expect(h.invalidate).not.toHaveBeenCalled();
      expect(h.fetch).toHaveBeenCalledOnce();
      expect(h.release).toHaveBeenCalledExactlyOnceWith(true);
      expect(h.events.listenerCount("error")).toBe(0);
    },
  );

  it("contains a client error during context resolution without sending a POST", async () => {
    const h = makeRefreshHarness();
    const entered = deferred();
    const gate = deferred();
    const coordinator = new OAuthRefreshCoordinator({
      pool: h.pool as unknown as Pool,
      repository: h.repository,
      transportRegistry: h.registry,
      fetchImpl: h.fetch,
      resolveTokenContext: async () => {
        entered.resolve();
        await gate.promise;
        return h.context;
      },
    });
    const pending = coordinator.refresh({
      key,
      expectedGeneration: 3,
      deadlineAt: Date.now() + 1000,
      reason: "unauthorized",
    });
    await entered.promise;
    let emittedError: unknown;
    try {
      h.events.emit("error", new Error("connection lost"));
    } catch (error) {
      emittedError = error;
    } finally {
      gate.resolve();
    }
    const result = await pending;
    expect(emittedError).toBeUndefined();
    expect(result).toMatchObject({ kind: "temporary_failure" });
    expect(h.fetch).not.toHaveBeenCalled();
    expect(h.repository.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledExactlyOnceWith(true);
    expect(h.events.listenerCount("error")).toBe(0);
  });

  it("removes only its own error listener after each successful checkout", async () => {
    const h = makeRefreshHarness();
    const existing = vi.fn();
    h.events.on("error", existing);
    await h.run();
    await h.run();
    expect(h.events.listeners("error")).toEqual([existing]);
    expect(h.release).toHaveBeenNthCalledWith(1, false);
    expect(h.release).toHaveBeenNthCalledWith(2, false);
  });

  it("awaits all transport closes after a confirmed terminal COMMIT even if the connection then fails", async () => {
    const h = makeRefreshHarness();
    const gate = deferred();
    const closes = [vi.fn(() => gate.promise), vi.fn(() => gate.promise)];
    closes.forEach((close, index) =>
      h.registry.register("credential-a", String(index), close),
    );
    let commitConfirmed = false;
    h.query.mockImplementation((sql) => {
      const completed = Promise.resolve({ rows: [{ unlocked: true }] });
      if (sql === "COMMIT") {
        // Register before the coordinator's await continuation: the server's
        // COMMIT result is fulfilled before the connection error is delivered.
        void completed.then(() => {
          commitConfirmed = true;
          h.events.emit("error", new Error("connection lost after commit"));
        });
      }
      return completed;
    });
    h.fetch.mockResolvedValue(response({ error: "invalid_grant" }, 400));
    let settled = false;
    const pending = h.run().then((result) => {
      settled = true;
      return result;
    });
    try {
      await vi.waitFor(() => expect(commitConfirmed).toBe(true));
      await vi.waitFor(() => expect(h.invalidate).toHaveBeenCalledOnce());
      expect(settled).toBe(false);
      closes.forEach((close) => expect(close).toHaveBeenCalledOnce());
      expect(h.release).not.toHaveBeenCalled();
    } finally {
      gate.resolve();
    }
    await expect(pending).resolves.toMatchObject({ kind: "terminal" });
    expect(
      h.repository.compareAndSetTerminalAuthorization,
    ).toHaveBeenCalledOnce();
    expect(h.fetch).toHaveBeenCalledOnce();
    expect(h.query.mock.calls.map(([sql]) => sql)).not.toContain("ROLLBACK");
    expect(h.release).toHaveBeenCalledExactlyOnceWith(true);
    expect(h.events.listenerCount("error")).toBe(0);
  });

  it("preserves committed refresh success when the connection fails after COMMIT confirmation", async () => {
    const h = makeRefreshHarness();
    h.query.mockImplementation((sql) => {
      const completed = Promise.resolve({ rows: [{ unlocked: true }] });
      if (sql === "COMMIT")
        void completed.then(() => {
          h.events.emit("error", new Error("connection lost after commit"));
        });
      return completed;
    });
    await expect(h.run()).resolves.toMatchObject({
      kind: "refreshed",
      credential: { token_generation: 4 },
    });
    expect(h.repository.compareAndSetRefreshedTokens).toHaveBeenCalledOnce();
    expect(h.fetch).toHaveBeenCalledOnce();
    expect(h.query.mock.calls.map(([sql]) => sql)).not.toContain("ROLLBACK");
    expect(h.invalidate).not.toHaveBeenCalled();
    expect(h.release).toHaveBeenCalledExactlyOnceWith(true);
    expect(h.events.listenerCount("error")).toBe(0);
  });

  it("destroys a connection after rollback failure even if unlock succeeds", async () => {
    const h = makeRefreshHarness();
    h.query.mockImplementation(async (sql) => {
      if (sql === "COMMIT" || sql === "ROLLBACK")
        throw new Error("database failure");
      return { rows: [{ unlocked: true }] };
    });
    await expect(h.run()).resolves.toMatchObject({ kind: "temporary_failure" });
    expect(h.release).toHaveBeenCalledWith(true);
  });

  it.each([10_000, 125])(
    "caps provider work and response parsing at %i ms",
    async (budget) => {
      vi.useFakeTimers();
      const h = makeRefreshHarness();
      h.fetch.mockImplementation(
        async (_url, init) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () =>
              reject(new DOMException("aborted", "AbortError")),
            );
          }),
      );
      const pending = h.run({
        deadlineAt: Date.now() + (budget === 10_000 ? 60_000 : budget),
      });
      await vi.advanceTimersByTimeAsync(budget + 1);
      await expect(pending).resolves.toMatchObject({
        kind: "temporary_failure",
        error: { failureCode: "timeout" },
      });
      expect(h.repository.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
    },
  );
});
