import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { OAuthCredentialSnapshot } from "../../db/repositories/oauth-sessions.repo";
import { CredentialManager } from "../../lib/oauth-upstream/credential-manager";
import { CredentialTransportRegistry } from "../../lib/oauth-upstream/credential-transport-registry";
import { OAuthExecutionError } from "../../lib/oauth-upstream/oauth-errors";
import type { OAuthRefreshCoordinator } from "../../lib/oauth-upstream/refresh-coordinator";
import {
  createAuthenticatedFetch,
  CredentialAwareHttpTransport,
} from "./credential-aware-http-transport";

vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

function required<T>(value: T | null | undefined): T {
  if (value === undefined || value === null)
    throw new Error("Missing test fixture");
  return value;
}

const directMessages: JSONRPCMessage[] = [
  { jsonrpc: "2.0", id: 1, method: "completion/complete", params: {} },
  {
    jsonrpc: "2.0",
    id: 2,
    method: "logging/setLevel",
    params: { level: "info" },
  },
  {
    jsonrpc: "2.0",
    id: 3,
    method: "resources/subscribe",
    params: { uri: "file:///a" },
  },
  {
    jsonrpc: "2.0",
    id: 4,
    method: "resources/unsubscribe",
    params: { uri: "file:///a" },
  },
  { jsonrpc: "2.0", id: 5, method: "future/arbitrary", params: { value: 1 } },
  { jsonrpc: "2.0", method: "notifications/tools/list_changed" },
];

function credential(generation = 4): OAuthCredentialSnapshot {
  return {
    uuid: "credential-a",
    mcp_server_uuid: "server",
    user_id: "user-a",
    authorization_state: "AUTHORIZED",
    token_generation: generation,
    auth_surface_revision: 1,
    authorization_epoch: "epoch",
    provider_subject: null,
    tokens: {
      access_token: `canonical-${generation}`,
      refresh_token: "refresh-secret",
      token_type: "Bearer",
      expires_at: Date.now() + 3600_000,
    },
    tokens_issued_at: new Date(),
    client_information: { client_id: "client" },
    code_verifier: null,
    expected_state: null,
    discovery_state: null,
    created_at: new Date(),
    updated_at: new Date(),
  };
}

function harness(statuses: number[] = []) {
  let canonical = credential();
  const params: ServerParameters = {
    uuid: "server",
    name: "server",
    description: "",
    status: "active",
    stderr: "ignore",
    type: "STREAMABLE_HTTP",
    url: "https://mcp.example/mcp",
    created_at: "2026-09-29",
    oauth_user_id: "user-a",
    bearerToken: "STALE-STATIC",
    oauth_tokens: { access_token: "STALE", token_type: "Bearer" },
  };
  const registry = new CredentialTransportRegistry();
  const coordinator = {
    refresh: vi.fn<OAuthRefreshCoordinator["refresh"]>(async () => {
      canonical = credential(canonical.token_generation + 1);
      return { kind: "refreshed", credential: canonical };
    }),
    markTerminal: vi.fn<OAuthRefreshCoordinator["markTerminal"]>(async () => {
      canonical = {
        ...canonical,
        token_generation: canonical.token_generation + 1,
        authorization_state: "REAUTHORIZATION_REQUIRED",
        tokens: null,
      };
      await registry.invalidate(canonical.uuid);
      return {
        kind: "terminal",
        credential: canonical,
        error: new OAuthExecutionError("reauthorization_required"),
      };
    }),
  };
  const manager = new CredentialManager({
    repository: { findCredential: async () => canonical },
    refreshCoordinator: coordinator,
  });
  const prepare = vi.spyOn(manager, "prepare");
  const wire: { token: string | null; message: unknown }[] = [];
  const fetch = vi.fn<typeof globalThis.fetch>(async (_url, init) => {
    wire.push({
      token: new Headers(init?.headers).get("authorization"),
      message: JSON.parse(String(init?.body ?? "null")),
    });
    return new Response(null, { status: statuses.shift() ?? 202 });
  });
  const events: string[] = [];
  const delegates: (Transport & {
    start: ReturnType<typeof vi.fn>;
    send: ReturnType<typeof vi.fn>;
    close: ReturnType<typeof vi.fn>;
  })[] = [];
  let configureDelegate: (
    delegate: (typeof delegates)[number],
  ) => void | Promise<void> = () => {};
  const transport = new CredentialAwareHttpTransport(
    {
      params,
      mcpServerUuid: "server",
      userId: "user-a",
      deadlineAt: Date.now() + 30_000,
      refreshWindowMs: 60_000,
    },
    manager,
    coordinator,
    registry,
    async (prepared) => {
      const index = delegates.length;
      const authenticatedFetch = createAuthenticatedFetch(
        new URL(required(params.url)),
        prepared,
        { "X-Static": "configured" },
        fetch,
      );
      const delegate: (typeof delegates)[number] = {
        sessionId: `session-${index}`,
        start: vi.fn(async () => {
          events.push(`start-${index}`);
        }),
        send: vi.fn(async (message: JSONRPCMessage) => {
          events.push(`send-${index}`);
          await authenticatedFetch(required(params.url), {
            method: "POST",
            body: JSON.stringify(message),
          });
        }),
        close: vi.fn(async () => {
          events.push(`close-${index}`);
          delegate.onclose?.();
        }),
        setProtocolVersion: vi.fn(),
      };
      delegates.push(delegate);
      await configureDelegate(delegate);
      return delegate;
    },
  );
  return {
    transport,
    manager,
    prepare,
    coordinator,
    registry,
    delegates,
    events,
    wire,
    fetch,
    params,
    setCanonical: (value: OAuthCredentialSnapshot) => {
      canonical = value;
    },
    setDelegateSetup: (setup: typeof configureDelegate) => {
      configureDelegate = setup;
    },
  };
}

describe("credential-aware direct forwarding", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime("2026-09-29T12:00:00Z");
  });
  afterEach(() => vi.useRealTimers());

  it.each(directMessages)(
    "sends $method with canonical credentials",
    async (message) => {
      const h = harness();
      await h.transport.start();
      await h.transport.send(message);
      expect(h.wire).toEqual([{ token: "Bearer canonical-4", message }]);
      // Initial preparation + registry-owned canonical barrier + send check.
      expect(h.prepare).toHaveBeenCalledTimes(3);
      expect(h.delegates).toHaveLength(1);
    },
  );

  it.each(directMessages)(
    "refreshes proactively before $method",
    async (message) => {
      const h = harness();
      const expiring = credential();
      required(expiring.tokens).expires_at = Date.now() + 10_000;
      h.setCanonical(expiring);
      await h.transport.send(message);
      expect(h.coordinator.refresh).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          key: { mcp_server_uuid: "server", user_id: "user-a" },
          expectedGeneration: 4,
          reason: "proactive",
        }),
      );
      expect(h.wire).toEqual([{ token: "Bearer canonical-5", message }]);
    },
  );

  it.each(directMessages)(
    "rebuilds before forwarding $method after rotation",
    async (message) => {
      const h = harness();
      await h.transport.start();
      h.setCanonical(credential(5));
      await h.transport.send(message);
      expect(h.events).toEqual(["start-0", "start-1", "close-0", "send-1"]);
      expect(h.wire).toEqual([{ token: "Bearer canonical-5", message }]);
    },
  );

  it.each(directMessages)(
    "refreshes and retries $method once on blank 401",
    async (message) => {
      const h = harness([401, 202]);
      await h.transport.send(message);
      expect(h.wire).toEqual([
        { token: "Bearer canonical-4", message },
        { token: "Bearer canonical-5", message },
      ]);
      expect(h.coordinator.refresh).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          expectedGeneration: 4,
          reason: "unauthorized",
        }),
      );
      expect(h.prepare).toHaveBeenLastCalledWith(
        expect.objectContaining({ allowProactiveRefresh: false }),
      );
      expect(h.events).toEqual([
        "start-0",
        "send-0",
        "start-1",
        "close-0",
        "send-1",
      ]);
    },
  );

  it.each(directMessages)(
    "marks a second 401 terminal for $method",
    async (message) => {
      const h = harness([401, 401]);
      await expect(h.transport.send(message)).rejects.toMatchObject({
        diagnostic: { httpStatus: 401 },
      });
      expect(h.coordinator.refresh).toHaveBeenCalledTimes(1);
      expect(h.coordinator.markTerminal).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          observedGeneration: 5,
          reason: "second_unauthorized",
        }),
      );
      expect(h.events).toEqual([
        "start-0",
        "send-0",
        "start-1",
        "close-0",
        "send-1",
        "close-1",
      ]);
    },
  );

  it("closes on terminal invalidation immediately and never reopens", async () => {
    const h = harness();
    const onclose = vi.fn();
    h.transport.onclose = onclose;
    await h.transport.start();
    await h.registry.invalidate("credential-a");
    await h.registry.invalidate("credential-a");
    await h.transport.close();
    await expect(
      h.transport.send(required(directMessages[0])),
    ).rejects.toBeInstanceOf(OAuthExecutionError);
    expect(required(h.delegates[0]).close).toHaveBeenCalledTimes(1);
    expect(onclose).toHaveBeenCalledTimes(1);
    expect(h.wire).toEqual([]);
  });

  it("does not close a winner after a stale terminal CAS", async () => {
    const h = harness([401, 401]);
    h.coordinator.markTerminal.mockImplementation(async () => {
      h.setCanonical(credential(6));
      await h.transport.start();
      return { kind: "already_current", credential: credential(6) };
    });
    await expect(
      h.transport.send(required(directMessages[0])),
    ).rejects.toMatchObject({
      diagnostic: { httpStatus: 401 },
    });
    expect(h.transport.sessionId).toBe("session-2");
    expect(required(h.delegates[2]).close).not.toHaveBeenCalled();
    await h.transport.send(required(directMessages[4]));
    expect(h.wire.at(-1)?.token).toBe("Bearer canonical-6");
  });

  it("preserves callbacks, session, send options and protocol through replacement", async () => {
    const h = harness();
    const onmessage = vi.fn(),
      onerror = vi.fn(),
      onclose = vi.fn();
    h.transport.onmessage = onmessage;
    h.transport.onerror = onerror;
    h.transport.onclose = onclose;
    await h.transport.start();
    h.transport.setProtocolVersion?.("2025-03-26");
    h.setCanonical(credential(5));
    const options = { relatedRequestId: 22, resumptionToken: "resume" };
    await h.transport.send(required(directMessages[4]), options);
    expect(onclose).not.toHaveBeenCalled();
    expect(h.transport.sessionId).toBe("session-1");
    expect(required(h.delegates[1]).setProtocolVersion).toHaveBeenCalledWith(
      "2025-03-26",
    );
    expect(required(h.delegates[1]).send).toHaveBeenCalledWith(
      directMessages[4],
      options,
    );
    required(h.delegates[1]).onmessage?.(required(directMessages[0]), {});
    expect(onmessage).toHaveBeenCalledWith(directMessages[0], {});
    required(h.delegates[1]).onerror?.(new Error("upstream-secret"));
    expect(onerror).toHaveBeenCalledWith(
      expect.objectContaining({ failureCode: "protocol_error" }),
    );
    expect(JSON.stringify(onerror.mock.calls)).not.toContain("upstream-secret");
  });

  it("does not retry message-only 401 or permission errors", async () => {
    const h = harness();
    await h.transport.start();
    for (const error of [
      new Error("401 secret"),
      { status: 403, message: "401" },
    ]) {
      required(h.delegates[0]).send.mockRejectedValueOnce(error);
      await expect(
        h.transport.send(required(directMessages[0])),
      ).rejects.toBeInstanceOf(OAuthExecutionError);
    }
    expect(h.coordinator.refresh).not.toHaveBeenCalled();
  });

  it.each([
    new SseError(
      401,
      "SECRET",
      Object.assign(new Event("error"), { code: 401, message: "SECRET" }),
    ),
    new StreamableHTTPError(401, "SECRET"),
    { status: 401, message: "SECRET" },
    { diagnostic: { httpStatus: 401 }, message: "SECRET" },
  ])(
    "normalizes structured and SDK HTTP status before recovery: %#",
    async (error) => {
      const h = harness();
      await h.transport.start();
      required(h.delegates[0]).send.mockRejectedValueOnce(error);
      await h.transport.send(required(directMessages[4]));
      expect(h.coordinator.refresh).toHaveBeenCalledTimes(1);
      expect(h.wire).toEqual([
        { token: "Bearer canonical-5", message: directMessages[4] },
      ]);
    },
  );

  it("does not publish an initial delegate invalidated while it is being constructed", async () => {
    const h = harness();
    h.setDelegateSetup(() => {
      void h.registry.invalidate("credential-a");
    });
    await expect(h.transport.start()).rejects.toMatchObject({
      failureCode: "reauthorization_required",
    });
    expect(h.transport.sessionId).toBeUndefined();
    expect(required(h.delegates[0]).close).toHaveBeenCalledTimes(1);
    expect(required(h.delegates[0]).start).not.toHaveBeenCalled();
  });

  it.each(["REVOKED", "ROTATED"])(
    "revalidates a first prepare snapshot after missed %s invalidation",
    async (state) => {
      const h = harness();
      const stale = await h.manager.prepare({
        params: h.params,
        deadlineAt: Date.now() + 1000,
        refreshWindowMs: 60_000,
      });
      let release!: (value: typeof stale) => void;
      h.prepare.mockReturnValueOnce(
        new Promise((resolve) => {
          release = resolve;
        }),
      );
      const pending = h.transport.start();
      await Promise.resolve();
      h.setCanonical(
        state === "REVOKED"
          ? { ...credential(5), authorization_state: "REVOKED", tokens: null }
          : credential(5),
      );
      await h.registry.invalidate("credential-a");
      release(stale);
      if (state === "REVOKED") {
        await expect(pending).rejects.toMatchObject({
          failureCode: "reauthorization_required",
        });
        expect(h.delegates).toHaveLength(0);
      } else {
        await pending;
        await h.transport.send(required(directMessages[5]));
        expect(h.wire.at(-1)?.token).toBe("Bearer canonical-5");
        expect(h.delegates).toHaveLength(1);
      }
    },
  );

  it("cancels construction promptly and disposes the factory's late result", async () => {
    const h = harness();
    let release!: () => void;
    h.setDelegateSetup(
      () =>
        new Promise<void>((resolve) => {
          release = resolve;
        }),
    );
    const pending = h.transport.start().then(
      () => "published",
      (error: unknown) => error,
    );
    await vi.waitFor(() => expect(h.delegates).toHaveLength(1));
    await h.registry.invalidate("credential-a");
    expect(await pending).toMatchObject({
      failureCode: "reauthorization_required",
    });
    expect(required(h.delegates[0]).start).not.toHaveBeenCalled();
    release();
    await vi.waitFor(() =>
      expect(required(h.delegates[0]).close).toHaveBeenCalledTimes(1),
    );
    expect(h.transport.sessionId).toBeUndefined();
  });

  it("deduplicates concurrent 401 recovery and retains both messages", async () => {
    const h = harness([401, 401, 202, 202]);
    await h.transport.start();
    await Promise.all(
      directMessages.slice(0, 2).map((message) => h.transport.send(message)),
    );
    expect(h.coordinator.refresh).toHaveBeenCalledTimes(1);
    expect(h.coordinator.markTerminal).not.toHaveBeenCalled();
    expect(h.delegates).toHaveLength(2);
    expect(h.wire.map((entry) => entry.token)).toEqual([
      "Bearer canonical-4",
      "Bearer canonical-4",
      "Bearer canonical-5",
      "Bearer canonical-5",
    ]);
  });

  it("does not publish a replacement whose start failed", async () => {
    const h = harness();
    await h.transport.start();
    h.setCanonical(credential(5));
    const original = h.transport.sessionId;
    h.setDelegateSetup((delegate) => {
      delegate.start.mockRejectedValueOnce(new Error("START_SECRET"));
    });
    await expect(
      h.transport.send(required(directMessages[0])),
    ).rejects.toMatchObject({
      failureCode: "protocol_error",
    });
    expect(h.transport.sessionId).toBe(original);
    expect(required(h.delegates[0]).close).not.toHaveBeenCalled();
    expect(required(h.delegates[1]).close).toHaveBeenCalledTimes(1);
  });

  it("terminal invalidation during replacement start closes both delegates and prevents publication", async () => {
    const h = harness();
    await h.transport.start();
    h.setCanonical(credential(5));
    h.setDelegateSetup((delegate) => {
      delegate.start.mockImplementationOnce(async () => {
        await h.registry.invalidate("credential-a");
      });
    });
    await expect(
      h.transport.send(required(directMessages[0])),
    ).rejects.toMatchObject({
      failureCode: "reauthorization_required",
    });
    expect(h.transport.sessionId).toBeUndefined();
    expect(required(h.delegates[0]).close).toHaveBeenCalledTimes(1);
    expect(required(h.delegates[1]).close).toHaveBeenCalledTimes(1);
    expect(h.wire).toEqual([]);
  });
});

describe("direct authenticated fetch boundary", () => {
  it.each(directMessages)(
    "rejects cross-origin fetch for $method before sending credentials",
    async (message) => {
      const fetch = vi.fn();
      const h = harness();
      const prepared = await h.manager.prepare({
        params: h.params,
        deadlineAt: Date.now() + 1000,
        refreshWindowMs: 60_000,
      });
      const authenticatedFetch = createAuthenticatedFetch(
        new URL(required(h.params.url)),
        prepared,
        {},
        fetch,
      );
      await expect(
        authenticatedFetch("https://attacker.example/collect", {
          method: "POST",
          body: JSON.stringify(message),
        }),
      ).rejects.toMatchObject({ failureCode: "protocol_error" });
      expect(fetch).not.toHaveBeenCalled();
    },
  );

  it("overrides caller/static authorization, merges static headers and forbids automatic redirects", async () => {
    const h = harness();
    const prepared = await h.manager.prepare({
      params: h.params,
      deadlineAt: Date.now() + 1000,
      refreshWindowMs: 60_000,
    });
    const fetch = vi
      .fn()
      .mockResolvedValue(new Response(null, { status: 202 }));
    const authenticatedFetch = createAuthenticatedFetch(
      new URL(required(h.params.url)),
      prepared,
      { Authorization: "STATIC", "X-Key": "key" },
      fetch,
    );
    await authenticatedFetch(required(h.params.url), {
      headers: { Authorization: "BROWSER", "X-Protocol": "value" },
      redirect: "follow",
    });
    const init = required(fetch.mock.calls[0])[1] as RequestInit;
    expect(Object.fromEntries(new Headers(init.headers))).toEqual({
      authorization: "Bearer canonical-4",
      "x-key": "key",
      "x-protocol": "value",
    });
    expect(init.redirect).toBe("error");
  });

  it("cancels unauthorized bodies without reading or exposing their data", async () => {
    const h = harness();
    const cancel = vi.fn();
    const response = new Response(new ReadableStream({ cancel }), {
      status: 401,
      headers: { "www-authenticate": "SECRET" },
    });
    const text = vi.spyOn(response, "text");
    const fetch = vi.fn().mockResolvedValue(response);
    const authenticatedFetch = createAuthenticatedFetch(
      new URL(required(h.params.url)),
      { params: h.params },
      {},
      fetch,
    );
    await expect(
      authenticatedFetch(required(h.params.url)),
    ).rejects.toMatchObject({
      failureCode: "reauthorization_required",
      diagnostic: { httpStatus: 401 },
    });
    expect(cancel).toHaveBeenCalledTimes(1);
    expect(text).not.toHaveBeenCalled();
  });
});
