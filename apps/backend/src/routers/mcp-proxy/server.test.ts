import { EventEmitter } from "node:events";

import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { Request } from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { sessions, connect, stdioStart } = vi.hoisted(() => ({
  connect: vi.fn(),
  stdioStart: vi.fn(),
  sessions: {
    findByMcpServerAndUser: vi.fn(),
    findCredential: vi.fn(),
    compareAndSetRefreshedTokens: vi.fn(),
    compareAndSetTerminalAuthorization: vi.fn(),
    commitAuthorizationGrant: vi.fn(),
    saveAuthorizationArtifacts: vi.fn(),
    upsert: vi.fn(),
    compareAndSetExpectedState: vi.fn(),
  },
}));
vi.mock("../../lib/stdio-transport/process-managed-transport", () => ({
  ProcessManagedStdioTransport: class extends EventEmitter {
    start = stdioStart;
  },
}));
vi.mock("../../db/index", () => ({
  db: {
    transaction: async (work: (tx: object) => Promise<unknown>) => work({}),
  },
  pool: { connect },
}));
vi.mock("../../db/repositories/namespace-mappings.repo", () => ({
  namespaceMappingsRepository: {
    findNamespacesByServerUuid: vi.fn().mockResolvedValue([]),
  },
}));
vi.mock("../../db/repositories/tool-catalogs.repo", () => ({
  ToolCatalogRepository: class {
    invalidateByServerAndUser = vi.fn().mockResolvedValue(undefined);
  },
  toolCatalogsRepository: {
    invalidateByServerAndUser: vi.fn().mockResolvedValue(undefined),
  },
}));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: sessions,
}));
vi.mock("../../db/repositories", () => ({
  mcpServersRepository: {
    findByUuid: vi.fn(),
    findAll: vi.fn(),
    markOAuthRequired: vi.fn(),
  },
  oauthSessionsRepository: sessions,
}));
vi.mock("../../middleware/better-auth-mcp.middleware", () => ({
  betterAuthMcpMiddleware: vi.fn(),
}));
vi.mock("../../lib/metamcp/mcp-server-pool", () => ({ mcpServerPool: {} }));
vi.mock("../../utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import {
  mcpServersRepository,
  oauthSessionsRepository,
} from "../../db/repositories";
import mcpProxy from "../../lib/mcp-proxy";
import { credentialTransportRegistry } from "../../lib/oauth-upstream/credential-transport-registry";
import { OAuthExecutionError } from "../../lib/oauth-upstream/oauth-errors";
import { oauthImplementations } from "../../trpc/oauth.impl";
import { createTransport } from "./server";

const uuid = "00000000-0000-4000-8000-000000000003";

it("starts STDIO despite a matching ERROR-health server", async () => {
  stdioStart.mockResolvedValue(undefined);
  vi.mocked(mcpServersRepository.findAll).mockResolvedValue([
    {
      uuid,
      name: "stdio",
      type: "STDIO",
      command: "node",
      args: ["server.js"],
      error_status: "ERROR",
    },
  ] as never);
  await expect(
    createTransport({
      query: { transportType: "STDIO", command: "node", args: "server.js" },
    } as unknown as Request),
  ).resolves.toBeDefined();
  expect(stdioStart).toHaveBeenCalledTimes(1);
});

function directFixture(type: "SSE" | "STREAMABLE_HTTP") {
  vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue({
    uuid,
    name: "server",
    type,
    user_id: "user-a",
    url: "https://mcp.example/mcp",
    headers: {},
  } as never);
  let generation = 4;
  sessions.findCredential.mockImplementation(async () => ({
    uuid: "credential-lifecycle",
    mcp_server_uuid: uuid,
    user_id: "user-a",
    authorization_state: "AUTHORIZED",
    token_generation: generation,
    tokens: { access_token: `token-${generation}`, token_type: "Bearer" },
  }));
  return {
    rotate: () => {
      generation++;
    },
    create: () =>
      createTransport({
        user: { id: "user-a" },
        query: { transportType: type, mcp_server_uuid: uuid },
      } as unknown as Request),
  };
}

describe("direct Inspector proxy persisted OAuth", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    connect.mockImplementation(async () =>
      Object.assign(new EventEmitter(), {
        query: vi.fn(async () => ({ rows: [{ unlocked: true }] })),
        release: vi.fn(),
      }),
    );
    process.env.APP_URL = "https://metamcp.example";
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("rejects a required OAuth server with no canonical session before opening transport", async () => {
    const h = directFixture("STREAMABLE_HTTP");
    vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue({
      uuid,
      name: "server",
      type: "STREAMABLE_HTTP",
      user_id: "user-a",
      url: "https://mcp.example/mcp",
      headers: {},
      oauth_required: true,
    } as never);
    sessions.findCredential.mockResolvedValue(undefined);
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    await expect(h.create()).rejects.toMatchObject({
      name: "OAuthExecutionError",
      failureCode: "reauthorization_required",
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("preserves the real HTTP session and reopens its receive channel after rotation", async () => {
    const h = directFixture("STREAMABLE_HTTP");
    const requests: {
      method: string;
      session: string | null;
      token: string | null;
    }[] = [];
    const streams: ReadableStreamDefaultController<Uint8Array>[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      const headers = new Headers(init?.headers);
      requests.push({
        method: init?.method ?? "GET",
        session: headers.get("mcp-session-id"),
        token: headers.get("authorization"),
      });
      if (init?.method === "GET")
        return new Response(
          new ReadableStream({
            start(controller) {
              streams.push(controller);
            },
          }),
          { headers: { "content-type": "text/event-stream" } },
        );
      const message = JSON.parse(String(init?.body));
      if (message.method === "notifications/initialized")
        return new Response(null, { status: 202 });
      return Response.json(
        { jsonrpc: "2.0", id: message.id, result: {} },
        {
          headers:
            message.method === "initialize"
              ? { "mcp-session-id": "session-a" }
              : {},
        },
      );
    });
    const transport = await h.create();
    const onmessage = vi.fn();
    transport.onmessage = onmessage;
    try {
      await transport.send({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {},
      });
      transport.setProtocolVersion?.("2025-03-26");
      await transport.send({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      });
      await vi.waitFor(() => expect(streams).toHaveLength(1));
      h.rotate();
      await transport.send({ jsonrpc: "2.0", id: 2, method: "vendor/future" });
      expect(transport.sessionId).toBe("session-a");
      expect(requests.at(-1)).toEqual({
        method: "POST",
        session: "session-a",
        token: "Bearer token-5",
      });
      expect(requests.filter((request) => request.method === "GET")).toEqual([
        { method: "GET", session: "session-a", token: "Bearer token-4" },
        { method: "GET", session: "session-a", token: "Bearer token-5" },
      ]);
      streams
        .at(-1)
        ?.enqueue(
          new TextEncoder().encode(
            'data: {"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///a"}}\n\n',
          ),
        );
      await vi.waitFor(() =>
        expect(onmessage).toHaveBeenCalledWith(
          expect.objectContaining({
            method: "notifications/resources/updated",
          }),
          undefined,
        ),
      );
    } finally {
      await transport.close();
    }
  });

  it("keeps initialized-before-GET ordering when rotation follows initialize", async () => {
    const h = directFixture("STREAMABLE_HTTP");
    let initialized = false;
    const events: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      if (init?.method === "GET") {
        events.push("GET");
        return new Response(null, { status: initialized ? 405 : 400 });
      }
      const message = JSON.parse(String(init?.body));
      events.push(message.method);
      if (message.method === "notifications/initialized") {
        initialized = true;
        return new Response(null, { status: 202 });
      }
      return Response.json(
        { jsonrpc: "2.0", id: message.id, result: {} },
        { headers: { "mcp-session-id": "session-a" } },
      );
    });
    const transport = await h.create();
    try {
      await transport.send({ jsonrpc: "2.0", id: 1, method: "initialize" });
      h.rotate();
      await transport.send({
        jsonrpc: "2.0",
        method: "notifications/initialized",
      });
      await vi.waitFor(() =>
        expect(events).toEqual([
          "initialize",
          "notifications/initialized",
          "GET",
        ]),
      );
      expect(transport.sessionId).toBe("session-a");
    } finally {
      await transport.close();
    }
  });

  it.each([undefined, 429, 503])(
    "hands off the exclusive session GET while draining POST responses, receive failure=%s",
    async (failHandoff) => {
      const h = directFixture("STREAMABLE_HTTP");
      let activeGets = 0;
      let failedOnce = false;
      const getStatuses: number[] = [];
      const posts: number[] = [];
      let oldPostSignal: AbortSignal | null | undefined;
      let finishPost: (() => void) | undefined;
      vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
        const headers = new Headers(init?.headers);
        if (init?.method === "GET") {
          expect(headers.get("mcp-session-id")).toBe("session-a");
          if (activeGets) {
            getStatuses.push(409);
            return new Response(null, { status: 409 });
          }
          if (
            failHandoff &&
            !failedOnce &&
            headers.get("authorization") === "Bearer token-5"
          ) {
            failedOnce = true;
            getStatuses.push(failHandoff);
            return new Response(null, { status: failHandoff });
          }
          activeGets++;
          getStatuses.push(200);
          return new Response(
            new ReadableStream({
              start(controller) {
                init?.signal?.addEventListener(
                  "abort",
                  () => {
                    activeGets--;
                    controller.close();
                  },
                  { once: true },
                );
              },
            }),
            { headers: { "content-type": "text/event-stream" } },
          );
        }
        const message = JSON.parse(String(init?.body));
        if (message.method === "notifications/initialized")
          return new Response(null, { status: 202 });
        posts.push(message.id);
        if (message.id === 2) {
          oldPostSignal = init?.signal;
          return new Response(
            new ReadableStream({
              start(controller) {
                let finished = false;
                finishPost = () => {
                  if (finished) return;
                  finished = true;
                  controller.enqueue(
                    new TextEncoder().encode(
                      'data: {"jsonrpc":"2.0","id":2,"result":{"completed":true}}\n\n',
                    ),
                  );
                  controller.close();
                };
              },
            }),
            { headers: { "content-type": "text/event-stream" } },
          );
        }
        return Response.json(
          { jsonrpc: "2.0", id: message.id, result: {} },
          {
            headers: message.id === 1 ? { "mcp-session-id": "session-a" } : {},
          },
        );
      });
      const transport = await h.create();
      const onmessage = vi.fn();
      transport.onmessage = onmessage;
      try {
        await transport.send({ jsonrpc: "2.0", id: 1, method: "initialize" });
        await transport.send({
          jsonrpc: "2.0",
          method: "notifications/initialized",
        });
        await vi.waitFor(() => expect(activeGets).toBe(1));
        await transport.send({
          jsonrpc: "2.0",
          id: 2,
          method: "long/operation",
        });
        h.rotate();
        const next = transport.send({
          jsonrpc: "2.0",
          id: 3,
          method: "other/operation",
        });
        if (failHandoff) {
          await expect(next).rejects.toMatchObject({
            diagnostic: { httpStatus: failHandoff },
          });
          expect(activeGets).toBe(0);
          expect(posts).toEqual([1, 2]);
        } else {
          await next;
          expect(activeGets).toBe(1);
        }
        expect(oldPostSignal?.aborted).toBe(false);
        finishPost?.();
        await vi.waitFor(() =>
          expect(onmessage).toHaveBeenCalledWith(
            { jsonrpc: "2.0", id: 2, result: { completed: true } },
            undefined,
          ),
        );
        if (failHandoff) {
          await transport.send({
            jsonrpc: "2.0",
            id: 4,
            method: "retry/after_get_failure",
          });
          expect(posts).toEqual([1, 2, 4]);
        } else expect(posts).toEqual([1, 2, 3]);
        await vi.waitFor(() => expect(oldPostSignal?.aborted).toBe(true));
        expect(activeGets).toBe(1);
        expect(getStatuses).toEqual(
          failHandoff ? [200, failHandoff, 200] : [200, 200],
        );
      } finally {
        finishPost?.();
        await transport.close();
      }
      expect(activeGets).toBe(0);
    },
  );

  it.each(["released", "persistent", "cancelled", "deadline", "late_response"])(
    "bounds receive handoff 409 retries with remote release=%s",
    async (mode) => {
      vi.useFakeTimers();
      const h = directFixture("STREAMABLE_HTTP");
      let remoteGetOpen = false;
      let attempts = 0;
      let lateBodyCancelled = false;
      let cancelTimer: ReturnType<typeof setTimeout> | undefined;
      let finishPost: (() => void) | undefined;
      let oldPostSignal: AbortSignal | null | undefined;
      const receiverSignals: (AbortSignal | null | undefined)[] = [];
      const posts: number[] = [];
      vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
        const headers = new Headers(init?.headers);
        if (init?.method === "GET") {
          if (headers.get("authorization") === "Bearer token-5") {
            attempts++;
            receiverSignals.push(init?.signal);
            if (mode === "cancelled" && attempts === 1)
              cancelTimer = setTimeout(() => {
                void credentialTransportRegistry.invalidate(
                  "credential-lifecycle",
                );
              }, 5);
            if (mode === "deadline" && attempts === 2)
              return new Promise<Response>(() => {});
            if (mode === "late_response" && attempts === 2) {
              vi.setSystemTime(Date.now() + 300);
              return new Response(
                new ReadableStream({
                  cancel() {
                    lateBodyCancelled = true;
                  },
                }),
                { headers: { "content-type": "text/event-stream" } },
              );
            }
            if (remoteGetOpen || mode !== "released")
              return new Response(null, { status: 409 });
          }
          remoteGetOpen = true;
          return new Response(
            new ReadableStream({
              start(controller) {
                init?.signal?.addEventListener(
                  "abort",
                  () => {
                    const release = () => {
                      remoteGetOpen = false;
                      controller.close();
                    };
                    // Local abort is immediate; the server slot is released later.
                    if (mode === "released") setTimeout(release, 10);
                    else release();
                  },
                  { once: true },
                );
              },
            }),
            { headers: { "content-type": "text/event-stream" } },
          );
        }
        const message = JSON.parse(String(init?.body));
        if (message.method === "notifications/initialized")
          return new Response(null, { status: 202 });
        posts.push(message.id);
        if (message.id === 2) {
          oldPostSignal = init?.signal;
          return new Response(
            new ReadableStream({
              start(controller) {
                let done = false;
                finishPost = () => {
                  if (done) return;
                  done = true;
                  controller.enqueue(
                    new TextEncoder().encode(
                      'data: {"jsonrpc":"2.0","id":2,"result":{"completed":true}}\n\n',
                    ),
                  );
                  controller.close();
                };
              },
            }),
            { headers: { "content-type": "text/event-stream" } },
          );
        }
        return Response.json(
          { jsonrpc: "2.0", id: message.id, result: {} },
          {
            headers: message.id === 1 ? { "mcp-session-id": "session-a" } : {},
          },
        );
      });
      const transport = await h.create();
      const onmessage = vi.fn();
      transport.onmessage = onmessage;
      try {
        await transport.send({ jsonrpc: "2.0", id: 1, method: "initialize" });
        await transport.send({
          jsonrpc: "2.0",
          method: "notifications/initialized",
        });
        await vi.waitFor(() => expect(remoteGetOpen).toBe(true));
        await transport.send({
          jsonrpc: "2.0",
          id: 2,
          method: "long/operation",
        });
        h.rotate();
        const startedAt = Date.now();
        const next = transport.send({
          jsonrpc: "2.0",
          id: 3,
          method: "other/operation",
        });
        const outcome = next.then(
          () => undefined,
          (error: unknown) => error,
        );
        await vi.runAllTimersAsync();
        if (mode === "released") {
          expect(await outcome).toBeUndefined();
          expect(attempts).toBe(2);
          expect(posts).toEqual([1, 2, 3]);
        } else {
          expect(await outcome).toMatchObject(
            mode === "persistent"
              ? { diagnostic: { httpStatus: 409 } }
              : {
                  failureCode:
                    mode === "cancelled"
                      ? "reauthorization_required"
                      : "timeout",
                },
          );
          expect(attempts).toBe(
            mode === "persistent" ? 3 : mode === "cancelled" ? 1 : 2,
          );
          expect(posts).toEqual([1, 2]);
          expect(receiverSignals.every((signal) => signal?.aborted)).toBe(true);
          expect(remoteGetOpen).toBe(false);
        }
        expect(Date.now() - startedAt).toBeLessThan(1000);
        if (mode === "late_response") expect(lateBodyCancelled).toBe(true);
        expect(sessions.compareAndSetRefreshedTokens).not.toHaveBeenCalled();
        if (mode !== "cancelled") {
          expect(oldPostSignal?.aborted).toBe(false);
          finishPost?.();
          await vi.waitFor(() =>
            expect(onmessage).toHaveBeenCalledWith(
              { jsonrpc: "2.0", id: 2, result: { completed: true } },
              undefined,
            ),
          );
        } else {
          expect(oldPostSignal?.aborted).toBe(true);
          await vi.advanceTimersByTimeAsync(100);
          expect(attempts).toBe(1);
        }
      } finally {
        clearTimeout(cancelTimer);
        finishPost?.();
        await transport.close();
        await vi.runAllTimersAsync();
      }
    },
  );

  it.each(["application/json", "text/event-stream"])(
    "drains an accepted real %s response across generation replacement",
    async (contentType) => {
      const h = directFixture("STREAMABLE_HTTP");
      let finish: (() => void) | undefined;
      let oldSignal: AbortSignal | null | undefined;
      const posts: number[] = [];
      vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
        if (init?.method === "GET") return new Response(null, { status: 405 });
        const message = JSON.parse(String(init?.body));
        posts.push(message.id);
        if (message.id === 2) {
          oldSignal = init?.signal;
          return new Response(
            new ReadableStream({
              start(controller) {
                let finished = false;
                finish = () => {
                  if (finished) return;
                  finished = true;
                  const response = JSON.stringify({
                    jsonrpc: "2.0",
                    id: 2,
                    result: { completed: true },
                  });
                  controller.enqueue(
                    new TextEncoder().encode(
                      contentType === "application/json"
                        ? response
                        : `data: ${response}\n\n`,
                    ),
                  );
                  controller.close();
                };
              },
            }),
            { headers: { "content-type": contentType } },
          );
        }
        return Response.json(
          { jsonrpc: "2.0", id: message.id, result: {} },
          {
            headers: message.id === 1 ? { "mcp-session-id": "session-a" } : {},
          },
        );
      });
      const transport = await h.create();
      const onmessage = vi.fn();
      transport.onmessage = onmessage;
      try {
        await transport.send({ jsonrpc: "2.0", id: 1, method: "initialize" });
        const pending = transport.send({
          jsonrpc: "2.0",
          id: 2,
          method: "long/operation",
        });
        await vi.waitFor(() => expect(finish).toBeTypeOf("function"));
        h.rotate();
        await transport.send({
          jsonrpc: "2.0",
          id: 3,
          method: "other/operation",
        });
        expect(oldSignal?.aborted).toBe(false);
        finish?.();
        await pending;
        await vi.waitFor(() =>
          expect(onmessage).toHaveBeenCalledWith(
            { jsonrpc: "2.0", id: 2, result: { completed: true } },
            undefined,
          ),
        );
        await vi.waitFor(() => expect(oldSignal?.aborted).toBe(true));
        expect(posts).toEqual([1, 2, 3]);
      } finally {
        finish?.();
        await transport.close();
      }
    },
  );

  it("settles a real SSE start cancelled before its endpoint event", async () => {
    const h = directFixture("SSE");
    let signal: AbortSignal | null | undefined;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      signal = init?.signal;
      return new Response(new ReadableStream(), {
        headers: { "content-type": "text/event-stream" },
      });
    });
    const pending = h.create().then(
      () => "published",
      (error: unknown) => error,
    );
    await vi.waitFor(() => expect(signal).toBeDefined());
    await credentialTransportRegistry.invalidate("credential-lifecycle");
    const result = await Promise.race([
      pending,
      new Promise((resolve) => setTimeout(() => resolve("hung"), 200)),
    ]);
    expect(result).toMatchObject({ failureCode: "reauthorization_required" });
    expect(signal?.aborted).toBe(true);
  });

  it.each(["SSE", "STREAMABLE_HTTP"] as const)(
    "connects %s after authorize/callback with only the authenticated user's persisted token",
    async (type) => {
      const server = {
        uuid,
        name: "public",
        type,
        user_id: null,
        url: "https://mcp.example/mcp",
        headers: {},
        redirect_uri: null,
        error_status: "ERROR",
      };
      const session: Record<string, unknown> = {
        uuid: "credential-a",
        mcp_server_uuid: uuid,
        user_id: "user-a",
        authorization_state: "AUTHORIZED",
        token_generation: 4,
        client_information: {
          client_id: "manual",
          authorization_endpoint: "https://as.example/authorize",
          token_endpoint: "https://as.example/token",
          redirect_uris: ["https://metamcp.example/fe-oauth/callback"],
        },
      };
      vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue(
        server as never,
      );
      vi.mocked(mcpServersRepository.findAll).mockResolvedValue([
        server,
      ] as never);
      vi.mocked(
        oauthSessionsRepository.findByMcpServerAndUser,
      ).mockImplementation(
        async (_server, user) =>
          (user === "user-a"
            ? { ...session }
            : {
                tokens: { access_token: "OTHER_USER", token_type: "Bearer" },
              }) as never,
      );
      sessions.findCredential.mockImplementation(async (key) => {
        expect(key).toEqual({ mcp_server_uuid: uuid, user_id: "user-a" });
        return { ...session };
      });
      sessions.compareAndSetRefreshedTokens.mockImplementation(
        async (input) => {
          expect(input.observedGeneration).toBe(session.token_generation);
          session.tokens = input.tokens;
          session.token_generation = Number(session.token_generation) + 1;
          return { ...session };
        },
      );
      vi.mocked(oauthSessionsRepository.upsert).mockImplementation(
        async (input) => {
          Object.assign(session, input);
          return session as never;
        },
      );
      sessions.saveAuthorizationArtifacts.mockImplementation(async (input) => {
        Object.assign(session, {
          ...(input.codeVerifier !== undefined && {
            code_verifier: input.codeVerifier,
          }),
          ...(input.expectedState !== undefined && {
            expected_state: input.expectedState,
          }),
          ...(input.discoveryState !== undefined && {
            discovery_state: input.discoveryState,
          }),
        });
        return { ...session };
      });
      sessions.commitAuthorizationGrant.mockImplementation(async (input) => {
        if (input.observedGeneration !== session.token_generation)
          return undefined;
        session.tokens = input.tokens;
        session.authorization_epoch = input.authorizationEpoch;
        session.token_generation = Number(session.token_generation) + 1;
        return { ...session };
      });
      vi.mocked(
        oauthSessionsRepository.compareAndSetExpectedState,
      ).mockImplementation(async (_server, user, expected, next) => {
        if (user !== "user-a" || session.expected_state !== expected)
          return false;
        session.expected_state = next;
        return true;
      });
      const observed: string[] = [];
      const resourceUrls: string[] = [];
      let rejectNext = false;
      let refreshCount = 0;
      vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
        if (String(url).includes(".well-known"))
          return new Response("missing", { status: 404 });
        if (String(url) === "https://as.example/token") {
          const refreshing =
            (init?.body as URLSearchParams).get("grant_type") ===
            "refresh_token";
          if (refreshing) refreshCount++;
          return Response.json({
            access_token: refreshing ? "ROTATED" : "PERSISTED",
            refresh_token: "RT",
            token_type: "Bearer",
          });
        }
        observed.push(
          new Headers(init?.headers).get("authorization") ?? "missing",
        );
        resourceUrls.push(String(url));
        if (rejectNext) {
          rejectNext = false;
          return new Response(null, { status: 401 });
        }
        if (type === "SSE" && (!init?.method || init.method === "GET"))
          return new Response(
            new ReadableStream({
              start(controller) {
                controller.enqueue(
                  new TextEncoder().encode(
                    "event: endpoint\ndata: /messages\n\n",
                  ),
                );
              },
            }),
            { headers: { "content-type": "text/event-stream" } },
          );
        return new Response(null, { status: 202 });
      });
      const started = await oauthImplementations.startAuthorization(
        { mcp_server_uuid: uuid },
        "user-a",
      );
      if (!started.success) throw new Error("authorize failed");
      const state = new URL(started.data.authorization_url).searchParams.get(
        "state",
      );
      if (!state) throw new Error("Authorization state missing");
      expect(
        await oauthImplementations.exchangeToken(
          { code: "CODE", state },
          "user-a",
        ),
      ).toMatchObject({ success: true });
      const transport = await createTransport({
        user: { id: "user-a" },
        query: {
          transportType: type,
          mcp_server_uuid: uuid,
          url: "https://attacker.example/mcp",
        },
        headers: { authorization: "Bearer BROWSER_TOKEN" },
      } as unknown as Request);
      try {
        await transport.send({
          jsonrpc: "2.0",
          method: "notifications/tools/list_changed",
        });
        expect(observed.length).toBeGreaterThan(0);
        expect(observed.every((header) => header === "Bearer PERSISTED")).toBe(
          true,
        );
        rejectNext = true;
        await transport.send({
          jsonrpc: "2.0",
          method: "notifications/tools/list_changed",
        });
        expect(observed.at(-1)).toBe("Bearer ROTATED");
        expect(refreshCount).toBe(1);
        expect(
          resourceUrls.every(
            (value) => new URL(value).origin === "https://mcp.example",
          ),
        ).toBe(true);
      } finally {
        await transport.close();
      }
    },
  );

  it.each([undefined, "other-user"])(
    "denies missing/wrong authenticated identity %s before loading credentials",
    async (userId) => {
      vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue({
        uuid,
        user_id: "owner",
        type: "SSE",
        url: "https://mcp.example/sse",
      } as never);
      await expect(
        createTransport({
          user: userId ? { id: userId } : undefined,
          query: { transportType: "SSE", mcp_server_uuid: uuid },
        } as unknown as Request),
      ).rejects.toThrow();
      expect(
        oauthSessionsRepository.findByMcpServerAndUser,
      ).not.toHaveBeenCalled();
    },
  );

  it.each([false, true])(
    "handles blank SSE startup 401, repeated=%s, without exposing provider text",
    async (repeated) => {
      vi.mocked(mcpServersRepository.findByUuid).mockResolvedValue({
        uuid,
        name: "server",
        type: "SSE",
        user_id: "user-a",
        url: "https://mcp.example/mcp",
        headers: {},
      } as never);
      let canonical = {
        uuid: "credential-start",
        mcp_server_uuid: uuid,
        user_id: "user-a",
        authorization_state: "AUTHORIZED",
        token_generation: 4,
        tokens: {
          access_token: "first",
          refresh_token: "refresh",
          token_type: "Bearer",
        },
        client_information: {
          client_id: "client",
          token_endpoint: "https://as.example/token",
        },
      };
      sessions.findCredential.mockImplementation(async () => canonical);
      sessions.compareAndSetRefreshedTokens.mockImplementation(
        async (input) => {
          canonical = {
            ...canonical,
            token_generation: 5,
            tokens: input.tokens,
          };
          return canonical;
        },
      );
      sessions.compareAndSetTerminalAuthorization.mockImplementation(
        async () => ({
          ...canonical,
          token_generation: 6,
          authorization_state: "REAUTHORIZATION_REQUIRED",
          tokens: null,
        }),
      );
      const observed: string[] = [];
      vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
        if (String(url).includes(".well-known"))
          return new Response(null, { status: 404 });
        if (String(url) === "https://as.example/token")
          return Response.json({
            access_token: "second",
            token_type: "Bearer",
          });
        observed.push(
          new Headers(init?.headers).get("authorization") ?? "missing",
        );
        if (observed.length === 1 || repeated)
          return new Response(null, { status: 401 });
        return new Response(
          new ReadableStream({
            start(controller) {
              controller.enqueue(
                new TextEncoder().encode(
                  "event: endpoint\ndata: /messages\n\n",
                ),
              );
            },
          }),
          { headers: { "content-type": "text/event-stream" } },
        );
      });
      const pendingTransport = createTransport({
        user: { id: "user-a" },
        query: { transportType: "SSE", mcp_server_uuid: uuid },
      } as unknown as Request);
      if (repeated) {
        await expect(pendingTransport).rejects.toMatchObject({
          diagnostic: { httpStatus: 401 },
        });
        expect(
          sessions.compareAndSetTerminalAuthorization,
        ).toHaveBeenCalledExactlyOnceWith(
          expect.objectContaining({
            observedGeneration: 5,
            state: "REAUTHORIZATION_REQUIRED",
          }),
          expect.anything(),
        );
        expect(observed).toEqual(["Bearer first", "Bearer second"]);
        return;
      }
      const transport = await pendingTransport;
      try {
        expect(observed).toEqual(["Bearer first", "Bearer second"]);
      } finally {
        await transport.close();
      }
    },
  );
});

describe("proxy error boundary", () => {
  it.each([
    new Error("ACCESS_TOKEN upstream body"),
    new OAuthExecutionError("reauthorization_required"),
  ])(
    "returns only fixed local errors for failed arbitrary requests",
    async (error) => {
      const client: Transport = {
        start: vi.fn(),
        close: vi.fn(),
        send: vi.fn().mockResolvedValue(undefined),
      };
      const server: Transport = {
        start: vi.fn(),
        close: vi.fn(),
        send: vi.fn().mockRejectedValue(error),
      };
      mcpProxy({ transportToClient: client, transportToServer: server });
      client.onmessage?.({ jsonrpc: "2.0", id: 1, method: "vendor/future" });
      await vi.waitFor(() => expect(client.send).toHaveBeenCalled());
      expect(client.send).toHaveBeenCalledWith({
        jsonrpc: "2.0",
        id: 1,
        error: {
          code: -32001,
          message:
            error instanceof OAuthExecutionError
              ? "Authorization must be renewed."
              : "The upstream service returned an invalid protocol response.",
          data: {
            code:
              error instanceof OAuthExecutionError
                ? "reauthorization_required"
                : "protocol_error",
          },
        },
      });
      expect(JSON.stringify(vi.mocked(client.send).mock.calls)).not.toContain(
        "ACCESS_TOKEN",
      );
    },
  );
});
