import { EventEmitter } from "node:events";

import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { Request } from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { sessions, connect } = vi.hoisted(() => ({
  connect: vi.fn(),
  sessions: {
    findByMcpServerAndUser: vi.fn(),
    findCredential: vi.fn(),
    compareAndSetRefreshedTokens: vi.fn(),
    compareAndSetTerminalAuthorization: vi.fn(),
    upsert: vi.fn(),
    compareAndSetExpectedState: vi.fn(),
  },
}));
vi.mock("../../db/index", () => ({ db: {}, pool: { connect } }));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: sessions,
}));
vi.mock("../../db/repositories", () => ({
  mcpServersRepository: { findByUuid: vi.fn(), findAll: vi.fn() },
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
import { OAuthExecutionError } from "../../lib/oauth-upstream/oauth-errors";
import { oauthImplementations } from "../../trpc/oauth.impl";
import { createTransport } from "./server";

const uuid = "00000000-0000-4000-8000-000000000003";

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
  afterEach(() => vi.restoreAllMocks());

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
