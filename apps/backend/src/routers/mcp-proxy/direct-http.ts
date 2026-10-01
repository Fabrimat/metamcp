import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type {
  FetchLike,
  Transport,
} from "@modelcontextprotocol/sdk/shared/transport.js";
import type { ServerParameters } from "@repo/zod-types";
import type { Request } from "express";
import { z } from "zod";

import { mcpServersRepository } from "../../db/repositories";
import { transformDockerUrl } from "../../lib/metamcp/client";
import { CredentialManager } from "../../lib/oauth-upstream/credential-manager";
import { credentialTransportRegistry } from "../../lib/oauth-upstream/credential-transport-registry";
import { parseOAuthRefreshSafetyWindowMs } from "../../lib/oauth-upstream/executor-flags";
import { OAuthExecutionError } from "../../lib/oauth-upstream/oauth-errors";
import { OAuthUpstreamClientProvider } from "../../lib/oauth-upstream/provider";
import { OAuthRefreshCoordinator } from "../../lib/oauth-upstream/refresh-coordinator";
import { resolveOAuthTokenContext } from "../../lib/oauth-upstream/token-exchange";
import {
  createAuthenticatedFetch,
  CredentialAwareHttpTransport,
} from "./credential-aware-http-transport";

/** Remote GET release can lag the local abort. Only this idempotent receive
 * handoff retries 409: three attempts, 25/50 ms backoff, 250 ms total budget. */
async function fetchReceiveHandoff(
  fetchImpl: FetchLike,
  input: string | URL,
  init?: RequestInit,
): Promise<Response> {
  const budget = new AbortController();
  const signal = init?.signal
    ? AbortSignal.any([init.signal, budget.signal])
    : budget.signal;
  const deadlineAt = Date.now() + 250;
  const budgetTimer = setTimeout(() => budget.abort(), 250);
  let backoffTimer: ReturnType<typeof setTimeout> | undefined;
  const interruptedError = () =>
    new OAuthExecutionError(
      init?.signal?.aborted ? "reauthorization_required" : "timeout",
    );
  let onAbort!: () => void;
  const interrupted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(interruptedError());
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) onAbort();
  });
  const run = async () => {
    for (let attempt = 0; ; attempt++) {
      if (signal.aborted || Date.now() >= deadlineAt) throw interruptedError();
      const response = await fetchImpl(input, { ...init, signal });
      if (signal.aborted || Date.now() >= deadlineAt) {
        await response.body?.cancel().catch(() => {});
        throw interruptedError();
      }
      if (response.status !== 409 || attempt === 2) return response;
      await response.body?.cancel().catch(() => {});
      const delayMs = attempt === 0 ? 25 : 50;
      if (Date.now() + delayMs >= deadlineAt)
        throw new OAuthExecutionError("timeout");
      await new Promise<void>((resolve) => {
        backoffTimer = setTimeout(resolve, delayMs);
      });
    }
  };
  try {
    return await Promise.race([run(), interrupted]);
  } finally {
    clearTimeout(budgetTimer);
    clearTimeout(backoffTimer);
    signal.removeEventListener("abort", onAbort);
  }
}

export async function createDirectHttpTransport(
  req: Request,
): Promise<Transport> {
  const uuid = z.string().uuid().parse(req.query.mcp_server_uuid);
  const userId = (req as Request & { user?: { id: string } }).user?.id;
  if (!userId) throw new Error("Authentication required");
  const server = await mcpServersRepository.findByUuid(uuid);
  if (!server || (server.user_id && server.user_id !== userId))
    throw new Error("MCP server access denied");
  if (
    !server.url ||
    !["SSE", "STREAMABLE_HTTP"].includes(server.type) ||
    server.type !== req.query.transportType ||
    !/^https?:\/\//i.test(server.url)
  )
    throw new Error("Invalid MCP server transport");
  const url = new URL(transformDockerUrl(server.url));
  const serverUrl = server.url;
  const params: ServerParameters = {
    uuid,
    name: server.name,
    description: server.description ?? "",
    type: server.type as "SSE" | "STREAMABLE_HTTP",
    status: "active",
    stderr: "ignore",
    created_at: String(server.created_at),
    url: server.url,
    oauth_user_id: userId,
    oauth_required: server.oauth_required,
    bearerToken: server.bearerToken,
  };
  const coordinator = new OAuthRefreshCoordinator({
    resolveTokenContext: async (credential) =>
      resolveOAuthTokenContext({
        serverUrl,
        clientInformation: credential.client_information,
        discoveryState: credential.discovery_state,
        provider: new OAuthUpstreamClientProvider({
          mcpServerUuid: uuid,
          userId,
          serverUrl,
          redirectUriOverride: server.redirect_uri,
        }),
      }),
  });
  let receiveChannelOpened = false;
  let receiveOwner: { stop(): Promise<void> } | undefined;
  const transport = new CredentialAwareHttpTransport(
    {
      params,
      mcpServerUuid: uuid,
      userId,
      refreshWindowMs: parseOAuthRefreshSafetyWindowMs(),
      // Inspector sessions may live for hours; each preparation/refresh gets
      // a fresh bounded budget instead of inheriting the connection's age.
      get deadlineAt() {
        return Date.now() + 30_000;
      },
    },
    new CredentialManager({ refreshCoordinator: coordinator }),
    coordinator,
    credentialTransportRegistry,
    async (prepared, state) => {
      const canonicalFetch = createAuthenticatedFetch(
        url,
        prepared,
        server.headers ?? {},
      );
      const authenticatedFetch: FetchLike = async (input, init) => {
        if ((init?.method ?? "GET").toUpperCase() === "GET")
          receiveChannelOpened = true;
        return canonicalFetch(input, init);
      };
      if (server.type === "SSE")
        return new SSEClientTransport(url, {
          fetch: authenticatedFetch,
          eventSourceInit: {
            fetch: async (input, init) => {
              try {
                return await authenticatedFetch(input, init);
              } catch (error) {
                // EventSource drops structured fields on rejected fetches.
                // Preserve only the safe status; the original body has already
                // been cancelled by our credential boundary.
                if (
                  error instanceof OAuthExecutionError &&
                  error.diagnostic.httpStatus === 401
                )
                  return new Response(null, { status: 401 });
                throw error;
              }
            },
          },
        });
      // The SDK uses one AbortController for its POSTs and automatic GET.
      // Give the session receive GET its own SDK instance so handing it off
      // cannot abort accepted POST responses on a draining generation.
      let receiver: StreamableHTTPClientTransport | undefined;
      let receiving: Promise<void> | undefined;
      let receiveAllowed = true;
      const owner = {
        async stop() {
          receiveAllowed = false;
          if (receiveOwner === owner) receiveOwner = undefined;
          if (receiver) {
            receiver.onmessage = undefined;
            receiver.onerror = undefined;
            await receiver.close();
          }
        },
      };
      const openReceive = (): Promise<void> => {
        if (!receiveAllowed) return Promise.resolve();
        if (!receiving)
          receiving = (async () => {
            await receiveOwner?.stop();
            if (!receiveAllowed) return;
            receiveOwner = owner;
            let handoffPending = Boolean(state.sessionId);
            receiver = new StreamableHTTPClientTransport(url, {
              fetch: (input, init) => {
                // SDK reconnects after startup are not handoff attempts.
                const handoff = handoffPending;
                handoffPending = false;
                return handoff
                  ? fetchReceiveHandoff(canonicalFetch, input, init)
                  : canonicalFetch(input, init);
              },
              sessionId: delegate.sessionId,
            });
            receiver.onmessage = (message) => delegate.onmessage?.(message);
            receiver.onerror = (error) => delegate.onerror?.(error);
            if (delegate.protocolVersion)
              receiver.setProtocolVersion(delegate.protocolVersion);
            try {
              await receiver.start();
              if (!receiveAllowed) {
                await receiver.close();
                return;
              }
              await receiver.resumeStream("");
            } catch (error) {
              await owner.stop();
              throw error;
            }
          })();
        return receiving;
      };
      const postFetch: FetchLike = async (input, init) => {
        const headers = new Headers(init?.headers);
        if (
          (init?.method ?? "GET").toUpperCase() === "GET" &&
          !headers.has("last-event-id")
        ) {
          receiveChannelOpened = true;
          await openReceive();
          // Suppress only the POST instance's automatic session GET. Its
          // explicit POST-stream resumptions still use the canonical fetch.
          return new Response(null, { status: 405 });
        }
        return canonicalFetch(input, init);
      };
      const delegate = new StreamableHTTPClientTransport(url, {
        fetch: postFetch,
        sessionId: state.sessionId,
      });
      const close = delegate.close.bind(delegate);
      delegate.close = async () => {
        await owner.stop();
        await close();
      };
      const setProtocolVersion = delegate.setProtocolVersion.bind(delegate);
      delegate.setProtocolVersion = (version) => {
        setProtocolVersion(version);
        receiver?.setProtocolVersion(version);
      };
      if (state.sessionId && receiveChannelOpened) {
        const start = delegate.start.bind(delegate);
        delegate.start = async () => {
          await start();
          await openReceive();
        };
      }
      return delegate;
    },
  );
  try {
    await transport.start();
    return transport;
  } catch (error) {
    await transport.close();
    throw error;
  }
}
