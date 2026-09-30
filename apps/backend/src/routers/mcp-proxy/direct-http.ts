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
import { OAuthExecutionError } from "../../lib/oauth-upstream/oauth-errors";
import { OAuthUpstreamClientProvider } from "../../lib/oauth-upstream/provider";
import { OAuthRefreshCoordinator } from "../../lib/oauth-upstream/refresh-coordinator";
import { resolveOAuthTokenContext } from "../../lib/oauth-upstream/token-exchange";
import {
  createAuthenticatedFetch,
  CredentialAwareHttpTransport,
} from "./credential-aware-http-transport";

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
  if (server.error_status === "ERROR")
    throw new Error("MCP server is in error state");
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
  const transport = new CredentialAwareHttpTransport(
    {
      params,
      mcpServerUuid: uuid,
      userId,
      refreshWindowMs: 60_000,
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
      const delegate = new StreamableHTTPClientTransport(url, {
        fetch: authenticatedFetch,
        sessionId: state.sessionId,
      });
      if (state.sessionId && receiveChannelOpened) {
        const start = delegate.start.bind(delegate);
        delegate.start = async () => {
          await start();
          // Public SDK API opens the session's GET receive channel without
          // replaying initialize or any previously accepted operation.
          await delegate.resumeStream("");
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
