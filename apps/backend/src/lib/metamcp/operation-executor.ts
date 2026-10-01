import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type { ServerParameters } from "@repo/zod-types";

import {
  executorEnabledFor,
  parseOAuthExecutorMode,
} from "../oauth-upstream/executor-flags";
import {
  isStructuredUnauthorized,
  OAuthExecutionError,
} from "../oauth-upstream/oauth-errors";
import type { OAuthRefreshCoordinator } from "../oauth-upstream/refresh-coordinator";
import type { ConnectedClient } from "./client";
import type { McpServerPool } from "./mcp-server-pool";
import { isRecoverableBackendError } from "./session-error";
import { catalogAuthorizationLifecycleFor } from "./tool-catalog/authorization-lifecycle";

export type McpOperationKind =
  | "initialize"
  | "ping"
  | "tools/list"
  | "tools/call"
  | "prompts/list"
  | "prompts/get"
  | "resources/list"
  | "resources/templates/list"
  | "resources/read"
  | "completion/complete"
  | "logging/setLevel"
  | "resources/subscribe"
  | "resources/unsubscribe"
  | "proxy/request"
  | "proxy/notification";

export interface ExecuteMcpOperationInput<T> {
  operation: McpOperationKind;
  sessionId: string;
  namespaceUuid?: string;
  serverUuid: string;
  params: ServerParameters;
  deadlineAt: number;
  retryOnTransportLoss: boolean;
  attempt(client: ConnectedClient): Promise<T>;
  onFreshSession?(client: ConnectedClient): void;
}

/** Passed down acquisition/initialize so there is exactly one recovery owner. */
export interface OperationRecoveryContext {
  deadlineAt: number;
  observed?: { credentialUuid?: string; tokenGeneration?: number };
  cancelled?: boolean;
  cancel?: () => Promise<void>;
  healthCheck?: boolean;
  allowProactiveRefresh?: boolean;
}

function httpStatus(error: unknown): unknown {
  if (!error || typeof error !== "object") return undefined;
  const e = error as {
    status?: unknown;
    statusCode?: unknown;
    diagnostic?: { httpStatus?: unknown };
  };
  return e.diagnostic?.httpStatus ?? e.status ?? e.statusCode;
}

function normalizeSdkHttpError(error: unknown): unknown {
  // Only these transport classes define code as an HTTP status. Generic Error
  // and JSON-RPC code fields must never enter the authentication classifier.
  if (error instanceof StreamableHTTPError || error instanceof SseError)
    return { status: error.code };
  return error;
}

function transportLost(error: unknown): boolean {
  if (isRecoverableBackendError(error)) return true;
  // This is transport classification only; authentication never uses messages.
  const seen = new Set<unknown>();
  for (
    let value = error;
    value && typeof value === "object" && !seen.has(value);
  ) {
    seen.add(value);
    const e = value as { code?: unknown; message?: unknown; cause?: unknown };
    if (
      [
        "ECONNRESET",
        "ECONNREFUSED",
        "EPIPE",
        "ETIMEDOUT",
        "ENOTFOUND",
      ].includes(String(e.code))
    )
      return true;
    if (
      typeof e.message === "string" &&
      /connection reset|fetch failed|socket hang up/i.test(e.message)
    )
      return true;
    value = e.cause;
  }
  return false;
}

async function coordinatorFor(
  params: ServerParameters,
): Promise<OAuthRefreshCoordinator> {
  const [
    { OAuthRefreshCoordinator },
    { OAuthUpstreamClientProvider },
    { resolveOAuthTokenContext },
  ] = await Promise.all([
    import("../oauth-upstream/refresh-coordinator"),
    import("../oauth-upstream/provider"),
    import("../oauth-upstream/token-exchange"),
  ]);
  return new OAuthRefreshCoordinator({
    resolveTokenContext: async (credential) => {
      if (!params.url) throw new OAuthExecutionError("invalid_configuration");
      return resolveOAuthTokenContext({
        serverUrl: params.url,
        clientInformation: credential.client_information,
        discoveryState: credential.discovery_state,
        provider: new OAuthUpstreamClientProvider({
          mcpServerUuid: credential.mcp_server_uuid,
          userId: credential.user_id,
          serverUrl: params.url,
          redirectUriOverride: null,
        }),
      });
    },
  });
}

/** Shared by pooled operations and standalone initialization; never acquires itself. */
export async function executeWithOAuthRecovery<T>(input: {
  params: ServerParameters;
  context: OperationRecoveryContext;
  retryOnTransportLoss: boolean;
  attempt(): Promise<T>;
  invalidateOlder?(generation: number): Promise<void>;
  discardTransport?(): Promise<void>;
}): Promise<T> {
  const { context, params } = input;
  const remaining = context.deadlineAt - Date.now();
  if (remaining <= 0) throw new OAuthExecutionError("timeout");
  const run = async () => {
    let refreshed = false;
    for (let attempt = 0; ; attempt++) {
      if (context.cancelled || Date.now() >= context.deadlineAt)
        throw new OAuthExecutionError("timeout");
      try {
        return await input.attempt();
      } catch (error) {
        if (context.cancelled) throw new OAuthExecutionError("timeout");
        const generation = context.observed?.tokenGeneration;
        const normalized = normalizeSdkHttpError(error);
        const status = httpStatus(normalized);
        // Plain 403 is a permission error, even when accompanied by provider text.
        if (
          status === 401 &&
          isStructuredUnauthorized(normalized) &&
          params.type !== "STDIO" &&
          params.oauth_user_id &&
          generation !== undefined
        ) {
          const coordinator = await coordinatorFor(params);
          const key = {
            mcp_server_uuid: params.uuid,
            user_id: params.oauth_user_id,
          };
          if (refreshed) {
            const result = await catalogAuthorizationLifecycleFor(
              coordinator,
            ).markTerminal({
              key,
              observedGeneration: generation,
              deadlineAt: context.deadlineAt,
              reason: "second_unauthorized",
            });
            if (result.kind === "temporary_failure") throw result.error;
            // Terminal already closed its registry. A stale report must never close the winner.
            throw error;
          }
          if (attempt > 0) throw error;
          const result = await coordinator.refresh({
            key,
            expectedGeneration: generation,
            deadlineAt: context.deadlineAt,
            reason: "unauthorized",
          });
          if (result.kind === "terminal")
            await catalogAuthorizationLifecycleFor(
              coordinator,
            ).afterTerminalResult(key, result);
          if (result.kind === "terminal" || result.kind === "temporary_failure")
            throw result.error;
          if (result.kind === "not_oauth") throw error;
          refreshed = true;
          context.allowProactiveRefresh = false;
          await input.invalidateOlder?.(result.credential.token_generation);
          continue;
        }
        const lost =
          status === undefined
            ? transportLost(error)
            : status === 404 && isRecoverableBackendError(error);
        if (lost && input.retryOnTransportLoss && attempt === 0) {
          await input.discardTransport?.();
          continue;
        }
        if (
          lost ||
          status === 429 ||
          (typeof status === "number" && status >= 500 && status <= 599)
        )
          throw new OAuthExecutionError(
            "temporary_upstream_failure",
            typeof status === "number" ? { httpStatus: status } : {},
          );
        throw error;
      }
    }
  };
  let timer!: ReturnType<typeof setTimeout>;
  try {
    return await Promise.race([
      run(),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          context.cancelled = true;
          void Promise.resolve()
            .then(() => context.cancel?.())
            .catch(() => {});
          reject(new OAuthExecutionError("timeout"));
        }, remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function executeMcpOperation<T>(
  input: ExecuteMcpOperationInput<T>,
  options: { pool?: McpServerPool; healthCheck?: boolean } = {},
): Promise<T> {
  // Lazy import avoids the pool -> client -> executor initialization cycle.
  const pool =
    options.pool ?? (await import("./mcp-server-pool")).mcpServerPool;
  const executorEnabled = executorEnabledFor(
    parseOAuthExecutorMode(),
    input.operation,
  );
  return pool.withConnectionModeLease(
    input.serverUuid,
    input.params.oauth_user_id,
    executorEnabled ? "credential-aware" : "legacy",
    async () => {
      if (!executorEnabled) {
        await pool.evictIncompatibleConnectionsForKey(
          input.serverUuid,
          input.params.oauth_user_id,
          "legacy",
        );
        const legacy = await pool.getLegacySession(
          input.sessionId,
          input.serverUuid,
          input.params,
          input.namespaceUuid,
          true,
        );
        if (!legacy)
          throw new OAuthExecutionError("temporary_upstream_failure");
        return input.attempt(legacy);
      }
      const context: OperationRecoveryContext = {
        deadlineAt: input.deadlineAt,
        healthCheck: options.healthCheck,
      };
      let connected: ConnectedClient | undefined;
      return executeWithOAuthRecovery({
        params: input.params,
        context,
        retryOnTransportLoss: input.retryOnTransportLoss,
        invalidateOlder: async (generation) => {
          if (input.params.oauth_user_id)
            await pool.invalidateCredentialConnections(
              input.serverUuid,
              input.params.oauth_user_id,
              generation,
            );
        },
        discardTransport: async () => {
          if (connected) await pool.discardConnection(connected);
        },
        attempt: async () => {
          const previous = connected;
          connected = await pool.getCredentialAwareSession(
            input.sessionId,
            input.serverUuid,
            input.params,
            input.namespaceUuid,
            input.deadlineAt,
            context,
            false,
            true,
          );
          if (context.cancelled) {
            await connected?.cleanup();
            throw new OAuthExecutionError("timeout");
          }
          if (!connected)
            throw new OAuthExecutionError("temporary_upstream_failure");
          context.observed = connected;
          const current = connected;
          context.cancel = () => pool.discardConnection(current);
          if (connected !== previous) input.onFreshSession?.(connected);
          return input.attempt(connected);
        },
      });
    },
  );
}
