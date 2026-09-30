import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StdioServerParameters } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import {
  credentialManager,
  type PreparedCredential,
} from "../oauth-upstream/credential-manager";
import { parseOAuthRefreshSafetyWindowMs } from "../oauth-upstream/executor-flags";
import { OAuthExecutionError } from "../oauth-upstream/oauth-errors";
import { ProcessManagedStdioTransport } from "../stdio-transport/process-managed-transport";
import { metamcpLogStore } from "./log-store";
import type { OperationRecoveryContext } from "./operation-executor";
import { serverErrorTracker } from "./server-error-tracker";
import { resolveEnvVariables } from "./utils";

export interface ConnectedClient {
  client: Client;
  cleanup: () => Promise<void>;
  credentialUuid?: string;
  tokenGeneration?: number;
  oauthUserId?: string;
  onProcessCrash?: (exitCode: number | null, signal: string | null) => void;
}

/** Shared with the pool before any handshake can start. */
export interface ConnectionReservation {
  cancelled: boolean;
  close?: () => Promise<void>;
  initialization?: {
    deadlineAt: number;
    invalidateOlder(generation: number): Promise<void>;
  };
}

/**
 * Transforms localhost URLs to use host.docker.internal when running inside Docker
 */
export const transformDockerUrl = (url: string): string => {
  if (process.env.TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL === "true") {
    const transformed = url.replace(
      /localhost|127\.0\.0\.1/g,
      "host.docker.internal",
    );
    return transformed;
  }
  return url;
};

export const createMetaMcpClient = (
  serverParams: ServerParameters,
): { client: Client | undefined; transport: Transport | undefined } => {
  let transport: Transport | undefined;

  // Create the appropriate transport based on server type
  // Default to "STDIO" if type is undefined
  if (!serverParams.type || serverParams.type === "STDIO") {
    // Resolve environment variable placeholders
    const resolvedEnv = serverParams.env
      ? resolveEnvVariables(serverParams.env)
      : undefined;

    const stdioParams: StdioServerParameters = {
      command: serverParams.command || "",
      args: serverParams.args || undefined,
      env: resolvedEnv,
      stderr: "pipe",
    };
    transport = new ProcessManagedStdioTransport(stdioParams);

    // Handle stderr stream when set to "pipe"
    if ((transport as ProcessManagedStdioTransport).stderr) {
      const stderrStream = (transport as ProcessManagedStdioTransport).stderr;

      stderrStream?.on("data", (chunk: Buffer) => {
        metamcpLogStore.addLog(
          serverParams.name,
          "error",
          chunk.toString().trim(),
        );
      });

      stderrStream?.on("error", (error: Error) => {
        metamcpLogStore.addLog(
          serverParams.name,
          "error",
          "stderr error",
          error,
        );
      });
    }
  } else if (serverParams.type === "SSE" && serverParams.url) {
    // Transform the URL if TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL is set to "true"
    const transformedUrl = transformDockerUrl(serverParams.url);

    // Build headers: start with custom headers, then add auth header
    const headers: Record<string, string> = {
      ...(serverParams.headers || {}),
    };

    // Check for authentication - prioritize OAuth tokens, fallback to bearerToken
    const authToken =
      serverParams.oauth_tokens?.access_token || serverParams.bearerToken;
    if (authToken) {
      headers["Authorization"] = `Bearer ${authToken}`;
    }

    const hasHeaders = Object.keys(headers).length > 0;

    if (!hasHeaders) {
      transport = new SSEClientTransport(new URL(transformedUrl));
    } else {
      transport = new SSEClientTransport(new URL(transformedUrl), {
        requestInit: {
          headers,
        },
        eventSourceInit: {
          fetch: (url, init) => fetch(url, { ...init, headers }),
        },
      });
    }
  } else if (serverParams.type === "STREAMABLE_HTTP" && serverParams.url) {
    // Transform the URL if TRANSFORM_LOCALHOST_TO_DOCKER_INTERNAL is set to "true"
    const transformedUrl = transformDockerUrl(serverParams.url);

    // Build headers: start with custom headers, then add auth header
    const headers: Record<string, string> = {
      ...(serverParams.headers || {}),
    };

    // Check for authentication - prioritize OAuth tokens, fallback to bearerToken
    const authToken =
      serverParams.oauth_tokens?.access_token || serverParams.bearerToken;
    if (authToken) {
      headers["Authorization"] = `Bearer ${authToken}`;
    }

    const hasHeaders = Object.keys(headers).length > 0;

    if (!hasHeaders) {
      transport = new StreamableHTTPClientTransport(new URL(transformedUrl));
    } else {
      transport = new StreamableHTTPClientTransport(new URL(transformedUrl), {
        requestInit: {
          headers,
        },
      });
    }
  } else {
    metamcpLogStore.addLog(
      serverParams.name,
      "error",
      `Unsupported server type: ${serverParams.type}`,
    );
    return { client: undefined, transport: undefined };
  }

  const client = new Client(
    {
      name: "metamcp-client",
      version: "2.0.0",
    },
    {
      // MetaMCP connects to backend servers as a client; prompts/resources/tools
      // are server-side capabilities and are no longer valid here under MCP SDK
      // 1.26's tightened client capability type.
      capabilities: {},
    },
  );
  return { client, transport };
};

export const connectMetaMcpClient = async (
  serverParams: ServerParameters,
  onProcessCrash?: (exitCode: number | null, signal: string | null) => void,
  preparedCredential?: PreparedCredential,
  reservation?: ConnectionReservation,
  recoveryContext?: OperationRecoveryContext,
  legacy = false,
): Promise<ConnectedClient | undefined> => {
  const context = recoveryContext ?? {
    deadlineAt: reservation?.initialization?.deadlineAt ?? Date.now() + 30_000,
  };
  let prepared = preparedCredential;
  const prepare = async () => {
    prepared = await credentialManager.prepare({
      params: serverParams,
      deadlineAt: context.deadlineAt,
      refreshWindowMs: parseOAuthRefreshSafetyWindowMs(),
      allowProactiveRefresh: context.allowProactiveRefresh,
    });
    serverParams = prepared.params;
  };
  if (prepared) serverParams = prepared.params;

  // Build a fresh transport+client and run the SDK's initialize handshake.
  // Owns its cleanup-on-failure so the recovery envelope can retry once without
  // leaking orphaned transports. Returns `undefined` only when
  // `createMetaMcpClient` declines to build a transport (non-retryable); a
  // server previously flagged ERROR is still attempted and self-heals on
  // success (see wasInErrorState below).
  const attemptConnect = async (): Promise<ConnectedClient | undefined> => {
    let transport: Transport | undefined;
    let client: Client | undefined;
    let cleanupAttempt: (() => Promise<void>) | undefined;

    try {
      if (reservation?.cancelled || context.cancelled) return undefined;
      // Remember whether this server was previously flagged ERROR. We used to
      // return early here, which turned ERROR into a one-way trapdoor: a server
      // that had since recovered could never reconnect, so it could never clear
      // the flag — only a manual UI edit/save would. Instead, attempt the
      // connection and, on success, clear the flag below. If it genuinely keeps
      // crashing, the crash tracker re-flags it.
      const wasInErrorState = await serverErrorTracker.isServerInErrorState(
        serverParams.uuid,
      );
      if (reservation?.cancelled || context.cancelled) return undefined;

      const result = createMetaMcpClient(serverParams);
      client = result.client;
      transport = result.transport;

      if (!client || !transport) {
        return undefined;
      }

      const connectedTransport = transport;
      const connectedClient = client;
      let closing: Promise<void> | undefined;
      if (serverParams.type !== "STDIO") {
        cleanupAttempt = () => {
          closing ??= Promise.resolve()
            .then(() => connectedTransport.close())
            .finally(() => connectedClient.close());
          return closing;
        };
      }
      // Publish real cleanup before awaiting initialize. Registry invalidation
      // can now close this transport without waiting for the handshake promise.
      if (reservation) reservation.close = cleanupAttempt;
      context.cancel = async () => {
        if (reservation) reservation.cancelled = true;
        await cleanupAttempt?.();
      };

      // Set up process crash detection for STDIO transports BEFORE connecting
      if (transport instanceof ProcessManagedStdioTransport) {
        logger.info(
          `Setting up crash handler for server ${serverParams.name} (${serverParams.uuid})`,
        );
        transport.onprocesscrash = (exitCode, signal) => {
          logger.info(
            `Process crashed for server ${serverParams.name} (${serverParams.uuid}): code=${exitCode}, signal=${signal}`,
          );
          metamcpLogStore.addLog(
            serverParams.name,
            "error",
            `Process crashed with code ${exitCode ?? "null"} and signal ${signal ?? "null"}`,
          );

          // Notify the pool about the crash
          if (onProcessCrash) {
            logger.info(
              `Calling onProcessCrash callback for server ${serverParams.name} (${serverParams.uuid})`,
            );
            onProcessCrash(exitCode, signal);
          } else {
            logger.info(
              `No onProcessCrash callback provided for server ${serverParams.name} (${serverParams.uuid})`,
            );
          }
        };
      }

      await client.connect(transport, {
        timeout: Math.max(1, context.deadlineAt - Date.now()),
      });
      if (reservation?.cancelled || context.cancelled) {
        await cleanupAttempt?.();
        return undefined;
      }
      metamcpLogStore.addLog(
        serverParams.name,
        "info",
        `Connected to server ${serverParams.uuid}`,
      );

      // Connection succeeded — self-heal any prior ERROR state so a recovered
      // server isn't left flagged red forever.
      if (wasInErrorState) {
        logger.info(
          `Server ${serverParams.name} (${serverParams.uuid}) reconnected successfully; clearing prior ERROR state.`,
        );
        await serverErrorTracker.resetServerErrorState(serverParams.uuid);
      }
      if (reservation?.cancelled || context.cancelled) {
        await cleanupAttempt?.();
        return undefined;
      }
      return {
        client: connectedClient,
        credentialUuid: prepared?.credentialUuid,
        tokenGeneration: prepared?.tokenGeneration,
        oauthUserId: serverParams.oauth_user_id,
        cleanup:
          cleanupAttempt ??
          (async () => {
            await connectedTransport.close();
            await connectedClient.close();
          }),
        onProcessCrash: (exitCode, signal) => {
          logger.warn(
            `Process crash detected for server ${serverParams.name} (${serverParams.uuid}): code=${exitCode}, signal=${signal}`,
          );
          if (onProcessCrash) {
            onProcessCrash(exitCode, signal);
          }
        },
      };
    } catch (error) {
      // Clean up transport/process on connection failure so this attempt
      // does not leave orphaned resources behind. Rethrow so the caller
      // can decide whether to recover within the operation budget or
      // surface the failure.
      if (cleanupAttempt) {
        // Preserve the original handshake error if best-effort cleanup fails.
        await cleanupAttempt().catch(() => {});
      } else if (transport) {
        try {
          await transport.close();
          console.log(
            `Cleaned up transport for failed connection to ${serverParams.name} (${serverParams.uuid})`,
          );
        } catch {
          console.error(
            `Error cleaning up transport for server ${serverParams.uuid}`,
          );
        }
      }
      if (!cleanupAttempt && client) {
        try {
          await client.close();
        } catch (_cleanupError) {
          // Client may not be fully initialized, ignore
        }
      }
      if (reservation?.cancelled || context.cancelled) return undefined;
      throw error;
    }
  };

  const initialize = async () => {
    context.observed = prepared;
    return attemptConnect();
  };
  const connectOnce = async () => {
    if (!legacy && !prepared) await prepare();
    return initialize();
  };
  if (recoveryContext) return connectOnce();
  // OAuth recovery is owned by the operation executor. Connection creation
  // only prepares canonical credentials and performs one bounded attempt.
  const remaining = context.deadlineAt - Date.now();
  if (remaining <= 0) throw new OAuthExecutionError("timeout");
  let timer!: ReturnType<typeof setTimeout>;
  try {
    return await Promise.race([
      connectOnce(),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          context.cancelled = true;
          void context.cancel?.();
          reject(new OAuthExecutionError("timeout"));
        }, remaining);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};
