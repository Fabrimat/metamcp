import { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { configService } from "../config.service";
import {
  credentialManager,
  type PreparedCredential,
} from "../oauth-upstream/credential-manager";
import { credentialTransportRegistry } from "../oauth-upstream/credential-transport-registry";
import {
  parseOAuthExecutorMode,
  parseOAuthRefreshSafetyWindowMs,
} from "../oauth-upstream/executor-flags";
import { OAuthExecutionError } from "../oauth-upstream/oauth-errors";
import {
  ConnectedClient,
  type ConnectionReservation,
  connectMetaMcpClient,
} from "./client";
import { serverRequiresForwardedHeaders } from "./header-forwarding";
import { metamcpLogStore } from "./log-store";
import {
  executeMcpOperation,
  type OperationRecoveryContext,
} from "./operation-executor";
import { serverErrorTracker } from "./server-error-tracker";

const CONNECTION_KEY_SEPARATOR = "\u0000";

function connectionKey(
  serverUuid: string,
  oauthUserId?: string | null,
): string {
  return `${serverUuid}${CONNECTION_KEY_SEPARATOR}${oauthUserId ?? ""}`;
}

function connectionKeyBelongsToServer(
  cacheKey: string,
  serverUuid: string,
): boolean {
  return cacheKey.startsWith(`${serverUuid}${CONNECTION_KEY_SEPARATOR}`);
}

function serverUuidFromConnectionKey(cacheKey: string): string {
  return cacheKey.split(CONNECTION_KEY_SEPARATOR, 1)[0];
}

export interface McpServerPoolStatus {
  idle: number;
  active: number;
  activeSessionIds: string[];
  idleServerUuids: string[];
  perServerCounts?: Record<string, number>;
  maxConnectionsPerServer?: number;
}

type AcquisitionGate = {
  mode: "legacy" | "credential-aware";
  active: number;
  drained: Promise<void>;
  release(): void;
};

type PendingIdleCreation = {
  cancelled: boolean;
  started: boolean;
  reservation?: ConnectionReservation;
  done: Promise<void>;
};

export class McpServerPool {
  // Singleton instance
  private static instance: McpServerPool | null = null;

  // Idle sessions: (serverUuid, OAuth principal) -> ConnectedClient.
  private idleSessions: Record<string, ConnectedClient> = {};

  // Active sessions: sessionId -> Record<(serverUuid, OAuth principal), client>
  private activeSessions: Record<string, Record<string, ConnectedClient>> = {};

  // Mapping: sessionId -> Set<(serverUuid, OAuth principal)> for cleanup tracking
  private sessionToServers: Record<string, Set<string>> = {};

  // Session creation timestamps: sessionId -> timestamp
  private sessionTimestamps: Record<string, number> = {};

  // Server parameters cache: (serverUuid, OAuth principal) -> parameters.
  private serverParamsCache: Record<string, ServerParameters> = {};

  // Track ongoing idle session creation to prevent duplicates
  private creatingIdleSessions: Set<string> = new Set();

  // Generation counter per server UUID: incremented by invalidateIdleSession() so
  // any in-flight createIdleSession / createIdleSessionAsync that resolves with a
  // stale generation knows to discard its result instead of storing it.
  private idleSessionGenerations: Record<string, number> = {};

  // Per-server promise tails serialize administrative updates. Presence in the
  // map also blocks runtime acquisition until the final queued update finishes.
  private administrativeInvalidations: Map<string, Promise<void>> = new Map();

  // Monotonic per-principal watermark fences connections finishing out of order.
  private credentialGenerations: Record<string, number> = {};
  private credentialInvalidations = new Map<string, Promise<void>>();
  private connectionReservations = new WeakMap<
    ConnectedClient,
    ConnectionReservation
  >();
  private connectionModes = new WeakMap<
    ConnectedClient,
    "legacy" | "credential-aware"
  >();
  private acquisitionGates = new Map<string, AcquisitionGate>();
  private pendingIdleCreations = new Map<string, PendingIdleCreation>();

  // Session cleanup timer
  private cleanupTimer: NodeJS.Timeout | null = null;

  // Shared clients may be referenced by more than one session. Serialize
  // releases so the final owner can recycle or close the connection.
  private cleanupSessionQueue: Promise<void> = Promise.resolve();

  // Health check timer for idle sessions
  private healthCheckTimer: NodeJS.Timeout | null = null;

  // Background idle sessions by namespace: namespaceUuid -> any
  private backgroundIdleSessionsByNamespace: Map<string, Map<string, unknown>> =
    new Map();

  // Default number of idle sessions per server UUID
  private readonly defaultIdleCount: number;

  // Maximum total connections (idle + active) to prevent runaway process spawning
  private readonly maxTotalConnections: number;

  // Maximum connections per individual server UUID (prevents per-server process explosion)
  private readonly maxConnectionsPerServer: number;

  private constructor(
    defaultIdleCount: number = 1,
    maxTotalConnections: number = parseInt(
      process.env.MAX_TOTAL_CONNECTIONS || "100",
      10,
    ),
    maxConnectionsPerServer: number = 5,
  ) {
    this.defaultIdleCount = defaultIdleCount;
    this.maxTotalConnections = maxTotalConnections;
    this.maxConnectionsPerServer = maxConnectionsPerServer;
    this.startCleanupTimer();
    this.startHealthCheckTimer();
  }

  /**
   * Get the singleton instance
   */
  static getInstance(
    defaultIdleCount: number = 1,
    maxConnectionsPerServer: number = 5,
  ): McpServerPool {
    if (!McpServerPool.instance) {
      const envMax = parseInt(process.env.MAX_TOTAL_CONNECTIONS || "", 10);
      const maxConn = Number.isFinite(envMax) && envMax > 0 ? envMax : 100;
      McpServerPool.instance = new McpServerPool(
        defaultIdleCount,
        maxConn,
        maxConnectionsPerServer,
      );
    }
    return McpServerPool.instance;
  }

  private getKnownConnectionKeysForServer(serverUuid: string): Set<string> {
    const keys = new Set<string>([
      ...Object.keys(this.idleSessions),
      ...Object.keys(this.serverParamsCache),
      ...Object.keys(this.idleSessionGenerations),
      ...this.creatingIdleSessions,
    ]);
    for (const sessionServers of Object.values(this.activeSessions)) {
      for (const cacheKey of Object.keys(sessionServers)) {
        keys.add(cacheKey);
      }
    }
    return new Set(
      [...keys].filter((cacheKey) =>
        connectionKeyBelongsToServer(cacheKey, serverUuid),
      ),
    );
  }

  /**
   * Count all connections (idle + active + pending) for a specific server UUID
   */
  private countConnectionsForServer(serverUuid: string): number {
    const clients = new Set<ConnectedClient>();
    for (const [cacheKey, client] of Object.entries(this.idleSessions)) {
      if (connectionKeyBelongsToServer(cacheKey, serverUuid))
        clients.add(client);
    }
    for (const sessionServers of Object.values(this.activeSessions)) {
      for (const [cacheKey, client] of Object.entries(sessionServers)) {
        if (connectionKeyBelongsToServer(cacheKey, serverUuid))
          clients.add(client);
      }
    }
    const pending = [...this.creatingIdleSessions].filter((cacheKey) =>
      connectionKeyBelongsToServer(cacheKey, serverUuid),
    ).length;
    return clients.size + pending;
  }

  /**
   * Check if we can create another connection for a specific server
   */
  private canCreateConnectionForServer(serverUuid: string): boolean {
    const count = this.countConnectionsForServer(serverUuid);
    if (count >= this.maxConnectionsPerServer) {
      logger.warn(
        `Per-server connection limit reached for ${serverUuid}: ${count}/${this.maxConnectionsPerServer}`,
      );
      return false;
    }
    return true;
  }

  /**
   * Find the oldest active connection for a server UUID (for reuse when at cap)
   */
  private findOldestActiveConnectionForKey(
    cacheKey: string,
  ): ConnectedClient | undefined {
    let oldestSessionId: string | undefined;
    let oldestTimestamp = Infinity;

    for (const [sessionId, sessionServers] of Object.entries(
      this.activeSessions,
    )) {
      if (
        sessionServers[cacheKey] &&
        this.isConnectionAvailable(sessionServers[cacheKey])
      ) {
        const timestamp = this.sessionTimestamps[sessionId] || Infinity;
        if (timestamp < oldestTimestamp) {
          oldestTimestamp = timestamp;
          oldestSessionId = sessionId;
        }
      }
    }

    if (oldestSessionId) {
      return this.activeSessions[oldestSessionId]?.[cacheKey];
    }
    return undefined;
  }

  /**
   * Get or create a session for a specific MCP server
   */
  async getSession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<ConnectedClient | undefined> {
    return this.getCredentialAwareSession(
      sessionId,
      serverUuid,
      params,
      namespaceUuid,
      Date.now() + 30_000,
    );
  }

  async withConnectionModeLease<T>(
    serverUuid: string,
    oauthUserId: string | null | undefined,
    mode: "legacy" | "credential-aware",
    task: () => Promise<T>,
  ): Promise<T> {
    return this.withConnectionKeyMode(
      connectionKey(serverUuid, oauthUserId),
      mode,
      task,
    );
  }

  async evictIncompatibleConnectionsForKey(
    serverUuid: string,
    oauthUserId: string | null | undefined,
    desiredMode: "legacy" | "credential-aware",
  ): Promise<void> {
    await this.evictIncompatibleConnections(
      connectionKey(serverUuid, oauthUserId),
      desiredMode,
    );
  }

  async getLegacySession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
    leaseHeld = false,
  ): Promise<ConnectedClient | undefined> {
    return this.getCredentialAwareSession(
      sessionId,
      serverUuid,
      params,
      namespaceUuid,
      Date.now() + 30_000,
      undefined,
      true,
      leaseHeld,
    );
  }

  async getCredentialAwareSession(
    sessionId: string,
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid: string | undefined,
    deadlineAt: number,
    recoveryContext?: OperationRecoveryContext,
    legacy = false,
    lockHeld = false,
  ): Promise<ConnectedClient | undefined> {
    const cacheKey = connectionKey(serverUuid, params.oauth_user_id);
    if (!lockHeld) {
      if (legacy) await this.cancelPendingIdleCreation(cacheKey);
      return this.withConnectionKeyMode(
        cacheKey,
        legacy ? "legacy" : "credential-aware",
        () =>
          this.getCredentialAwareSession(
            sessionId,
            serverUuid,
            params,
            namespaceUuid,
            deadlineAt,
            recoveryContext,
            legacy,
            true,
          ),
      );
    }
    if (this.administrativeInvalidations.has(serverUuid)) {
      logger.warn(
        `Server ${serverUuid} is being administratively invalidated; deferring connection acquisition`,
      );
      return undefined;
    }
    const prepared =
      legacy || params.type === "STDIO"
        ? { params }
        : await credentialManager.prepare({
            params,
            deadlineAt,
            refreshWindowMs: parseOAuthRefreshSafetyWindowMs(),
            allowProactiveRefresh: recoveryContext?.allowProactiveRefresh,
          });
    params = prepared.params;
    if (prepared.tokenGeneration !== undefined && params.oauth_user_id) {
      await this.invalidateCredentialConnections(
        serverUuid,
        params.oauth_user_id,
        prepared.tokenGeneration,
      );
      if (
        prepared.tokenGeneration < (this.credentialGenerations[cacheKey] ?? 0)
      ) {
        if (Date.now() >= deadlineAt) throw new OAuthExecutionError("timeout");
        return this.getCredentialAwareSession(
          sessionId,
          serverUuid,
          params,
          namespaceUuid,
          deadlineAt,
          recoveryContext,
          legacy,
          true,
        );
      }
    }
    // Administrative changes can start while canonical preparation is awaiting DB.
    if (this.administrativeInvalidations.has(serverUuid)) return undefined;
    // Update server params cache
    this.serverParamsCache[cacheKey] = params;
    await this.evictIncompatibleConnections(
      cacheKey,
      legacy ? "legacy" : "credential-aware",
    );

    // Check if we already have an active session for this sessionId and server
    if (
      this.activeSessions[sessionId]?.[cacheKey] &&
      this.isConnectionAvailable(this.activeSessions[sessionId][cacheKey])
    ) {
      // Touch timestamp on every access so SESSION_LIFETIME acts as idle timeout, not hard TTL
      this.sessionTimestamps[sessionId] = Date.now();
      return this.activeSessions[sessionId][cacheKey];
    }

    // Initialize session if it doesn't exist
    if (!this.activeSessions[sessionId]) {
      this.activeSessions[sessionId] = {};
      this.sessionToServers[sessionId] = new Set();
      this.sessionTimestamps[sessionId] = Date.now();
    }

    // Check if we have an idle session for this server that we can convert.
    // Skip idle reuse for servers with forward_headers since each client may
    // need unique credentials forwarded to the backend MCP server.
    if (!serverRequiresForwardedHeaders(params)) {
      const idleClient = this.idleSessions[cacheKey];
      if (idleClient && this.isConnectionAvailable(idleClient)) {
        // Health checks borrow the idle connection without consuming its slot.
        if (recoveryContext?.healthCheck) return idleClient;
        // Convert idle session to active session
        delete this.idleSessions[cacheKey];
        this.activeSessions[sessionId][cacheKey] = idleClient;
        this.sessionToServers[sessionId].add(cacheKey);

        logger.info(
          `Converted idle session to active for server ${serverUuid}, session ${sessionId}`,
        );

        // Create a new idle session to replace the one we just used (ASYNC - NON-BLOCKING)
        // Do not start a separate proactive refresh while a reactive retry is
        // using its freshly committed (possibly short-lived) credential.
        if (recoveryContext?.allowProactiveRefresh !== false)
          this.createIdleSessionAsync(serverUuid, params, namespaceUuid);

        return idleClient;
      }
    }

    // No idle session available — check per-server cap before spawning
    if (!this.canCreateConnectionForServer(serverUuid)) {
      if (serverRequiresForwardedHeaders(params)) return undefined;
      // At cap: reuse the oldest active connection instead of spawning
      const reusable = this.findOldestActiveConnectionForKey(cacheKey);
      if (reusable) {
        logger.info(
          `Reusing existing connection for server ${serverUuid} (at per-server cap ${this.maxConnectionsPerServer})`,
        );
        this.activeSessions[sessionId][cacheKey] = reusable;
        this.sessionToServers[sessionId].add(cacheKey);
        return reusable;
      }
      logger.warn(
        `Per-server connection limit reached for ${serverUuid}, but no connection exists for the requested OAuth principal`,
      );
      return undefined;
    }

    const generation = this.idleSessionGenerations[cacheKey] ?? 0;
    const newClient = await this.createNewConnection(
      params,
      namespaceUuid,
      prepared,
      recoveryContext,
      deadlineAt,
      legacy,
    );
    if (!newClient) {
      // Creation has another async fence (also used by idle creation). A newer
      // credential can win there after acquisition's own watermark check.
      if (
        prepared.tokenGeneration !== undefined &&
        prepared.tokenGeneration < (this.credentialGenerations[cacheKey] ?? 0)
      ) {
        if (Date.now() >= deadlineAt) throw new OAuthExecutionError("timeout");
        return this.getCredentialAwareSession(
          sessionId,
          serverUuid,
          params,
          namespaceUuid,
          deadlineAt,
          recoveryContext,
          legacy,
          true,
        );
      }
      return undefined;
    }
    if (!this.isConnectionAvailable(newClient)) {
      await newClient.cleanup();
      return undefined;
    }

    if (this.isStaleCredential(cacheKey, newClient)) {
      await newClient.cleanup();
      if (Date.now() >= deadlineAt) throw new OAuthExecutionError("timeout");
      return this.getCredentialAwareSession(
        sessionId,
        serverUuid,
        params,
        namespaceUuid,
        deadlineAt,
        recoveryContext,
        legacy,
        true,
      );
    }

    if (
      this.administrativeInvalidations.has(serverUuid) ||
      (this.idleSessionGenerations[cacheKey] ?? 0) !== generation
    ) {
      try {
        await newClient.cleanup();
      } catch (error) {
        logger.error(
          `Error cleaning up stale connection for server ${params.uuid}:`,
          error,
        );
      }
      return undefined;
    }

    // Re-check after the async gap: a concurrent getSession() call for the same
    // (sessionId, serverUuid) pair may have stored a connection while we were awaiting
    // createNewConnection(). If so, discard ours to avoid leaking the spawned process.
    if (
      this.activeSessions[sessionId]?.[cacheKey] &&
      this.isConnectionAvailable(this.activeSessions[sessionId][cacheKey])
    ) {
      newClient.cleanup().catch((error) => {
        logger.error(
          `Error cleaning up duplicate connection for server ${params.uuid}:`,
          error,
        );
      });
      return this.activeSessions[sessionId][cacheKey];
    }

    this.activeSessions[sessionId][cacheKey] = newClient;
    this.sessionToServers[sessionId].add(cacheKey);

    logger.info(
      `Created new active session for server ${serverUuid}, session ${sessionId}`,
    );

    // Only pre-warm idle pool for servers that don't require forwarded headers.
    // Idle sessions are created without per-client headers, so they can't be
    // reused when per-client header forwarding is configured.
    if (
      !legacy &&
      !serverRequiresForwardedHeaders(params) &&
      recoveryContext?.allowProactiveRefresh !== false
    ) {
      this.createIdleSessionAsync(serverUuid, params, namespaceUuid);
    }

    return newClient;
  }

  /**
   * Create a new connection for a server
   */
  private async createNewConnection(
    params: ServerParameters,
    namespaceUuid?: string,
    preparedCredential?: PreparedCredential,
    recoveryContext?: OperationRecoveryContext,
    deadlineAt = recoveryContext?.deadlineAt ?? Date.now() + 30_000,
    legacy = false,
    onReservation?: (reservation: ConnectionReservation) => void,
  ): Promise<ConnectedClient | undefined> {
    // Check connection limit before attempting to create
    if (!this.canCreateConnection()) {
      logger.warn(
        `Skipping connection for server ${params.name} (${params.uuid}) - connection limit reached`,
      );
      return undefined;
    }

    logger.info(
      `Creating new connection for server ${params.name} (${params.uuid}) with namespace: ${namespaceUuid || "none"}`,
    );
    metamcpLogStore.addLog(
      params.name,
      "info",
      `Creating new connection for namespace ${namespaceUuid || "none"}`,
    );

    const prepared =
      preparedCredential ??
      (params.type === "STDIO"
        ? { params }
        : await credentialManager.prepare({
            params,
            deadlineAt,
            refreshWindowMs: parseOAuthRefreshSafetyWindowMs(),
          }));
    params = prepared.params;
    const cacheKey = connectionKey(params.uuid, params.oauth_user_id);
    if (prepared.tokenGeneration !== undefined && params.oauth_user_id) {
      await this.invalidateCredentialConnections(
        params.uuid,
        params.oauth_user_id,
        prepared.tokenGeneration,
      );
      if (
        prepared.tokenGeneration < (this.credentialGenerations[cacheKey] ?? 0)
      )
        return undefined;
    }

    // Register the reservation before the handshake: terminal invalidation
    // during initialize also fences the transport when it finishes later.
    const reservation: ConnectionReservation & { client?: ConnectedClient } = {
      cancelled: false,
      initialization: {
        deadlineAt,
        invalidateOlder: async (generation) => {
          if (params.oauth_user_id)
            await this.invalidateCredentialConnections(
              params.uuid,
              params.oauth_user_id,
              generation,
            );
        },
      },
    };
    onReservation?.(reservation);
    const unregister =
      params.type !== "STDIO" && prepared.credentialUuid
        ? credentialTransportRegistry.register(
            prepared.credentialUuid,
            crypto.randomUUID(),
            async () => {
              reservation.cancelled = true;
              if (reservation.client) await reservation.client.cleanup();
              else await reservation.close?.();
            },
          )
        : () => {};
    let connectedClient: ConnectedClient | undefined;
    try {
      connectedClient = await connectMetaMcpClient(
        params,
        (exitCode, signal) => {
          logger.info(
            `Crash handler callback called for server ${params.name} (${params.uuid}) with namespace: ${namespaceUuid || "none"}`,
          );

          // Handle process crash - always set up crash handler
          if (namespaceUuid) {
            // If we have a namespace context, use it
            this.handleServerCrash(
              params.uuid,
              namespaceUuid,
              exitCode,
              signal,
            ).catch((error) => {
              logger.error(
                `Error handling server crash for ${params.uuid} in ${namespaceUuid}:`,
                error,
              );
            });
          } else {
            // If no namespace context, still track the crash globally
            this.handleServerCrashWithoutNamespace(
              params.uuid,
              exitCode,
              signal,
            ).catch((error) => {
              logger.error(
                `Error handling server crash for ${params.uuid} (no namespace):`,
                error,
              );
            });
          }
        },
        prepared,
        reservation,
        recoveryContext,
        legacy,
      );
    } catch (error) {
      unregister();
      throw error;
    }
    if (!connectedClient) {
      unregister();
      return undefined;
    }

    this.connectionModes.set(
      connectedClient,
      legacy ? "legacy" : "credential-aware",
    );

    if (params.type === "STDIO") return connectedClient;
    const ownedClient = connectedClient;
    reservation.client = ownedClient;
    this.connectionReservations.set(ownedClient, reservation);
    const cleanup = connectedClient.cleanup.bind(connectedClient);
    let closing: Promise<void> | undefined;
    connectedClient.cleanup = () => {
      if (!closing) {
        reservation.cancelled = true;
        this.detachClient(ownedClient);
        closing = Promise.resolve().then(cleanup).finally(unregister);
      }
      return closing;
    };
    if (reservation.cancelled) {
      await connectedClient.cleanup();
      return undefined;
    }
    return connectedClient;
  }

  private isConnectionAvailable(client: ConnectedClient): boolean {
    return !this.connectionReservations.get(client)?.cancelled;
  }

  private async evictIncompatibleConnections(
    cacheKey: string,
    desiredMode: "legacy" | "credential-aware",
  ): Promise<void> {
    const incompatible = new Set<ConnectedClient>();
    for (const servers of Object.values(this.activeSessions)) {
      const client = servers[cacheKey];
      if (
        client &&
        (this.connectionModes.get(client) ?? "credential-aware") !== desiredMode
      )
        incompatible.add(client);
    }
    const idle = this.idleSessions[cacheKey];
    if (
      idle &&
      (this.connectionModes.get(idle) ?? "credential-aware") !== desiredMode
    )
      incompatible.add(idle);
    for (const client of incompatible) this.detachClient(client);
    await Promise.all(
      [...incompatible].map((client) =>
        Promise.resolve().then(() => client.cleanup()),
      ),
    );
  }

  private async withConnectionKeyMode<T>(
    cacheKey: string,
    mode: "legacy" | "credential-aware",
    task: () => Promise<T>,
  ): Promise<T> {
    let gate: AcquisitionGate | undefined;
    while (!gate) {
      const current = this.acquisitionGates.get(cacheKey);
      if (!current) {
        let release!: () => void;
        const drained = new Promise<void>((resolve) => {
          release = resolve;
        });
        gate = { mode, active: 1, drained, release };
        this.acquisitionGates.set(cacheKey, gate);
      } else if (current.mode === mode) {
        current.active += 1;
        gate = current;
      } else {
        await current.drained;
      }
    }
    try {
      return await task();
    } finally {
      gate.active -= 1;
      if (gate.active === 0) {
        if (this.acquisitionGates.get(cacheKey) === gate)
          this.acquisitionGates.delete(cacheKey);
        gate.release();
      }
    }
  }

  private hasLegacyOwnership(cacheKey: string): boolean {
    if (this.acquisitionGates.get(cacheKey)?.mode === "legacy") return true;
    for (const servers of Object.values(this.activeSessions)) {
      const client = servers[cacheKey];
      if (client && this.connectionModes.get(client) === "legacy") return true;
    }
    const idle = this.idleSessions[cacheKey];
    return !!idle && this.connectionModes.get(idle) === "legacy";
  }

  private async cancelPendingIdleCreation(cacheKey: string): Promise<void> {
    const pending = this.pendingIdleCreations.get(cacheKey);
    if (!pending) return;
    pending.cancelled = true;
    if (pending.reservation) {
      pending.reservation.cancelled = true;
      await pending.reservation.close?.();
    }
    if (pending.started) await pending.done;
  }

  private detachClient(client: ConnectedClient): void {
    for (const [sessionId, servers] of Object.entries(this.activeSessions)) {
      for (const [key, value] of Object.entries(servers)) {
        if (value !== client) continue;
        delete servers[key];
        this.sessionToServers[sessionId]?.delete(key);
      }
    }
    for (const [key, value] of Object.entries(this.idleSessions)) {
      if (value === client) delete this.idleSessions[key];
    }
  }

  /** Remove every owner of a failed transport before an operation reacquires. */
  async discardConnection(client: ConnectedClient): Promise<void> {
    this.detachClient(client);
    await client.cleanup();
  }

  private isStaleCredential(
    cacheKey: string,
    client: ConnectedClient,
  ): boolean {
    const current = this.credentialGenerations[cacheKey];
    return current !== undefined && (client.tokenGeneration ?? -1) < current;
  }

  async invalidateCredentialConnections(
    serverUuid: string,
    oauthUserId: string,
    olderThanGeneration: number,
  ): Promise<void> {
    const key = connectionKey(serverUuid, oauthUserId);
    const generation = Math.max(
      this.credentialGenerations[key] ?? 0,
      olderThanGeneration,
    );
    this.credentialGenerations[key] = generation;
    const stale = new Set<ConnectedClient>();
    for (const servers of Object.values(this.activeSessions)) {
      const client = servers[key];
      if (client && this.isStaleCredential(key, client)) stale.add(client);
    }
    const idle = this.idleSessions[key];
    if (idle && this.isStaleCredential(key, idle)) stale.add(idle);
    for (const client of stale) this.detachClient(client);
    // Detach all owners synchronously, but concurrent acquisitions must also
    // await any already-started close before returning the new generation.
    const previous = this.credentialInvalidations.get(key);
    if (!stale.size) {
      await previous;
      return;
    }
    const closing = Promise.allSettled([
      ...(previous ? [previous] : []),
      ...[...stale].map((client) =>
        Promise.resolve().then(() => client.cleanup()),
      ),
    ]).then(() => {});
    this.credentialInvalidations.set(key, closing);
    try {
      await closing;
    } finally {
      if (this.credentialInvalidations.get(key) === closing)
        this.credentialInvalidations.delete(key);
    }
  }

  /**
   * Create an idle session for a server (blocking version for initial setup)
   */
  private async createIdleSession(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
    leaseHeld = false,
  ): Promise<void> {
    const cacheKey = connectionKey(serverUuid, params.oauth_user_id);
    if (!leaseHeld)
      return this.withConnectionKeyMode(cacheKey, "credential-aware", () =>
        this.createIdleSession(serverUuid, params, namespaceUuid, true),
      );
    // Don't create if we already have an idle session or are already creating one.
    // Both checks are synchronous (before any await) so they act as a pre-await
    // mutex, matching the pattern used by createIdleSessionAsync.
    if (
      this.idleSessions[cacheKey] ||
      this.creatingIdleSessions.has(cacheKey)
    ) {
      return;
    }

    // Don't create if at per-server cap
    if (!this.canCreateConnectionForServer(serverUuid)) {
      return;
    }

    this.creatingIdleSessions.add(cacheKey);
    const generation = this.idleSessionGenerations[cacheKey] ?? 0;

    try {
      const newClient = await this.createNewConnection(params, namespaceUuid);
      if (newClient) {
        const currentGeneration = this.idleSessionGenerations[cacheKey] ?? 0;
        if (
          !this.idleSessions[cacheKey] &&
          currentGeneration === generation &&
          this.isConnectionAvailable(newClient) &&
          !this.isStaleCredential(cacheKey, newClient)
        ) {
          this.idleSessions[cacheKey] = newClient;
          logger.info(`Created idle session for server ${serverUuid}`);
          metamcpLogStore.addLog(
            params.name,
            "info",
            `Created idle session for server ${serverUuid}`,
          );
        } else {
          // Either a concurrent call already stored an idle session, or
          // invalidateIdleSession() bumped the generation while we were awaiting,
          // meaning our result is stale. Discard it.
          newClient.cleanup().catch((error) => {
            logger.error(
              `Error cleaning up duplicate idle session for ${serverUuid}:`,
              error,
            );
          });
        }
      }
    } finally {
      // Only release the guard if we're still the current creation for this
      // server. If the generation was bumped while we were awaiting (e.g. by
      // invalidateIdleSession), the guard now belongs to the newer creation
      // and must not be removed here.
      if ((this.idleSessionGenerations[cacheKey] ?? 0) === generation) {
        this.creatingIdleSessions.delete(cacheKey);
      }
    }
  }

  /**
   * Create an idle session for a server asynchronously (non-blocking)
   */
  private createIdleSessionAsync(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): void {
    const cacheKey = connectionKey(serverUuid, params.oauth_user_id);
    if (this.hasLegacyOwnership(cacheKey)) return;
    // Don't create if we already have an idle session or are already creating one
    if (
      this.idleSessions[cacheKey] ||
      this.creatingIdleSessions.has(cacheKey)
    ) {
      return;
    }

    // Check per-server cap before spawning a background idle
    if (!this.canCreateConnectionForServer(serverUuid)) {
      return;
    }

    // Mark that we're creating an idle session for this server
    this.creatingIdleSessions.add(cacheKey);
    const generation = this.idleSessionGenerations[cacheKey] ?? 0;
    const pending = {
      cancelled: false,
      started: false,
      done: Promise.resolve(),
    } as PendingIdleCreation;

    // Create the session in the background (fire and forget)
    const done = this.withConnectionKeyMode(
      cacheKey,
      "credential-aware",
      async () => {
        pending.started = true;
        if (pending.cancelled) return undefined;
        return this.createNewConnection(
          params,
          namespaceUuid,
          undefined,
          undefined,
          undefined,
          false,
          (reservation) => {
            pending.reservation = reservation;
            if (pending.cancelled) reservation.cancelled = true;
          },
        );
      },
    )
      .then((newClient) => {
        const currentGeneration = this.idleSessionGenerations[cacheKey] ?? 0;
        if (
          newClient &&
          !pending.cancelled &&
          !this.idleSessions[cacheKey] &&
          currentGeneration === generation &&
          this.isConnectionAvailable(newClient) &&
          !this.isStaleCredential(cacheKey, newClient)
        ) {
          this.idleSessions[cacheKey] = newClient;
          logger.info(
            `Created background idle session for server [${params.name}] ${serverUuid}`,
          );
          metamcpLogStore.addLog(
            params.name,
            "info",
            `Created background idle session for server ${serverUuid}`,
          );
          if (namespaceUuid) {
            this.setBackgroundIdleSessionsByNamespace(
              namespaceUuid,
              new Map().set("status", "created"),
            );
          }
        } else if (newClient) {
          // Either we already have an idle session, or invalidateIdleSession()
          // bumped the generation while we were awaiting (stale result). Discard it.
          newClient.cleanup().catch((error) => {
            logger.error(
              `Error cleaning up extra idle session for ${serverUuid}:`,
              error,
            );
          });
        }
      })
      .catch((error) => {
        logger.error(
          `Error creating background idle session for ${serverUuid}:`,
          error,
        );
      })
      .finally(() => {
        // Only release the guard if we're still the current creation for this
        // server. If the generation was bumped while we were awaiting (e.g. by
        // invalidateIdleSession), the guard now belongs to the newer creation
        // and must not be removed here.
        if ((this.idleSessionGenerations[cacheKey] ?? 0) === generation) {
          this.creatingIdleSessions.delete(cacheKey);
        }
        if (this.pendingIdleCreations.get(cacheKey) === pending)
          this.pendingIdleCreations.delete(cacheKey);
      });
    pending.done = done;
    this.pendingIdleCreations.set(cacheKey, pending);
  }

  /**
   * Ensure idle sessions exist for all servers
   */
  async ensureIdleSessions(
    serverParams: Record<string, ServerParameters>,
    namespaceUuid?: string,
  ): Promise<void> {
    if (parseOAuthExecutorMode() === "off") return;
    const promises = Object.entries(serverParams).map(
      async ([uuid, params]) => {
        const cacheKey = connectionKey(uuid, params.oauth_user_id);
        if (!this.idleSessions[cacheKey]) {
          await this.createIdleSession(uuid, params, namespaceUuid);
        }
      },
    );

    await Promise.allSettled(promises);
  }

  /**
   * Cleanup a session by sessionId.
   * Recycles healthy connections back to the idle pool instead of destroying them.
   */
  async cleanupSession(sessionId: string): Promise<void> {
    const operation = this.cleanupSessionQueue
      .catch(() => undefined)
      .then(() => this.cleanupSessionExclusive(sessionId));
    this.cleanupSessionQueue = operation.catch(() => undefined);
    return operation;
  }

  private async cleanupSessionExclusive(sessionId: string): Promise<void> {
    const activeSession = this.activeSessions[sessionId];
    if (!activeSession) {
      return;
    }

    let recycled = 0;
    let destroyed = 0;

    // Try to recycle each connection back to idle pool
    for (const [cacheKey, client] of Object.entries(activeSession)) {
      if (!this.isConnectionAvailable(client)) {
        await client.cleanup();
        continue;
      }
      const serverUuid = serverUuidFromConnectionKey(cacheKey);
      // A connection at the cap may be shared by several sessions. Another
      // session still using it owns its lifecycle until the final reference.
      if (
        Object.entries(this.activeSessions).some(
          ([otherSessionId, servers]) =>
            otherSessionId !== sessionId &&
            Object.values(servers).includes(client),
        )
      ) {
        continue;
      }
      if (this.idleSessions[cacheKey] === client) continue;
      if (!this.idleSessions[cacheKey]) {
        // No idle session for this server — recycle the connection
        this.idleSessions[cacheKey] = client;
        recycled++;
        logger.info(
          `Recycled active connection for server ${serverUuid} to idle pool (session ${sessionId})`,
        );
      } else {
        // Already have an idle session — destroy the extra
        try {
          await client.cleanup();
        } catch (error) {
          logger.error(
            `Error cleaning up extra connection for server ${serverUuid}:`,
            error,
          );
        }
        destroyed++;
      }
    }

    // Remove from active sessions
    delete this.activeSessions[sessionId];

    // Clean up session timestamp
    delete this.sessionTimestamps[sessionId];

    // Clean up session to servers mapping
    delete this.sessionToServers[sessionId];

    logger.info(
      `Cleaned up session ${sessionId} (recycled: ${recycled}, destroyed: ${destroyed})`,
    );
  }

  /**
   * Cleanup all sessions
   */
  async cleanupAll(): Promise<void> {
    // Cleanup all active sessions
    const activeSessionIds = Object.keys(this.activeSessions);
    for (const sessionId of activeSessionIds) {
      await this.cleanupSession(sessionId);
    }

    // Cleanup all idle sessions
    await Promise.allSettled(
      Object.entries(this.idleSessions).map(async ([_uuid, client]) => {
        await client.cleanup();
      }),
    );

    // Clear all state
    this.idleSessions = {};
    this.activeSessions = {};
    this.sessionToServers = {};
    this.sessionTimestamps = {};
    this.serverParamsCache = {};

    // Bump all known generations (never reset to {}) so any in-flight idle
    // creation that started before cleanupAll() resolves with a stale value
    // and discards itself. Cover both tracked entries and UUIDs that are only
    // in creatingIdleSessions (which default to 0 and have no map entry yet).
    for (const uuid of new Set([
      ...Object.keys(this.idleSessionGenerations),
      ...this.creatingIdleSessions,
    ])) {
      this.idleSessionGenerations[uuid] =
        (this.idleSessionGenerations[uuid] ?? 0) + 1;
    }
    this.creatingIdleSessions.clear();

    // Clear cleanup timer
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }

    // Clear health check timer
    if (this.healthCheckTimer) {
      clearInterval(this.healthCheckTimer);
      this.healthCheckTimer = null;
    }

    logger.info("Cleaned up all MCP server pool sessions");
  }

  /**
   * Get pool status for monitoring
   */
  getPoolStatus(): McpServerPoolStatus {
    const idle = Object.keys(this.idleSessions).length;
    const active = Object.keys(this.activeSessions).reduce(
      (total, sessionId) =>
        total + Object.keys(this.activeSessions[sessionId]).length,
      0,
    );

    // Calculate per-server breakdown
    const perServerCounts: Record<string, number> = {};
    const cachedServerUuids = new Set(
      Object.keys(this.serverParamsCache).map(serverUuidFromConnectionKey),
    );
    for (const serverUuid of cachedServerUuids) {
      perServerCounts[serverUuid] = this.countConnectionsForServer(serverUuid);
    }

    return {
      idle,
      active,
      activeSessionIds: Object.keys(this.activeSessions),
      idleServerUuids: [
        ...new Set(
          Object.keys(this.idleSessions).map(serverUuidFromConnectionKey),
        ),
      ],
      perServerCounts,
      maxConnectionsPerServer: this.maxConnectionsPerServer,
    };
  }

  /**
   * Get total connection count (idle + active + pending)
   */
  private getTotalConnectionCount(): number {
    const clients = new Set<ConnectedClient>(Object.values(this.idleSessions));
    for (const servers of Object.values(this.activeSessions)) {
      for (const client of Object.values(servers)) clients.add(client);
    }
    return clients.size + this.creatingIdleSessions.size;
  }

  /**
   * Check if we can create a new connection (respects maxTotalConnections limit)
   */
  private canCreateConnection(): boolean {
    const total = this.getTotalConnectionCount();
    if (total >= this.maxTotalConnections) {
      logger.warn(
        `Connection limit reached: ${total}/${this.maxTotalConnections}. Refusing to create new connection.`,
      );
      return false;
    }
    return true;
  }

  /**
   * Get active session connections for a specific session (for debugging/monitoring)
   */
  getSessionConnections(
    sessionId: string,
  ): Record<string, ConnectedClient> | undefined {
    return this.activeSessions[sessionId];
  }

  /**
   * Get all active session IDs (for debugging/monitoring)
   */
  getActiveSessionIds(): string[] {
    return Object.keys(this.activeSessions);
  }

  /**
   * Get background idle sessions by namespace
   */
  getBackgroundIdleSessionsByNamespace(): Map<string, Map<string, unknown>> {
    return this.backgroundIdleSessionsByNamespace;
  }

  /**
   * Set background idle sessions by namespace
   */
  setBackgroundIdleSessionsByNamespace(
    namespaceUuid: string,
    options: Map<string, unknown>,
  ): void {
    this.backgroundIdleSessionsByNamespace.set(namespaceUuid, options);
  }

  /**
   * Drop the pooled backend connection(s) for a given serverUuid.
   *
   * Used when a backend MCP server reports our Mcp-Session-Id is unknown
   * or our transport is dead (e.g. after the backend container restarts and
   * loses its in-memory session registry, or a Watchtower swap kills the
   * socket). No replacement is created here; the next `getSession` call
   * establishes a fresh connection (and therefore a fresh backend session)
   * on demand.
   *
   * The invalidation CASCADES across every session's slot for the affected
   * serverUuid, not just the triggering session's slot, plus the idle slot.
   * When a backend container restarts, EVERY cached ConnectedClient for that
   * serverUuid is dead — stale clients left in sibling sessions' slots for
   * the same backend would defeat a single-slot invalidation: a later
   * `getSession` for one of those siblings would hand back a dead client and
   * the retry would fail with the same envelope that triggered recovery. So
   * we drop them all.
   */
  async invalidateServerConnection(
    sessionId: string,
    serverUuid: string,
    oauthUserId?: string,
  ): Promise<void> {
    const matchesConnection = (cacheKey: string) =>
      oauthUserId === undefined
        ? connectionKeyBelongsToServer(cacheKey, serverUuid)
        : cacheKey === connectionKey(serverUuid, oauthUserId);
    // Collect every doomed ConnectedClient across all active sessions plus
    // the idle slot, dropping the map entries as we go.
    const cleanupPromises: Promise<void>[] = [];
    const doomedClients = new Set<ConnectedClient>();

    for (const [sid, sessionServers] of Object.entries(this.activeSessions)) {
      for (const [cacheKey, cachedClient] of Object.entries(sessionServers)) {
        if (!matchesConnection(cacheKey)) {
          continue;
        }
        // Each cleanup is wrapped so one failure can't strand the rest — we
        // WANT every stale slot dropped from the map regardless.
        if (!doomedClients.has(cachedClient)) {
          doomedClients.add(cachedClient);
          cleanupPromises.push(
            (async () => {
              try {
                await cachedClient.cleanup();
              } catch (error) {
                logger.error(
                  `Error cleaning up invalidated active session ${sid}/${serverUuid}:`,
                  error,
                );
              }
            })(),
          );
        }
        delete sessionServers[cacheKey];
        this.sessionToServers[sid]?.delete(cacheKey);
      }
    }

    for (const [cacheKey, idleClient] of Object.entries(this.idleSessions)) {
      if (!matchesConnection(cacheKey)) {
        continue;
      }
      if (!doomedClients.has(idleClient)) {
        doomedClients.add(idleClient);
        cleanupPromises.push(
          (async () => {
            try {
              await idleClient.cleanup();
            } catch (error) {
              logger.error(
                `Error cleaning up invalidated idle session for ${serverUuid}:`,
                error,
              );
            }
          })(),
        );
      }
      delete this.idleSessions[cacheKey];
    }

    // Drop the in-flight idle-creation guard so the recovery's getSession
    // call isn't blocked from spawning a fresh connection.
    for (const cacheKey of this.getKnownConnectionKeysForServer(serverUuid)) {
      if (!matchesConnection(cacheKey)) continue;
      this.idleSessionGenerations[cacheKey] =
        (this.idleSessionGenerations[cacheKey] ?? 0) + 1;
      this.creatingIdleSessions.delete(cacheKey);
    }

    await Promise.all(cleanupPromises);

    if (cleanupPromises.length > 0) {
      logger.warn(
        `Invalidated ${cleanupPromises.length} pooled backend connection(s) for server ${serverUuid} ` +
          `(triggered by session ${sessionId}; scope: ${oauthUserId === undefined ? "all principals" : "one OAuth principal"})`,
      );
    } else {
      logger.warn(
        `Invalidated pooled backend connection for server ${serverUuid} (session ${sessionId}) — no clients were cached`,
      );
    }
  }

  /**
   * Invalidate and refresh idle session for a specific server
   * This should be called when a server's parameters (command, args, etc.) change
   */
  async invalidateIdleSession(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    const previous =
      this.administrativeInvalidations.get(serverUuid) ?? Promise.resolve();
    const operation = previous
      .catch(() => undefined)
      .then(async () => {
        logger.info(`Invalidating idle session for server ${serverUuid}`);
        // Everything through the end of this block is synchronous. Detach all
        // old active/idle/cache/pending state before any cleanup can yield and
        // let a concurrent getSession observe the old generation.
        const existingKeys = this.getKnownConnectionKeysForServer(serverUuid);
        const clientsToCleanup = new Set<ConnectedClient>();

        for (const [sessionId, sessionServers] of Object.entries(
          this.activeSessions,
        )) {
          for (const [existingKey, client] of Object.entries(sessionServers)) {
            if (!connectionKeyBelongsToServer(existingKey, serverUuid)) {
              continue;
            }
            clientsToCleanup.add(client);
            delete sessionServers[existingKey];
            this.sessionToServers[sessionId]?.delete(existingKey);
          }
        }

        for (const [existingKey, client] of Object.entries(this.idleSessions)) {
          if (!connectionKeyBelongsToServer(existingKey, serverUuid)) {
            continue;
          }
          clientsToCleanup.add(client);
          delete this.idleSessions[existingKey];
        }

        for (const existingKey of existingKeys) {
          delete this.serverParamsCache[existingKey];
          this.idleSessionGenerations[existingKey] =
            (this.idleSessionGenerations[existingKey] ?? 0) + 1;
          this.creatingIdleSessions.delete(existingKey);
        }

        await Promise.all(
          [...clientsToCleanup].map(async (client) => {
            try {
              await client.cleanup();
            } catch (error) {
              logger.error(
                `Error cleaning up connection during administrative update for ${serverUuid}:`,
                error,
              );
            }
          }),
        );

        const cacheKey = connectionKey(serverUuid, params.oauth_user_id);
        this.serverParamsCache[cacheKey] = params;
        if (parseOAuthExecutorMode() !== "off")
          await this.createIdleSession(serverUuid, params, namespaceUuid);
      });
    this.administrativeInvalidations.set(serverUuid, operation);

    try {
      await operation;
    } finally {
      if (this.administrativeInvalidations.get(serverUuid) === operation) {
        this.administrativeInvalidations.delete(serverUuid);
      }
    }
  }

  /**
   * Invalidate and refresh idle sessions for multiple servers
   */
  async invalidateIdleSessions(
    serverParams: Record<string, ServerParameters>,
    namespaceUuid?: string,
  ): Promise<void> {
    const promises = Object.entries(serverParams).map(([serverUuid, params]) =>
      this.invalidateIdleSession(serverUuid, params, namespaceUuid),
    );

    await Promise.allSettled(promises);
  }

  /**
   * Clean up idle session for a specific server without creating a new one
   * This should be called when a server is being deleted
   */
  async cleanupIdleSession(serverUuid: string): Promise<void> {
    logger.info(`Cleaning up idle session for server ${serverUuid}`);

    for (const cacheKey of this.getKnownConnectionKeysForServer(serverUuid)) {
      const existingIdleSession = this.idleSessions[cacheKey];
      if (existingIdleSession) {
        try {
          await existingIdleSession.cleanup();
          logger.info(`Cleaned up idle session for server ${serverUuid}`);
        } catch (error) {
          logger.error(
            `Error cleaning up idle session for server ${serverUuid}:`,
            error,
          );
        }
        delete this.idleSessions[cacheKey];
      }

      // Bump rather than delete the generation entry. Deleting would reset the
      // effective value to 0 and could let an in-flight creation repopulate it.
      this.idleSessionGenerations[cacheKey] =
        (this.idleSessionGenerations[cacheKey] ?? 0) + 1;
      this.creatingIdleSessions.delete(cacheKey);

      delete this.serverParamsCache[cacheKey];
    }
  }

  /**
   * Ensure idle session exists for a newly created server
   * This should be called when a new server is created
   */
  async ensureIdleSessionForNewServer(
    serverUuid: string,
    params: ServerParameters,
    namespaceUuid?: string,
  ): Promise<void> {
    logger.info(`Ensuring idle session exists for new server ${serverUuid}`);

    const cacheKey = connectionKey(serverUuid, params.oauth_user_id);

    // Update server params cache
    this.serverParamsCache[cacheKey] = params;
    if (parseOAuthExecutorMode() === "off") return;

    // Only create if we don't already have one
    if (
      !this.idleSessions[cacheKey] &&
      !this.creatingIdleSessions.has(cacheKey)
    ) {
      await this.createIdleSession(serverUuid, params, namespaceUuid);
    }
  }

  /**
   * Handle server process crash
   */
  async handleServerCrash(
    serverUuid: string,
    namespaceUuid: string,
    exitCode: number | null,
    signal: string | null,
  ): Promise<void> {
    logger.warn(
      `Handling server crash for ${serverUuid} in namespace ${namespaceUuid}`,
    );

    // Record the crash in the error tracker
    await serverErrorTracker.recordServerCrash(serverUuid, exitCode, signal);

    // Clean up any existing sessions for this server
    await this.cleanupServerSessions(serverUuid);
  }

  /**
   * Handle server process crash without namespace context
   * This is used when servers are created without a specific namespace
   */
  async handleServerCrashWithoutNamespace(
    serverUuid: string,
    exitCode: number | null,
    signal: string | null,
  ): Promise<void> {
    logger.warn(
      `Handling server crash for ${serverUuid} (no namespace context)`,
    );

    // Record the crash in the error tracker
    logger.info(`Recording crash for server ${serverUuid}`);
    await serverErrorTracker.recordServerCrash(serverUuid, exitCode, signal);

    // Clean up any existing sessions for this server
    await this.cleanupServerSessions(serverUuid);
  }

  /**
   * Clean up all sessions for a specific server
   */
  async cleanupServerSessions(serverUuid: string): Promise<void> {
    // Bump generation and release the guard FIRST — before any await — so that
    // an in-flight idle creation that resolves during the cleanup loop below
    // (e.g. while we await an active-session cleanup) sees a stale generation
    // and discards its result instead of storing it into the now-empty slot.
    for (const cacheKey of this.getKnownConnectionKeysForServer(serverUuid)) {
      this.idleSessionGenerations[cacheKey] =
        (this.idleSessionGenerations[cacheKey] ?? 0) + 1;
      this.creatingIdleSessions.delete(cacheKey);

      const idleSession = this.idleSessions[cacheKey];
      if (idleSession) {
        try {
          await idleSession.cleanup();
          logger.info(
            `Cleaned up idle session for crashed server ${serverUuid}`,
          );
        } catch (error) {
          logger.error(
            `Error cleaning up idle session for crashed server ${serverUuid}:`,
            error,
          );
        }
        delete this.idleSessions[cacheKey];
      }
    }

    // Clean up active sessions that use this server
    for (const [sessionId, sessionServers] of Object.entries(
      this.activeSessions,
    )) {
      for (const [cacheKey, client] of Object.entries(sessionServers)) {
        if (!connectionKeyBelongsToServer(cacheKey, serverUuid)) {
          continue;
        }
        try {
          await client.cleanup();
          logger.info(
            `Cleaned up active session ${sessionId} for crashed server ${serverUuid}`,
          );
        } catch (error) {
          logger.error(
            `Error cleaning up active session ${sessionId} for crashed server ${serverUuid}:`,
            error,
          );
        }
        delete sessionServers[cacheKey];
        this.sessionToServers[sessionId]?.delete(cacheKey);
      }
    }
  }

  /**
   * Check if a server is in error state
   */
  async isServerInErrorState(serverUuid: string): Promise<boolean> {
    return await serverErrorTracker.isServerInErrorState(serverUuid);
  }

  /**
   * Reset error state for a server (e.g., after manual recovery)
   */
  async resetServerErrorState(serverUuid: string): Promise<void> {
    // Reset crash attempts and error status
    await serverErrorTracker.resetServerErrorState(serverUuid);

    logger.info(`Reset error state for server ${serverUuid}`);
  }

  /**
   * Start the automatic cleanup timer for expired sessions
   */
  private startCleanupTimer(): void {
    // Check for expired sessions every 5 minutes
    this.cleanupTimer = setInterval(
      async () => {
        await this.cleanupExpiredSessions();
      },
      5 * 60 * 1000,
    ); // 5 minutes
  }

  /**
   * Clean up expired sessions based on session lifetime setting
   */
  private async cleanupExpiredSessions(): Promise<void> {
    try {
      const sessionLifetime = await configService.getSessionLifetime();

      // If session lifetime is null, sessions are infinite - skip cleanup
      if (sessionLifetime === null) {
        return;
      }

      const now = Date.now();
      const expiredSessionIds: string[] = [];

      // Find expired sessions
      for (const [sessionId, timestamp] of Object.entries(
        this.sessionTimestamps,
      )) {
        if (now - timestamp > sessionLifetime) {
          expiredSessionIds.push(sessionId);
        }
      }

      // Clean up expired sessions
      if (expiredSessionIds.length > 0) {
        logger.info(
          `Cleaning up ${expiredSessionIds.length} expired MCP server pool sessions: ${expiredSessionIds.join(", ")}`,
        );

        for (const sessionId of expiredSessionIds) {
          await this.cleanupSession(sessionId);
        }
      }
    } catch (error) {
      logger.error("Error during automatic session cleanup:", error);
    }
  }

  /**
   * Start the health check timer for idle sessions
   */
  private startHealthCheckTimer(): void {
    // Check idle session health every 60 seconds
    this.healthCheckTimer = setInterval(async () => {
      await this.checkIdleSessionHealth();
    }, 60 * 1000); // 60 seconds
  }

  /**
   * Check health of idle sessions by pinging them.
   * Dead sessions are cleaned up and recreated.
   * Servers in ERROR state whose crash counters have been reset are retried.
   */
  private async checkIdleSessionHealth(): Promise<void> {
    const cacheKeys = Object.keys(this.idleSessions);
    for (const cacheKey of cacheKeys) {
      const serverUuid = serverUuidFromConnectionKey(cacheKey);
      const client = this.idleSessions[cacheKey];
      if (!client) continue;
      const params = this.serverParamsCache[cacheKey];
      if (!params) continue;
      const sessionId = `health:${crypto.randomUUID()}`;
      const deadlineAt = Date.now() + 5000;
      let pingedClient: ConnectedClient | undefined;

      try {
        await executeMcpOperation(
          {
            operation: "ping",
            sessionId,
            serverUuid,
            params,
            deadlineAt,
            retryOnTransportLoss: true,
            attempt: (connected) => {
              pingedClient = connected;
              const { client } = connected;
              return client.ping({
                timeout: Math.max(1, deadlineAt - Date.now()),
              });
            },
          },
          { pool: this, healthCheck: true },
        );
      } catch {
        logger.warn(
          `Idle session health check failed for server ${serverUuid}, recreating...`,
        );

        // Acquisition may have selected a different client while awaiting
        // preparation. Only the client whose ping actually failed is ours to discard.
        try {
          if (pingedClient) await this.discardConnection(pingedClient);
        } catch {
          // Already dead, ignore cleanup errors
        }

        // Reset error state so we can retry
        await serverErrorTracker.resetServerErrorState(serverUuid);

        // Recreate if we have cached params
        const params = this.serverParamsCache[cacheKey];
        if (params) {
          this.createIdleSessionAsync(serverUuid, params);
        }
      } finally {
        // Recovery can create an active replacement; return it to idle ownership.
        await this.cleanupSession(sessionId);
      }
    }

    // Also check for servers in ERROR state that have cached params but no idle session.
    // If they were reset (e.g., on startup), we should try to recreate them.
    for (const [cacheKey, params] of Object.entries(this.serverParamsCache)) {
      const serverUuid = serverUuidFromConnectionKey(cacheKey);
      if (
        !this.idleSessions[cacheKey] &&
        !this.creatingIdleSessions.has(cacheKey)
      ) {
        this.createIdleSessionAsync(serverUuid, params);
      }
    }
  }

  /**
   * Get session age in milliseconds
   */
  getSessionAge(sessionId: string): number | undefined {
    const timestamp = this.sessionTimestamps[sessionId];
    return timestamp ? Date.now() - timestamp : undefined;
  }

  /**
   * Check if a session is expired
   */
  async isSessionExpired(sessionId: string): Promise<boolean> {
    const age = this.getSessionAge(sessionId);
    if (age === undefined) return false;

    const sessionLifetime = await configService.getSessionLifetime();
    if (sessionLifetime === null) return false; // infinite sessions
    return age > sessionLifetime;
  }
}

// Create a singleton instance
export const mcpServerPool = McpServerPool.getInstance();
