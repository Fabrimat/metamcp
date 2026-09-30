import { drizzle } from "drizzle-orm/node-postgres";
import type { Pool, PoolClient } from "pg";

import { pool } from "../../db";
import {
  type OAuthCredentialKey,
  type OAuthCredentialSnapshot,
  type OAuthDbExecutor,
  type OAuthSessionsRepository,
  oauthSessionsRepository,
} from "../../db/repositories/oauth-sessions.repo";
import {
  CredentialTransportRegistry,
  credentialTransportRegistry,
} from "./credential-transport-registry";
import { OAuthExecutionError } from "./oauth-errors";
import {
  type OAuthAuthorizationServerMetadata,
  type OAuthTokens,
  refreshAccessToken,
  resolveTokenEndpointAuthMethod,
  withExpiresAt,
} from "./token-exchange";

export interface RefreshCredentialInput {
  key: OAuthCredentialKey;
  expectedGeneration?: number;
  deadlineAt: number;
  reason: "proactive" | "unauthorized" | "manual";
}
export interface RefreshedCredentialResult {
  kind: "refreshed";
  credential: OAuthCredentialSnapshot;
}
export interface AlreadyCurrentCredentialResult {
  kind: "already_current";
  credential: OAuthCredentialSnapshot;
}
export interface TerminalCredentialResult {
  kind: "terminal";
  credential: OAuthCredentialSnapshot;
  error: OAuthExecutionError;
}
export interface TemporaryCredentialFailureResult {
  kind: "temporary_failure";
  error: OAuthExecutionError;
}
export type RefreshCredentialResult =
  | RefreshedCredentialResult
  | AlreadyCurrentCredentialResult
  | { kind: "not_oauth" }
  | TerminalCredentialResult
  | TemporaryCredentialFailureResult;
export type TerminalAuthorizationReason =
  | "invalid_grant"
  | "revoked"
  | "missing_client_auth"
  | "second_unauthorized";
export interface TerminalAuthorizationInput {
  key: OAuthCredentialKey;
  observedGeneration: number;
  deadlineAt: number;
  reason: TerminalAuthorizationReason;
}
export type TerminalAuthorizationResult =
  | TerminalCredentialResult
  | AlreadyCurrentCredentialResult
  | TemporaryCredentialFailureResult;

export interface RefreshTokenContext {
  tokenEndpoint: string;
  discovered?: OAuthAuthorizationServerMetadata | null;
  resource?: string | URL;
}
type Repository = Pick<
  OAuthSessionsRepository,
  | "findCredential"
  | "compareAndSetRefreshedTokens"
  | "compareAndSetTerminalAuthorization"
>;
export interface OAuthRefreshCoordinatorOptions {
  pool?: Pick<Pool, "connect">;
  repository?: Repository;
  transportRegistry?: CredentialTransportRegistry;
  fetchImpl?: typeof fetch;
  /** Resolve from this canonical snapshot; must not persist tokens or state. */
  resolveTokenContext: (
    credential: OAuthCredentialSnapshot,
    deadlineAt: number,
  ) => Promise<RefreshTokenContext>;
  /** Fault-injection seam: a thrown error simulates loss before persistence. */
  afterProviderResponse?: () => void;
}

const failure = (
  code: "timeout" | "temporary_upstream_failure" | "protocol_error",
): TemporaryCredentialFailureResult => ({
  kind: "temporary_failure",
  error: new OAuthExecutionError(code),
});
const terminal = (
  credential: OAuthCredentialSnapshot,
): TerminalCredentialResult => ({
  kind: "terminal",
  credential,
  error: new OAuthExecutionError("reauthorization_required"),
});
const isTerminal = (credential: OAuthCredentialSnapshot) =>
  credential.authorization_state === "REAUTHORIZATION_REQUIRED" ||
  credential.authorization_state === "REVOKED";

/** A deadline never transfers ownership. The dedicated connection owns the lock
 * through provider rotation and commit; generation CAS fences other writers. */
export class OAuthRefreshCoordinator {
  private readonly pool: Pick<Pool, "connect">;
  private readonly repository: Repository;
  private readonly transportRegistry: CredentialTransportRegistry;
  private readonly poisonedClients = new WeakSet<PoolClient>();

  constructor(private readonly options: OAuthRefreshCoordinatorOptions) {
    this.pool = options.pool ?? pool;
    this.repository = options.repository ?? oauthSessionsRepository;
    this.transportRegistry =
      options.transportRegistry ?? credentialTransportRegistry;
  }

  async refresh(
    input: RefreshCredentialInput,
  ): Promise<RefreshCredentialResult> {
    return this.withCredentialLock(
      input.key,
      input.deadlineAt,
      async (credential, executor, client) => {
        if (isTerminal(credential)) return terminal(credential);
        if (
          input.expectedGeneration !== undefined &&
          credential.token_generation > input.expectedGeneration
        ) {
          return { kind: "already_current", credential };
        }
        if (
          input.expectedGeneration !== undefined &&
          credential.token_generation < input.expectedGeneration
        )
          return failure("protocol_error");
        if (credential.authorization_state !== "AUTHORIZED")
          return failure("protocol_error");
        const terminalInput = {
          key: input.key,
          observedGeneration: credential.token_generation,
          deadlineAt: input.deadlineAt,
          reason: "missing_client_auth" as const,
        };
        if (!credential.tokens?.refresh_token)
          return this.persistAndInvalidateTerminal(
            terminalInput,
            credential,
            executor,
            client,
          );

        let tokens: OAuthTokens;
        try {
          const context = await this.options.resolveTokenContext(
            credential,
            input.deadlineAt,
          );
          if (this.poisonedClients.has(client))
            return failure("temporary_upstream_failure");
          if (Date.now() >= input.deadlineAt) return failure("timeout");
          const clientInformation = credential.client_information;
          const clientId = clientInformation?.client_id;
          const clientSecret = clientInformation?.client_secret;
          if (!clientId) throw new OAuthExecutionError("invalid_configuration");
          const authMethod = resolveTokenEndpointAuthMethod({
            clientInformation,
            discovered: context.discovered ?? null,
            hasSecret: Boolean(clientSecret),
          });
          tokens = await this.postWithinDeadline({
            ...context,
            clientId,
            clientSecret,
            authMethod,
            refreshToken: credential.tokens.refresh_token,
            scope: credential.tokens.scope,
            deadlineAt: input.deadlineAt,
          });
        } catch (error) {
          if (this.poisonedClients.has(client))
            return failure("temporary_upstream_failure");
          if (error instanceof OAuthExecutionError) {
            if (
              (error.failureCode === "reauthorization_required" &&
                error.diagnostic.oauthCode === "invalid_grant") ||
              error.failureCode === "invalid_configuration"
            ) {
              return this.persistAndInvalidateTerminal(
                {
                  ...terminalInput,
                  reason:
                    error.diagnostic.oauthCode === "invalid_grant"
                      ? "invalid_grant"
                      : "missing_client_auth",
                },
                credential,
                executor,
                client,
              );
            }
            return { kind: "temporary_failure", error };
          }
          return failure("temporary_upstream_failure");
        }
        if (this.poisonedClients.has(client))
          return failure("temporary_upstream_failure");
        this.options.afterProviderResponse?.();
        return this.transaction(client, async () => {
          const updated = await this.repository.compareAndSetRefreshedTokens(
            {
              credentialUuid: credential.uuid,
              observedGeneration: credential.token_generation,
              tokens: withExpiresAt(tokens),
            },
            executor,
          );
          return updated
            ? { kind: "refreshed", credential: updated }
            : this.afterLostCas(input.key, credential, executor);
        });
      },
    );
  }

  async markTerminal(
    input: TerminalAuthorizationInput,
  ): Promise<TerminalAuthorizationResult> {
    const result = await this.withCredentialLock(
      input.key,
      input.deadlineAt,
      async (credential, executor, client) => {
        // A newer authorization must survive a terminal report from an old call.
        if (credential.token_generation > input.observedGeneration)
          return { kind: "already_current", credential };
        if (credential.token_generation !== input.observedGeneration)
          return failure("protocol_error");
        if (isTerminal(credential)) {
          if (
            input.reason !== "revoked" ||
            credential.authorization_state === "REVOKED"
          )
            return terminal(credential);
        }
        return this.persistAndInvalidateTerminal(
          input,
          credential,
          executor,
          client,
        );
      },
    );
    return result.kind === "not_oauth" || result.kind === "refreshed"
      ? failure("protocol_error")
      : result;
  }

  private async persistAndInvalidateTerminal(
    input: TerminalAuthorizationInput,
    observed: OAuthCredentialSnapshot,
    executor: OAuthDbExecutor,
    client: PoolClient,
  ): Promise<TerminalAuthorizationResult> {
    const result = await this.transaction<TerminalAuthorizationResult>(
      client,
      async () => {
        const credential =
          await this.repository.compareAndSetTerminalAuthorization(
            {
              credentialUuid: observed.uuid,
              observedGeneration: input.observedGeneration,
              state:
                input.reason === "revoked"
                  ? "REVOKED"
                  : "REAUTHORIZATION_REQUIRED",
            },
            executor,
          );
        return credential
          ? terminal(credential)
          : this.afterLostCas(input.key, observed, executor);
      },
    );
    // Persistence must commit before transports close. Stale CAS never reaches
    // invalidation, even when the newly observed row is itself terminal.
    if (result.kind === "terminal")
      await this.transportRegistry.invalidate(result.credential.uuid);
    return result;
  }

  private async afterLostCas(
    key: OAuthCredentialKey,
    observed: OAuthCredentialSnapshot,
    executor: OAuthDbExecutor,
  ): Promise<
    AlreadyCurrentCredentialResult | TemporaryCredentialFailureResult
  > {
    const canonical = await this.repository.findCredential(key, executor);
    return canonical &&
      canonical.uuid === observed.uuid &&
      canonical.token_generation > observed.token_generation
      ? { kind: "already_current", credential: canonical }
      : failure("protocol_error");
  }

  private async transaction<T extends RefreshCredentialResult>(
    client: PoolClient,
    work: () => Promise<T>,
  ): Promise<T | TemporaryCredentialFailureResult> {
    if (this.poisonedClients.has(client))
      return failure("temporary_upstream_failure");
    let commitUnconfirmed = false;
    try {
      await client.query("BEGIN");
      if (this.poisonedClients.has(client))
        throw new OAuthExecutionError("temporary_upstream_failure");
      const result = await work();
      if (this.poisonedClients.has(client))
        throw new OAuthExecutionError("temporary_upstream_failure");
      // A rejected COMMIT does not prove the server rolled it back. Remember
      // uncertainty until confirmation, independent of later cleanup success.
      commitUnconfirmed = true;
      await client.query("COMMIT");
      commitUnconfirmed = false;
      // Confirmation makes this result durable. A subsequent connection error
      // affects disposal only; terminal transport invalidation must still run.
      return result;
    } catch {
      if (commitUnconfirmed) this.poisonedClients.add(client);
      // Never return an uncertain transaction to the pool, even if a later
      // unlock happens to succeed. No invalidation follows an uncertain commit.
      try {
        await client.query("ROLLBACK");
      } catch {
        this.poisonedClients.add(client);
      }
      return failure("temporary_upstream_failure");
    }
  }

  private async postWithinDeadline(
    input: Parameters<typeof refreshAccessToken>[0],
  ): Promise<OAuthTokens> {
    const timeoutMs = Math.min(
      10_000,
      (input.deadlineAt ?? Date.now() + 10_000) - Date.now(),
    );
    if (timeoutMs <= 0) throw new OAuthExecutionError("timeout");
    const controller = new AbortController();
    let timer!: ReturnType<typeof setTimeout>;
    const expired = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new OAuthExecutionError("timeout"));
      }, timeoutMs);
    });
    const fetchImpl: typeof fetch = (url, init) =>
      (this.options.fetchImpl ?? fetch)(url, {
        ...init,
        signal: controller.signal,
      });
    try {
      // Bound both fetch and response-body parsing, including injected clients
      // that ignore cancellation. A late response cannot reach persistence.
      return await Promise.race([
        refreshAccessToken({ ...input, fetchImpl }),
        expired,
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async connect(deadlineAt: number): Promise<{
    client: PoolClient;
    onError: () => void;
  }> {
    const remaining = deadlineAt - Date.now();
    if (remaining <= 0) throw new OAuthExecutionError("timeout");
    let expired = false;
    let timer!: ReturnType<typeof setTimeout>;
    const pending = this.pool.connect().then((client) => {
      if (expired) {
        client.release(true);
        throw new OAuthExecutionError("timeout");
      }
      // Pool's idle error listener is absent while checked out. Install ours
      // before handing the client to any resolver, network call, or DB work.
      // Do not retain or expose the raw connection error.
      const onError = () => {
        this.poisonedClients.add(client);
      };
      client.on("error", onError);
      return { client, onError };
    });
    try {
      return await Promise.race([
        pending,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            expired = true;
            reject(new OAuthExecutionError("timeout"));
          }, remaining);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async withCredentialLock(
    key: OAuthCredentialKey,
    deadlineAt: number,
    work: (
      credential: OAuthCredentialSnapshot,
      executor: OAuthDbExecutor,
      client: PoolClient,
    ) => Promise<RefreshCredentialResult>,
  ): Promise<RefreshCredentialResult> {
    let client: PoolClient;
    let onError: () => void;
    try {
      ({ client, onError } = await this.connect(deadlineAt));
    } catch (error) {
      return failure(
        error instanceof OAuthExecutionError
          ? "timeout"
          : "temporary_upstream_failure",
      );
    }
    let acquired = false;
    let destroy = false;
    let uuid: string | undefined;
    try {
      const executor = drizzle(client);
      let canonical: OAuthCredentialSnapshot | undefined;
      try {
        // The repository key is composite. This first read determines only
        // lock identity; every decision uses the subsequent locked read.
        const initial = await this.repository.findCredential(key, executor);
        if (this.poisonedClients.has(client))
          return failure("temporary_upstream_failure");
        if (!initial) return { kind: "not_oauth" };
        uuid = initial.uuid;
        const remaining = Math.floor(deadlineAt - Date.now());
        if (remaining <= 0) return failure("timeout");
        await client.query(
          "SELECT set_config('statement_timeout', $1, false)",
          [String(remaining)],
        );
        if (this.poisonedClients.has(client))
          return failure("temporary_upstream_failure");
        await client.query("SELECT pg_advisory_lock(hashtextextended($1, 0))", [
          uuid,
        ]);
        acquired = true;
        await client.query("RESET statement_timeout");
        if (Date.now() >= deadlineAt) return failure("timeout");
        canonical = await this.repository.findCredential(key, executor);
        if (this.poisonedClients.has(client))
          return failure("temporary_upstream_failure");
        if (!canonical) return { kind: "not_oauth" };
        if (canonical.uuid !== uuid) return failure("protocol_error");
      } catch (error) {
        // A failed acquisition owns no lock; destroy rather than returning a
        // session with altered timeout or uncertain protocol state to the pool.
        destroy = true;
        return failure(
          error &&
            typeof error === "object" &&
            "code" in error &&
            error.code === "57014"
            ? "timeout"
            : "temporary_upstream_failure",
        );
      }
      // Work fences poisoned clients before persistence. Preserve a confirmed
      // result, including its awaited terminal closes, through later errors.
      return await work(canonical, executor, client);
    } finally {
      if (acquired) {
        try {
          const unlocked = await client.query(
            "SELECT pg_advisory_unlock(hashtextextended($1, 0)) AS unlocked",
            [uuid],
          );
          if (unlocked.rows[0]?.unlocked !== true) destroy = true;
        } catch {
          destroy = true;
        }
      }
      try {
        client.release(destroy || this.poisonedClients.has(client));
      } finally {
        // Keep protection through release, then remove only our own listener.
        client.removeListener("error", onError);
      }
    }
  }
}
