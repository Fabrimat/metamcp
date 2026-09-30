import { SseError } from "@modelcontextprotocol/sdk/client/sse.js";
import { StreamableHTTPError } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import type {
  FetchLike,
  Transport,
  TransportSendOptions,
} from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  isJSONRPCRequest,
  type JSONRPCMessage,
  type RequestId,
} from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";

import type {
  CredentialManager,
  PreparedCredential,
} from "../../lib/oauth-upstream/credential-manager";
import type { CredentialTransportRegistry } from "../../lib/oauth-upstream/credential-transport-registry";
import { OAuthExecutionError } from "../../lib/oauth-upstream/oauth-errors";
import type { OAuthRefreshCoordinator } from "../../lib/oauth-upstream/refresh-coordinator";

export interface CredentialExecutionTarget {
  params: ServerParameters;
  mcpServerUuid: string;
  userId: string;
  deadlineAt: number;
  refreshWindowMs: number;
}

function safeError(error: unknown): OAuthExecutionError {
  if (error instanceof OAuthExecutionError) return error;
  const structured =
    error && typeof error === "object"
      ? (error as {
          status?: unknown;
          statusCode?: unknown;
          diagnostic?: { httpStatus?: unknown };
        })
      : undefined;
  const status =
    error instanceof StreamableHTTPError || error instanceof SseError
      ? error.code
      : (structured?.diagnostic?.httpStatus ??
        structured?.status ??
        structured?.statusCode);
  return new OAuthExecutionError(
    status === 401 ? "reauthorization_required" : "protocol_error",
    typeof status === "number" &&
      Number.isInteger(status) &&
      status >= 100 &&
      status <= 599
      ? { httpStatus: status }
      : {},
  );
}

/** Credentials are bound to one canonical generation and one resource origin. */
export function createAuthenticatedFetch(
  url: URL,
  prepared: PreparedCredential,
  staticHeaders: Record<string, string> = {},
  fetchImpl: FetchLike = fetch,
): FetchLike {
  return async (input, init) => {
    let target: URL;
    try {
      target = new URL(String(input));
    } catch {
      throw new OAuthExecutionError("protocol_error");
    }
    if (target.origin !== url.origin || target.username || target.password)
      throw new OAuthExecutionError("protocol_error");
    const headers = new Headers(init?.headers);
    // Caller authorization is never authoritative, even on a non-OAuth server.
    headers.delete("authorization");
    for (const [name, value] of Object.entries(staticHeaders))
      headers.set(name, value);
    const token =
      prepared.params.oauth_tokens?.access_token || prepared.params.bearerToken;
    if (token) headers.set("authorization", `Bearer ${token}`);
    let response: Response;
    try {
      response = await fetchImpl(input, {
        ...init,
        headers,
        redirect: "error",
      });
    } catch {
      throw new OAuthExecutionError("temporary_upstream_failure");
    }
    if (response.status === 401) {
      // Never parse an authentication body, and never let a cancellation error
      // replace the safe status used by the recovery owner.
      await response.body?.cancel().catch(() => {});
      throw new OAuthExecutionError("reauthorization_required", {
        httpStatus: 401,
      });
    }
    return response;
  };
}

type Binding = {
  delegate: Transport;
  prepared: PreparedCredential;
  unregister?: () => void;
  activeSends: number;
  pendingRequests: Set<RequestId>;
};

/** Stable protocol facade: method names never participate in auth decisions. */
export class CredentialAwareHttpTransport implements Transport {
  private binding?: Binding;
  private pending?: Binding;
  private constructingUnregister?: () => void;
  private readonly draining = new Set<Binding>();
  private readonly cancellation = new AbortController();
  private closed = false;
  private readonly disposed = new WeakSet<Transport>();
  private lifecycle: Promise<unknown> = Promise.resolve();
  private recovery?: Promise<void>;
  private recovered?: { credentialUuid: string; tokenGeneration: number };
  private protocolVersion?: string;
  onmessage?: Transport["onmessage"];
  onerror?: Transport["onerror"];
  onclose?: Transport["onclose"];

  constructor(
    private readonly target: CredentialExecutionTarget,
    private readonly manager: Pick<CredentialManager, "prepare">,
    private readonly coordinator: Pick<
      OAuthRefreshCoordinator,
      "refresh" | "markTerminal"
    >,
    private readonly registry: CredentialTransportRegistry,
    private readonly createDelegate: (
      prepared: PreparedCredential,
      state: { sessionId?: string },
    ) => Promise<Transport>,
  ) {}

  get sessionId(): string | undefined {
    return this.binding?.delegate.sessionId;
  }

  setProtocolVersion(version: string): void {
    this.protocolVersion = version;
    this.binding?.delegate.setProtocolVersion?.(version);
  }

  async start(): Promise<void> {
    await this.execute();
  }

  async send(
    message: JSONRPCMessage,
    options?: TransportSendOptions,
  ): Promise<void> {
    await this.execute(message, options);
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.cancellation.abort();
    const bindings = [this.binding, this.pending, ...this.draining];
    this.draining.clear();
    this.binding = undefined;
    this.pending = undefined;
    this.constructingUnregister?.();
    this.constructingUnregister = undefined;
    for (const binding of bindings) binding?.unregister?.();
    await Promise.allSettled(
      bindings.map((binding) => binding && this.dispose(binding.delegate)),
    );
    this.onclose?.();
  }

  private requireOpen(): void {
    if (this.closed) throw new OAuthExecutionError("reauthorization_required");
  }

  private async cancellable<T>(work: Promise<T>): Promise<T> {
    let onAbort!: () => void;
    const cancelled = new Promise<never>((_resolve, reject) => {
      onAbort = () =>
        reject(new OAuthExecutionError("reauthorization_required"));
      this.cancellation.signal.addEventListener("abort", onAbort, {
        once: true,
      });
      if (this.closed) onAbort();
    });
    try {
      return await Promise.race([work, cancelled]);
    } finally {
      this.cancellation.signal.removeEventListener("abort", onAbort);
    }
  }

  private async drain(binding: Binding): Promise<void> {
    if (
      !this.draining.has(binding) ||
      binding.activeSends ||
      binding.pendingRequests.size
    )
      return;
    this.draining.delete(binding);
    binding.unregister?.();
    await this.dispose(binding.delegate);
  }

  private async sendOn(
    binding: Binding,
    message: JSONRPCMessage,
    options?: TransportSendOptions,
  ): Promise<void> {
    const requestId = isJSONRPCRequest(message) ? message.id : undefined;
    if (requestId !== undefined) binding.pendingRequests.add(requestId);
    binding.activeSends++;
    try {
      await this.cancellable(
        options === undefined
          ? binding.delegate.send(message)
          : binding.delegate.send(message, options),
      );
    } catch (error) {
      if (requestId !== undefined) binding.pendingRequests.delete(requestId);
      throw error;
    } finally {
      binding.activeSends--;
      await this.drain(binding);
    }
  }

  private async dispose(delegate: Transport): Promise<void> {
    if (this.disposed.has(delegate)) return;
    this.disposed.add(delegate);
    delegate.onclose = undefined;
    delegate.onerror = undefined;
    delegate.onmessage = undefined;
    await delegate.close().catch(() => {});
  }

  private async execute(
    message?: JSONRPCMessage,
    options?: TransportSendOptions,
  ): Promise<void> {
    const observed: { prepared?: PreparedCredential } = {};
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const binding = await this.ensureDelegate(observed, attempt === 0);
        this.requireOpen();
        if (message) {
          await this.sendOn(binding, message, options);
        }
        return;
      } catch (raw) {
        const error = safeError(raw);
        const prepared = observed.prepared;
        if (
          error.diagnostic.httpStatus !== 401 ||
          !prepared?.credentialUuid ||
          prepared.tokenGeneration === undefined
        )
          throw error;
        if (attempt === 1) {
          const terminal = await this.coordinator.markTerminal({
            key: this.key,
            observedGeneration: prepared.tokenGeneration,
            deadlineAt: this.target.deadlineAt,
            reason: "second_unauthorized",
          });
          if (terminal.kind === "temporary_failure") throw terminal.error;
          // already_current is a lost CAS; the winner must remain registered.
          throw error;
        }
        await this.recover(prepared);
      }
    }
  }

  private get key() {
    return {
      mcp_server_uuid: this.target.mcpServerUuid,
      user_id: this.target.userId,
    };
  }

  private async recover(prepared: PreparedCredential): Promise<void> {
    this.requireOpen();
    // A late 401 from the same generation can arrive after refresh completes
    // but before the new delegate starts. Reuse that rotation as well.
    if (
      this.recovered &&
      this.recovered.credentialUuid === prepared.credentialUuid &&
      this.recovered.tokenGeneration > (prepared.tokenGeneration ?? -1)
    )
      return;
    if (
      this.binding &&
      this.binding.prepared.credentialUuid === prepared.credentialUuid &&
      (this.binding.prepared.tokenGeneration ?? -1) >
        (prepared.tokenGeneration ?? -1)
    )
      return;
    if (!this.recovery) {
      this.recovery = (async () => {
        const result = await this.coordinator.refresh({
          key: this.key,
          expectedGeneration: prepared.tokenGeneration,
          deadlineAt: this.target.deadlineAt,
          reason: "unauthorized",
        });
        if (result.kind === "terminal" || result.kind === "temporary_failure")
          throw result.error;
        if (result.kind === "not_oauth")
          throw new OAuthExecutionError("reauthorization_required");
        this.recovered = {
          credentialUuid: result.credential.uuid,
          tokenGeneration: result.credential.token_generation,
        };
      })().finally(() => {
        this.recovery = undefined;
      });
    }
    await this.recovery;
  }

  private async ensureDelegate(
    observed: { prepared?: PreparedCredential },
    allowProactiveRefresh = true,
  ): Promise<Binding> {
    // Serialize preparation/publication, not requests: each send retains its
    // own generation when another in-flight request rotates the delegate.
    const work = this.lifecycle.then(async () => {
      this.requireOpen();
      let prepared = await this.cancellable(
        this.manager.prepare({
          params: this.target.params,
          deadlineAt: this.target.deadlineAt,
          refreshWindowMs: this.target.refreshWindowMs,
          allowProactiveRefresh,
        }),
      );
      observed.prepared = prepared;
      this.requireOpen();
      if (
        this.binding &&
        this.binding.prepared.credentialUuid === prepared.credentialUuid &&
        this.binding.prepared.tokenGeneration === prepared.tokenGeneration
      )
        return this.binding;
      // Register before asynchronous construction too: terminal invalidation
      // must prevent publication even when there was no previous delegate.
      const unregister = prepared.credentialUuid
        ? this.registry.register(
            prepared.credentialUuid,
            crypto.randomUUID(),
            () => this.close(),
          )
        : undefined;
      this.constructingUnregister = unregister;
      let delegate: Transport;
      try {
        if (prepared.credentialUuid) {
          // The first read may have completed after an invalidation that had
          // no registered owner yet. Re-read under registry ownership before
          // any construction or credential-bearing network operation.
          const canonical = await this.cancellable(
            this.manager.prepare({
              params: this.target.params,
              deadlineAt: this.target.deadlineAt,
              refreshWindowMs: this.target.refreshWindowMs,
              allowProactiveRefresh: false,
            }),
          );
          if (canonical.credentialUuid !== prepared.credentialUuid)
            throw new OAuthExecutionError("reauthorization_required");
          prepared = canonical;
          observed.prepared = canonical;
          this.requireOpen();
        }
        const creating = this.createDelegate(prepared, {
          sessionId: this.binding?.delegate.sessionId,
        });
        // A factory need not support cancellation; dispose any late result.
        void creating
          .then((late) => (this.closed ? this.dispose(late) : undefined))
          .catch(() => {});
        delegate = await this.cancellable(creating);
      } catch (error) {
        unregister?.();
        this.constructingUnregister = undefined;
        throw error;
      }
      this.constructingUnregister = undefined;
      const replacement: Binding = {
        delegate,
        prepared,
        unregister,
        activeSends: 0,
        pendingRequests: new Set(),
      };
      if (this.closed) {
        await this.dispose(delegate);
        this.requireOpen();
      }
      this.pending = replacement;
      delegate.onmessage = (message, extra) => {
        if (
          this.binding === replacement ||
          this.pending === replacement ||
          this.draining.has(replacement)
        ) {
          if (
            !("method" in message) &&
            "id" in message &&
            message.id !== undefined
          )
            replacement.pendingRequests.delete(message.id);
          this.onmessage?.(message, extra);
          void this.drain(replacement);
        }
      };
      delegate.onerror = (error) => {
        if (this.binding === replacement || this.draining.has(replacement))
          this.onerror?.(safeError(error));
      };
      delegate.onclose = () => {
        if (this.binding === replacement) void this.close();
      };
      if (this.protocolVersion)
        delegate.setProtocolVersion?.(this.protocolVersion);
      try {
        await this.cancellable(delegate.start());
        this.requireOpen();
      } catch (error) {
        replacement.unregister?.();
        if (this.pending === replacement) this.pending = undefined;
        await this.dispose(delegate);
        throw error;
      }
      const previous = this.binding;
      this.binding = replacement;
      this.pending = undefined;
      if (previous) {
        this.draining.add(previous);
        await this.drain(previous);
      }
      return replacement;
    });
    this.lifecycle = work.catch(() => {});
    return this.cancellable(work);
  }
}
