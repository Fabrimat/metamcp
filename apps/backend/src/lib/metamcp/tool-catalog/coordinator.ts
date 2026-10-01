import { createHash } from "node:crypto";

import {
  ListToolsResultSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import type { ServerParameters } from "@repo/zod-types";

import logger from "@/utils/logger";

import { pool } from "../../../db";
import {
  type CatalogRevisionMetadata,
  type DatabaseToolCatalog,
  type ToolCatalogKey,
  toolCatalogsRepository,
} from "../../../db/repositories/tool-catalogs.repo";
import type { CanonicalAuthorizationSnapshot } from "../../oauth-upstream/credential-manager";
import { executeMcpOperation } from "../operation-executor";
import { resolveToolCatalogConfig, type ToolCatalogConfig } from "./config";
import { discoverCompleteToolCatalog } from "./discovery";
import { type ToolCatalogEvents, toolCatalogEvents } from "./events";
import { legacyToolProjection } from "./legacy-projection";
import {
  type CatalogAuthMode,
  type CatalogEligibility,
  classifyCatalog,
} from "./policy";
import { hashCompleteTools } from "./revision";

export class CatalogUnavailableError extends Error {
  readonly retryable = true;
  constructor() {
    super("Tool catalog is unavailable");
    this.name = "CatalogUnavailableError";
  }
}

export type CatalogSnapshot = {
  metadata: CatalogRevisionMetadata;
  authMode: CatalogAuthMode;
  canonical: CanonicalAuthorizationSnapshot | undefined;
  serverRevision: number;
  mappingRevision: number;
  eligible: boolean;
  requiresForwardedHeaders: boolean;
};

export type CatalogSource = CatalogSnapshot & {
  key: ToolCatalogKey;
  params: ServerParameters;
  sessionId: string;
  revalidate(): Promise<CatalogSnapshot>;
};

export type RefreshResult = {
  tools: Tool[];
  catalogHash: string;
  changed: boolean;
};

type Repository = Pick<
  typeof toolCatalogsRepository,
  | "findByKey"
  | "recordAttempt"
  | "replaceCompleteCatalog"
  | "recordFailure"
  | "updateDerivedState"
>;
type LockClient = {
  query(
    query: string,
    values: string[],
  ): Promise<{ rows: { acquired: boolean }[] }>;
  release(): void;
};
type LockPool = { connect(): Promise<LockClient> };

async function connectBeforeDeadline(
  pool: LockPool,
  deadlineAt: number,
): Promise<LockClient> {
  const remaining = deadlineAt - Date.now();
  if (remaining <= 0) throw new CatalogUnavailableError();
  let expired = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const pending = pool.connect().then((client) => {
    if (expired) {
      client.release();
      throw new CatalogUnavailableError();
    }
    return client;
  });
  try {
    return await Promise.race([
      pending,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          expired = true;
          reject(new CatalogUnavailableError());
        }, remaining);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function keyString(key: ToolCatalogKey): string {
  return JSON.stringify([
    key.namespaceUuid,
    key.mcpServerUuid,
    key.principalKey,
  ]);
}

function advisoryKey(key: ToolCatalogKey): string {
  return createHash("sha256")
    .update(`${key.namespaceUuid}\0${key.mcpServerUuid}\0${key.principalKey}`)
    .digest()
    .readBigInt64BE(0)
    .toString();
}

function matches(source: CatalogSource, current: CatalogSnapshot): boolean {
  const authorized =
    current.authMode === "oauth"
      ? current.canonical?.state === "AUTHORIZED" &&
        !!current.canonical.authorizationEpoch &&
        current.canonical.authorizationEpoch ===
          current.metadata.authorizationEpoch &&
        current.canonical.authSurfaceRevision ===
          current.metadata.authSurfaceRevision
      : current.canonical === undefined &&
        current.metadata.authorizationEpoch ===
          `static:${current.metadata.serverConfigRevision}:${current.metadata.authSurfaceRevision}`;
  return (
    authorized &&
    current.eligible &&
    !current.requiresForwardedHeaders &&
    source.authMode === current.authMode &&
    source.serverRevision === current.serverRevision &&
    source.mappingRevision === current.mappingRevision &&
    source.metadata.userId === current.metadata.userId &&
    source.metadata.serverConfigRevision ===
      current.metadata.serverConfigRevision &&
    source.metadata.authSurfaceRevision ===
      current.metadata.authSurfaceRevision &&
    source.metadata.authorizationEpoch ===
      current.metadata.authorizationEpoch &&
    // Token generation is intentionally excluded: routine refresh is not a surface change.
    source.canonical?.credentialUuid === current.canonical?.credentialUuid &&
    source.canonical?.state === current.canonical?.state &&
    source.canonical?.authorizationEpoch ===
      current.canonical?.authorizationEpoch &&
    source.canonical?.authSurfaceRevision ===
      current.canonical?.authSurfaceRevision
  );
}

function status(
  row: DatabaseToolCatalog | undefined,
  current: CatalogSnapshot,
  now: Date,
  config: ToolCatalogConfig,
): CatalogEligibility {
  return classifyCatalog(
    row,
    current.canonical,
    current.metadata,
    now,
    config,
    current.authMode,
  );
}

function completedSince(
  before: DatabaseToolCatalog | undefined,
  after: DatabaseToolCatalog | undefined,
  current: CatalogSnapshot,
  config: ToolCatalogConfig,
): after is DatabaseToolCatalog & { tools: Tool[]; catalog_hash: string } {
  return (
    !!after?.tools &&
    !!after.catalog_hash &&
    status(after, current, new Date(), config) === "fresh" &&
    !!after.last_success_at &&
    (!before ||
      (after.row_version > before.row_version &&
        (!before.last_success_at ||
          after.last_success_at.getTime() > before.last_success_at.getTime())))
  );
}

export class ToolCatalogCoordinator {
  private readonly flights = new Map<string, Promise<RefreshResult>>();

  constructor(
    private readonly deps: {
      repository: Repository;
      pool: LockPool;
      config(namespaceUuid: string): ToolCatalogConfig;
      events?: Pick<ToolCatalogEvents, "emitChanged">;
    },
  ) {}

  async getCatalog(
    source: CatalogSource,
    options: { mode: "serve" | "no-refresh" },
  ): Promise<{ tools: Tool[]; state: CatalogEligibility }> {
    const current = await source.revalidate();
    if (!matches(source, current)) throw new CatalogUnavailableError();
    const config = this.deps.config(source.key.namespaceUuid);
    const row = await this.deps.repository.findByKey(source.key);
    const state = status(row, current, new Date(), config);
    if ((state === "stale" || state === "expired") && row?.catalog_hash) {
      await this.deps.repository.updateDerivedState(
        source.key,
        row.catalog_hash,
        state,
        row.row_version,
      );
    }
    if ((state === "fresh" || state === "stale") && row?.tools) {
      if (state === "stale" && options.mode === "serve")
        this.scheduleRefresh(source, "stale");
      return { tools: row.tools, state };
    }
    if (options.mode === "no-refresh") throw new CatalogUnavailableError();
    const result = await this.forceRefresh(source);
    return { tools: result.tools, state: "fresh" };
  }

  forceRefresh(source: CatalogSource): Promise<RefreshResult> {
    const id = keyString(source.key);
    const existing = this.flights.get(id);
    if (existing) return existing;
    const flight = this.refresh(source, false);
    this.flights.set(id, flight);
    void flight
      .finally(() => {
        if (this.flights.get(id) === flight) this.flights.delete(id);
      })
      .catch(() => undefined);
    return flight;
  }

  scheduleRefresh(
    source: CatalogSource,
    _reason: "stale" | "unknown_tool" | "scheduled",
  ): void {
    const id = keyString(source.key);
    if (this.flights.has(id)) return;
    const flight = this.refresh(source, true);
    this.flights.set(id, flight);
    void flight
      .finally(() => {
        if (this.flights.get(id) === flight) this.flights.delete(id);
      })
      .catch(() => undefined);
    void flight.catch(() => undefined);
  }

  async flushRefresh(key: ToolCatalogKey): Promise<void> {
    await this.flights.get(keyString(key))?.catch(() => undefined);
  }

  /** Persist an already complete live discovery. Never enumerate a second time. */
  async ingestCompleteCatalog(
    source: CatalogSource,
    tools: Tool[],
  ): Promise<void> {
    const deadlineAt =
      Date.now() +
      this.deps.config(source.key.namespaceUuid).discoveryTimeoutMs;
    const current = await source.revalidate();
    if (!matches(source, current)) throw new CatalogUnavailableError();
    const client = await connectBeforeDeadline(this.deps.pool, deadlineAt);
    const lockKey = advisoryKey(source.key);
    let locked = false;
    try {
      const acquired = await client.query(
        "SELECT pg_try_advisory_lock($1::bigint) AS acquired",
        [lockKey],
      );
      locked = acquired.rows[0]?.acquired === true;
      if (!locked) throw new CatalogUnavailableError();
      const latest = await source.revalidate();
      if (!matches(source, latest)) throw new CatalogUnavailableError();
      const before = await this.deps.repository.findByKey(source.key);
      const attempted = await this.deps.repository.recordAttempt(
        source.key,
        latest.metadata,
        new Date(),
      );
      const verified = await source.revalidate();
      if (!matches(source, verified)) throw new CatalogUnavailableError();
      const completedAt = new Date();
      const committed = await this.deps.repository.replaceCompleteCatalog(
        source.key,
        tools,
        hashCompleteTools(tools),
        verified.metadata,
        completedAt,
        attempted.row_version,
      );
      if (!committed) throw new CatalogUnavailableError();
      if (before?.catalog_hash !== committed.catalog_hash)
        (this.deps.events ?? toolCatalogEvents).emitChanged(
          source.key.namespaceUuid,
        );
      void legacyToolProjection
        .enqueue(source.key.mcpServerUuid, tools)
        .catch(() => {
          logger.error("Administrative tool projection failed", {
            namespaceUuid: source.key.namespaceUuid,
            serverUuid: source.key.mcpServerUuid,
          });
        });
    } finally {
      try {
        if (locked)
          await client.query(
            "SELECT pg_advisory_unlock($1::bigint) AS acquired",
            [lockKey],
          );
      } finally {
        client.release();
      }
    }
  }

  private async refresh(
    source: CatalogSource,
    background: boolean,
  ): Promise<RefreshResult> {
    const config = this.deps.config(source.key.namespaceUuid);
    const deadlineAt = Date.now() + config.discoveryTimeoutMs;
    const current = await source.revalidate();
    if (!matches(source, current)) throw new CatalogUnavailableError();
    const before = await this.deps.repository.findByKey(source.key);
    let row = before;
    if (row?.next_refresh_at && row.next_refresh_at.getTime() > Date.now())
      throw new CatalogUnavailableError();
    const client = await connectBeforeDeadline(this.deps.pool, deadlineAt);
    const lockKey = advisoryKey(source.key);
    let locked = false;
    let released = false;
    try {
      const acquired = await client.query(
        "SELECT pg_try_advisory_lock($1::bigint) AS acquired",
        [lockKey],
      );
      locked = acquired.rows[0]?.acquired === true;
      if (!locked) {
        client.release();
        released = true;
        if (background) throw new CatalogUnavailableError();
        while (Date.now() < deadlineAt) {
          await new Promise((resolve) =>
            setTimeout(
              resolve,
              Math.min(100, Math.max(1, deadlineAt - Date.now())),
            ),
          );
          const latest = await source.revalidate();
          if (!matches(source, latest)) throw new CatalogUnavailableError();
          row = await this.deps.repository.findByKey(source.key);
          if (completedSince(before, row, latest, config)) {
            return {
              tools: row.tools,
              catalogHash: row.catalog_hash,
              changed: before?.catalog_hash !== row.catalog_hash,
            };
          }
        }
        throw new CatalogUnavailableError();
      }
      const latest = await source.revalidate();
      if (!matches(source, latest)) throw new CatalogUnavailableError();
      row = await this.deps.repository.findByKey(source.key);
      if (completedSince(before, row, latest, config)) {
        return {
          tools: row.tools,
          catalogHash: row.catalog_hash,
          changed: before?.catalog_hash !== row.catalog_hash,
        };
      }
      if (row?.next_refresh_at && row.next_refresh_at.getTime() > Date.now())
        throw new CatalogUnavailableError();
      const attemptAt = new Date();
      const attempted = await this.deps.repository.recordAttempt(
        source.key,
        latest.metadata,
        attemptAt,
      );
      try {
        const tools = await executeMcpOperation({
          operation: "tools/list",
          sessionId: source.sessionId,
          namespaceUuid: source.key.namespaceUuid,
          serverUuid: source.key.mcpServerUuid,
          params: source.params,
          deadlineAt,
          retryOnTransportLoss: true,
          attempt: (connected) =>
            discoverCompleteToolCatalog({
              deadlineAt,
              requestPage: (cursor, signal) =>
                connected.client.request(
                  {
                    method: "tools/list",
                    params: cursor === undefined ? {} : { cursor },
                  },
                  ListToolsResultSchema,
                  {
                    signal,
                    timeout: Math.max(1, deadlineAt - Date.now()),
                    maxTotalTimeout: Math.max(1, deadlineAt - Date.now()),
                  },
                ),
            }),
        });
        const verified = await source.revalidate();
        if (!matches(source, verified)) throw new CatalogUnavailableError();
        const catalogHash = hashCompleteTools(tools);
        const completedAt = new Date(
          Math.max(Date.now(), (row?.last_success_at?.getTime() ?? 0) + 1),
        );
        const committed = await this.deps.repository.replaceCompleteCatalog(
          source.key,
          tools,
          catalogHash,
          verified.metadata,
          completedAt,
          attempted.row_version,
        );
        if (!committed) throw new CatalogUnavailableError();
        if (row?.catalog_hash !== catalogHash)
          (this.deps.events ?? toolCatalogEvents).emitChanged(
            source.key.namespaceUuid,
          );
        void legacyToolProjection
          .enqueue(source.key.mcpServerUuid, tools)
          .catch(() => {
            logger.error("Administrative tool projection failed", {
              namespaceUuid: source.key.namespaceUuid,
              serverUuid: source.key.mcpServerUuid,
            });
          });
        return {
          tools,
          catalogHash,
          changed: row?.catalog_hash !== catalogHash,
        };
      } catch (error) {
        const failedAt = new Date();
        const count = attempted.failure_count + 1;
        const delayMs = Math.min(300_000, 5_000 * 2 ** Math.max(0, count - 1));
        await this.deps.repository.recordFailure(
          source.key,
          failedAt,
          new Date(failedAt.getTime() + delayMs),
          attempted.row_version,
        );
        throw error;
      }
    } finally {
      try {
        if (locked)
          await client.query(
            "SELECT pg_advisory_unlock($1::bigint) AS acquired",
            [lockKey],
          );
      } finally {
        if (!released) client.release();
      }
    }
  }
}

export const toolCatalogCoordinator = new ToolCatalogCoordinator({
  repository: toolCatalogsRepository,
  pool,
  config: (namespaceUuid) => {
    // Import lazily to keep the public configuration resolver as the sole flag source.
    return resolveToolCatalogConfig(process.env, namespaceUuid);
  },
});
