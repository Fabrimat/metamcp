import { PGlite } from "@electric-sql/pglite";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { drizzle } from "drizzle-orm/pglite";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

vi.mock("../../index", () => ({ db: undefined }));

import * as schema from "../../schema";
import {
  type CatalogRevisionMetadata,
  type ToolCatalogKey,
  ToolCatalogRepository,
} from "../tool-catalogs.repo";

const database = new PGlite();
const store = drizzle(database, { schema });
const repo = new ToolCatalogRepository(
  store as unknown as typeof import("../../index").db,
);
const key: ToolCatalogKey = {
  namespaceUuid: "00000000-0000-4000-8000-000000000001",
  mcpServerUuid: "00000000-0000-4000-8000-000000000002",
  principalKey: "oauth:credential-a:subject-a",
};
const metadata: CatalogRevisionMetadata = {
  userId: "owner",
  serverConfigRevision: "a".repeat(64),
  authSurfaceRevision: 3,
  authorizationEpoch: "epoch-1",
  credentialGeneration: 7,
};
const now = new Date("2026-09-29T12:00:00Z");
const later = new Date("2026-09-29T12:01:00Z");
const nextRefreshAt = new Date("2026-09-29T12:06:00Z");
const toolV1: Tool = {
  name: "deploy",
  inputSchema: { type: "object" },
  description: "v1",
};
const toolV2: Tool = { ...toolV1, description: "v2" };

beforeAll(async () => {
  await database.exec(`
    CREATE TYPE tool_catalog_state AS ENUM ('fresh','stale','expired','invalidated','missing');
    CREATE TABLE tool_catalogs (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id text,
      principal_key text NOT NULL,
      namespace_uuid uuid NOT NULL,
      mcp_server_uuid uuid NOT NULL,
      tools jsonb,
      state tool_catalog_state NOT NULL DEFAULT 'missing',
      catalog_hash text,
      last_success_at timestamptz,
      last_attempt_at timestamptz,
      server_config_revision text NOT NULL,
      auth_surface_revision bigint NOT NULL,
      authorization_epoch text NOT NULL,
      credential_generation bigint NOT NULL,
      failure_count integer NOT NULL DEFAULT 0,
      next_refresh_at timestamptz,
      row_version bigint NOT NULL DEFAULT 0,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      CONSTRAINT tool_catalogs_identity_unique
        UNIQUE (namespace_uuid, mcp_server_uuid, principal_key)
    );
  `);
}, 30_000);
beforeEach(async () => {
  await database.exec("DELETE FROM tool_catalogs");
});
afterAll(async () => {
  await database.close();
});

describe("ToolCatalogRepository", () => {
  it("replaces the whole payload while attempts preserve the last success", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-v1", metadata, now);
    await repo.recordAttempt(key, metadata, later);
    expect((await repo.findByKey(key))?.tools).toEqual([toolV1]);
    await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-v2",
      metadata,
      later,
    );
    expect(await repo.findByKey(key)).toMatchObject({
      tools: [toolV2],
      catalog_hash: "hash-v2",
      failure_count: 0,
      next_refresh_at: null,
    });
  });

  it("stores a successful empty catalog rather than missing", async () => {
    await repo.replaceCompleteCatalog(key, [], "empty-hash", metadata, now);
    expect(await repo.findByKey(key)).toMatchObject({
      tools: [],
      state: "fresh",
    });
  });

  it("isolates namespace, server, and principal identity", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
    for (const other of [
      { ...key, namespaceUuid: "00000000-0000-4000-8000-000000000003" },
      { ...key, mcpServerUuid: "00000000-0000-4000-8000-000000000004" },
      { ...key, principalKey: "oauth:credential-b:subject-b" },
    ])
      expect(await repo.findByKey(other)).toBeUndefined();
  });

  it("uses nullable user ownership without merging distinct principals", async () => {
    await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "hash-a",
      { ...metadata, userId: null },
      now,
    );
    const other = { ...key, principalKey: "static:other-user" };
    await repo.replaceCompleteCatalog(
      other,
      [],
      "hash-b",
      { ...metadata, userId: null },
      now,
    );
    expect((await repo.findByKey(key))?.user_id).toBeNull();
    expect((await repo.findByKey(other))?.tools).toEqual([]);
  });

  it("records failure without replacing the successful payload", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
    const attempt = await repo.recordAttempt(key, metadata, later);
    await repo.recordFailure(key, later, nextRefreshAt, attempt.row_version);
    expect(await repo.findByKey(key)).toMatchObject({
      tools: [toolV1],
      catalog_hash: "hash-a",
      failure_count: 1,
      next_refresh_at: nextRefreshAt,
    });
  });

  it("ignores a late failure after a complete replacement", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
    const attempt = await repo.recordAttempt(key, metadata, later);
    const completedAt = new Date(later.getTime() + 60_000);
    await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-b",
      metadata,
      completedAt,
    );

    const applied = await repo.recordFailure(
      key,
      later,
      nextRefreshAt,
      attempt.row_version,
    );
    expect(await repo.findByKey(key)).toMatchObject({
      tools: [toolV2],
      catalog_hash: "hash-b",
      failure_count: 0,
      next_refresh_at: null,
      last_attempt_at: completedAt,
    });
    expect(applied).toBe(false);
  });

  it("compare-and-set state cannot overwrite a concurrent replacement or invalidation", async () => {
    const original = await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "hash-old",
      metadata,
      now,
    );
    if (!original) throw new Error("initial catalog insert failed");
    await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-new",
      metadata,
      later,
    );
    await repo.updateDerivedState(
      key,
      "hash-old",
      "expired",
      original.row_version,
    );
    expect(await repo.findByKey(key)).toMatchObject({
      state: "fresh",
      catalog_hash: "hash-new",
    });
    await repo.invalidateByKey(key);
    const invalidated = await repo.findByKey(key);
    if (!invalidated) throw new Error("catalog invalidation failed");
    await repo.updateDerivedState(
      key,
      "hash-new",
      "stale",
      invalidated.row_version,
    );
    expect((await repo.findByKey(key))?.state).toBe("invalidated");
  });

  it("cannot derive stale state from an older same-hash success", async () => {
    const original = await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "same-hash",
      metadata,
      now,
    );
    if (!original) throw new Error("initial catalog insert failed");
    await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "same-hash",
      metadata,
      later,
    );

    const applied = await repo.updateDerivedState(
      key,
      "same-hash",
      "expired",
      original.row_version,
    );
    expect(await repo.findByKey(key)).toMatchObject({
      state: "fresh",
      catalog_hash: "same-hash",
      last_success_at: later,
    });
    expect(applied).toBe(false);
  });

  it("derived state does not fence an in-flight complete discovery", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-old", metadata, now);
    const attempt = await repo.recordAttempt(key, metadata, later);
    expect(
      await repo.updateDerivedState(
        key,
        "hash-old",
        "stale",
        attempt.row_version,
      ),
    ).toBe(true);

    const completedAt = new Date(later.getTime() + 60_000);
    const completed = await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-new",
      metadata,
      completedAt,
      attempt.row_version,
    );
    expect(completed).toMatchObject({
      state: "fresh",
      tools: [toolV2],
      last_success_at: completedAt,
    });
    expect(await repo.findByKey(key)).toMatchObject({
      state: "fresh",
      catalog_hash: "hash-new",
    });
  });

  it("does not downgrade expired to stale from a late reader of the same version", async () => {
    const catalog = await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "same-hash",
      metadata,
      now,
    );
    if (!catalog) throw new Error("initial catalog insert failed");

    expect(
      await repo.updateDerivedState(
        key,
        "same-hash",
        "expired",
        catalog.row_version,
      ),
    ).toBe(true);
    expect(
      await repo.updateDerivedState(
        key,
        "same-hash",
        "stale",
        catalog.row_version,
      ),
    ).toBe(false);
    expect((await repo.findByKey(key))?.state).toBe("expired");
  });

  it("conditional complete replacement rejects a late discovery after invalidation", async () => {
    const original = await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "hash-old",
      metadata,
      now,
    );
    if (!original) throw new Error("initial catalog insert failed");
    await repo.invalidateByKey(key);
    const result = await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-new",
      metadata,
      later,
      original.row_version,
    );
    expect(result).toBeUndefined();
    expect(await repo.findByKey(key)).toMatchObject({
      state: "invalidated",
      tools: [toolV1],
    });
  });

  it("accepts a new discovery that observes the invalidated version", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-old", metadata, now);
    await repo.invalidateByKey(key);
    const attempt = await repo.recordAttempt(key, metadata, later);
    const result = await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-new",
      metadata,
      later,
      attempt.row_version,
    );
    expect(result).toMatchObject({ state: "fresh", tools: [toolV2] });
  });

  it("conditional complete replacement rejects a superseded discovery", async () => {
    const original = await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "hash-old",
      metadata,
      now,
    );
    if (!original) throw new Error("initial catalog insert failed");
    await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-new",
      metadata,
      later,
    );
    const result = await repo.replaceCompleteCatalog(
      key,
      [toolV1],
      "hash-late",
      metadata,
      later,
      original.row_version,
    );
    expect(result).toBeUndefined();
    expect((await repo.findByKey(key))?.catalog_hash).toBe("hash-new");
  });

  it("conditional insert accepts missing but does not replace a newly inserted row", async () => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-new", metadata, now);
    const result = await repo.replaceCompleteCatalog(
      key,
      [toolV2],
      "hash-late",
      metadata,
      later,
      null,
    );
    expect(result).toBeUndefined();
    expect((await repo.findByKey(key))?.catalog_hash).toBe("hash-new");
  });

  it.each([
    ["key", () => repo.invalidateByKey(key)],
    ["namespace", () => repo.invalidateByNamespace(key.namespaceUuid)],
    ["server", () => repo.invalidateByServer(key.mcpServerUuid)],
    ["user", () => repo.invalidateByUser("owner")],
    [
      "server and user",
      () => repo.invalidateByServerAndUser(key.mcpServerUuid, "owner"),
    ],
  ])("invalidates by %s", async (_scope, invalidate) => {
    await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
    await invalidate();
    expect((await repo.findByKey(key))?.state).toBe("invalidated");
  });

  it("survives repository re-instantiation and supports transaction-scoped operations", async () => {
    await store.transaction(async (tx) => {
      const transactional = new ToolCatalogRepository(
        tx as unknown as typeof import("../../index").db,
      );
      await transactional.replaceCompleteCatalog(
        key,
        [toolV1],
        "hash-a",
        metadata,
        now,
      );
    });
    const restarted = new ToolCatalogRepository(
      store as unknown as typeof import("../../index").db,
    );
    expect(await restarted.findByKey(key)).toMatchObject({ tools: [toolV1] });
  });
});
