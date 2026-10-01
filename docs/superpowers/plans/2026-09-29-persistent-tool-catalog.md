# Persistent MCP Tool Catalog Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist each complete upstream MCP `Tool[]`, serve a safe last-known-good catalog through temporary failures, route calls directly to the owning server, and notify connected clients only when the effective tool surface changes.

**Architecture:** A Drizzle repository stores a complete raw catalog per namespace, upstream server, and non-secret principal key. A coordinator evaluates freshness and current authorization, performs complete paginated discovery under process and PostgreSQL single-flight locks, and delegates all read-time filtering, overrides, collision detection, and direct routing to a pure effective-surface resolver. The MCP and OpenAPI front doors share the same coordinator; the existing `tools` table remains an asynchronous administrative projection.

**Tech Stack:** TypeScript 5.9, Node.js, PostgreSQL, Drizzle ORM/Kit 0.44/0.31, MCP TypeScript SDK 1.29, Zod 4, Vitest 4, pnpm 10.

**Spec:** `docs/superpowers/specs/2026-09-24-persistent-tool-catalog-design.md`

## Global Constraints

- Persist the complete SDK `Tool[]`; never reconstruct Claude-facing results from the lossy administrative `tools` table.
- A successful empty `[]` is a valid catalog and must remain distinguishable from `missing` (`NULL`).
- Replace a catalog atomically only after every pagination page succeeds; partial discovery must never overwrite last-known-good JSON.
- Freshness is five minutes and the initial hard horizon is 24 hours; both are configurable in milliseconds.
- Current namespace permission, mapping activation, canonical authorization state, server revision, and auth-surface revision are checked for every list and call; cached JSON never grants access.
- Routine access-token refresh changes credential generation but does not invalidate a catalog.
- Revocation, `reauthorization_required`, credential deletion, deactivation, permission loss, principal change, or an auth/configuration revision mismatch makes the catalog immediately ineligible.
- Servers whose tool surface depends on forwarded request identity bypass persistent catalog reuse until a stable privacy-safe principal key exists.
- `error_status` is health-only and must not be used as an eligibility filter.
- Name collisions are never resolved by query or iteration order: unique configured aliases are allowed; every remaining collision is omitted and reported for all conflicting mappings.
- Never persist or log tokens, authorization codes, client secrets, forwarded/static authorization headers, tool arguments, raw provider responses, or raw error objects.
- Feature defaults are rollback-safe: catalog writes, catalog reads, direct routing, and list-change notifications all default to disabled.
- No catalog task may start until the complete resilient OAuth executor plan has been implemented, all of its tests pass, an independent reviewer has returned `APPROVE`, migration `0021_resilient_oauth_credentials.sql` exists, and the exact exports below compile.

## Required OAuth Contract

The catalog tasks consume, but do not implement, the sibling OAuth plan's canonical state and executor. The OAuth plan owns these exact exports:

```ts
// apps/backend/src/lib/oauth-upstream/credential-manager.ts
import type { OAuthAuthorizationState } from "@repo/zod-types";

export type CanonicalAuthorizationState = OAuthAuthorizationState;

export interface CanonicalAuthorizationSnapshot {
  credentialUuid: string;
  state: CanonicalAuthorizationState;
  authSurfaceRevision: number;
  authorizationEpoch: string | null;
  tokenGeneration: number;
  providerSubject: string | null;
}

export async function getCanonicalAuthorization(input: {
  mcpServerUuid: string;
  userId: string;
}): Promise<CanonicalAuthorizationSnapshot | undefined>;
```

```ts
// apps/backend/src/lib/metamcp/operation-executor.ts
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

export async function executeMcpOperation<T>(
  input: ExecuteMcpOperationInput<T>,
): Promise<T>;
```

When an effective OAuth user ID exists, call `getCanonicalAuthorization`; when it returns a snapshot, derive the non-secret principal key as `oauth:${credentialUuid}:${providerSubject ?? authorizationEpoch ?? "pending"}`. When there is no effective OAuth user or the lookup returns `undefined`, derive `static:${userId ?? "public"}:${mcpServerUuid}` and use the server/auth configuration revision for eligibility; absence of an OAuth row is not by itself an authorization failure.

## Global OAuth Execution Gate

Before dispatching Task 1, the lead agent must have the OAuth plan's independent `APPROVE` result and run:

```powershell
$required = @(
  'apps/backend/drizzle/0021_resilient_oauth_credentials.sql',
  'apps/backend/src/lib/oauth-upstream/credential-manager.ts',
  'apps/backend/src/lib/metamcp/operation-executor.ts'
)
$missing = $required | Where-Object { -not (Test-Path -LiteralPath $_) }
if ($missing.Count -gt 0) { throw "OAuth execution gate missing: $($missing -join ', ')" }
rg -n "export (type|interface) CanonicalAuthorizationState|export interface CanonicalAuthorizationSnapshot|export (async )?function getCanonicalAuthorization" apps/backend/src/lib/oauth-upstream/credential-manager.ts
rg -n "export interface ExecuteMcpOperationInput|export (async )?function executeMcpOperation" apps/backend/src/lib/metamcp/operation-executor.ts
corepack pnpm --filter backend exec vitest run src/lib/oauth-upstream/credential-manager.test.ts src/lib/metamcp/operation-executor.test.ts src/lib/metamcp/mcp-server-pool.test.ts
corepack pnpm --filter backend build
```

Expected: no missing paths, all five exports are printed, tests pass, and the backend build exits 0. Any failure stops catalog execution; do not create migration 0022 or dispatch Task 1.

## Review Focus

- A server returns page one and then repeats its cursor forever: Task 3 rejects the cycle and preserves the old catalog.
- Every eligible server has a successful empty catalog: Task 6 returns a healthy empty list rather than a retryable outage.
- Two source tools resolve to the same overridden name in different input orders: Task 5 omits both and produces byte-for-byte deterministic diagnostics.
- A stale tool was removed upstream immediately before a call: Task 7 returns the upstream error, schedules one refresh, and never retries or reroutes the call.
- A server update changes a low-entropy secret while all visible non-secret fields remain unchanged: Task 8 invalidates through the monotonic revision without hashing the secret value.

---

### Task 1: Catalog schema, migration, and repository

**Files:**

- Modify: `apps/backend/src/db/schema.ts` near `toolsTable` and `namespaceServerMappingsTable`
- Create: `apps/backend/src/db/repositories/tool-catalogs.repo.ts`
- Modify: `apps/backend/src/db/repositories/index.ts`
- Create: `apps/backend/src/db/repositories/__tests__/tool-catalogs.repo.test.ts`
- Create: `apps/backend/scripts/verify-tool-catalog-migration.mjs`
- Modify: `apps/backend/package.json`
- Modify: `pnpm-lock.yaml`
- Create: `apps/backend/drizzle/0022_persistent_tool_catalog.sql`
- Create: `apps/backend/drizzle/meta/0022_snapshot.json`
- Modify: `apps/backend/drizzle/meta/_journal.json`

**Interfaces:**

- Consumes: MCP SDK `Tool`; existing `db`, `pool`, `usersTable`, `namespacesTable`, and `mcpServersTable`.
- Produces: `ToolCatalogKey`, `CatalogRevisionMetadata`, `DatabaseToolCatalog`, `ToolCatalogRepository`, and singleton `toolCatalogsRepository`.

- [ ] **Step 1: Add the disposable PostgreSQL test dependency**

Run:

```powershell
corepack pnpm --filter backend add --save-dev @electric-sql/pglite
```

Expected: PASS and changes limited to the backend dev dependencies and `pnpm-lock.yaml`.

- [ ] **Step 2: Write the migration verifier before generating the migration**

Create `verify-tool-catalog-migration.mjs` with disposable PostgreSQL assertions for full JSON, successful-empty versus missing, uniqueness, and cascades:

```js
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { PGlite } from "@electric-sql/pglite";

const migrationDir = new URL("../drizzle/", import.meta.url);
const database = new PGlite();
try {
  for (const name of (await readdir(migrationDir))
    .filter((entry) => /^\d{4}_.*\.sql$/.test(entry))
    .sort()) {
    await database.exec(await readFile(new URL(name, migrationDir), "utf8"));
  }
  await database.exec(`
    INSERT INTO users (id, name, email) VALUES ('owner', 'Owner', 'owner@example.test');
    INSERT INTO namespaces (uuid, name, user_id) VALUES
      ('00000000-0000-4000-8000-000000000010', 'personal', 'owner');
    INSERT INTO mcp_servers (uuid, name, command, user_id) VALUES
      ('00000000-0000-4000-8000-000000000020', 'railway', 'node', 'owner');
    INSERT INTO tool_catalogs
      (user_id, principal_key, namespace_uuid, mcp_server_uuid, tools, state,
       catalog_hash, last_success_at, last_attempt_at, server_config_revision,
       auth_surface_revision, authorization_epoch, credential_generation)
    VALUES
      ('owner', 'user:owner', '00000000-0000-4000-8000-000000000010',
       '00000000-0000-4000-8000-000000000020',
       '[{"name":"deploy","title":"Deploy","inputSchema":{"type":"object","unevaluatedProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false},"execution":{"taskSupport":"optional"},"_meta":{"x-test":true}}]',
       'fresh', repeat('a', 64), now(), now(), repeat('b', 64), 3, 'epoch-1', 7);
  `);
  const row = (await database.query("SELECT tools FROM tool_catalogs")).rows[0];
  assert.equal(row.tools[0].outputSchema.type, "object");
  assert.equal(row.tools[0]._meta["x-test"], true);
  const projectionColumns = await database.query(`SELECT column_name
    FROM information_schema.columns
    WHERE table_name = 'tools' AND column_name IN ('title','output_schema','annotations')
    ORDER BY column_name`);
  assert.deepEqual(
    projectionColumns.rows.map(({ column_name }) => column_name),
    ["annotations", "output_schema", "title"],
  );
  await assert.rejects(
    database.exec(`INSERT INTO tool_catalogs
    (user_id, principal_key, namespace_uuid, mcp_server_uuid, tools, state,
     server_config_revision, auth_surface_revision, authorization_epoch, credential_generation)
    VALUES ('owner','user:owner','00000000-0000-4000-8000-000000000010',
      '00000000-0000-4000-8000-000000000020',NULL,'fresh',repeat('c',64),3,'epoch-1',7)`),
  );
  await database.exec(
    "DELETE FROM namespaces WHERE uuid='00000000-0000-4000-8000-000000000010'",
  );
  assert.equal(
    (await database.query("SELECT count(*)::int AS n FROM tool_catalogs"))
      .rows[0].n,
    0,
  );
  console.log(
    "PASS: tool catalog migration, constraints, JSON round-trip, and cascades",
  );
} finally {
  await database.close();
}
```

- [ ] **Step 3: Run the verifier and confirm the pre-migration failure**

Run:

```powershell
node apps/backend/scripts/verify-tool-catalog-migration.mjs
```

Expected: FAIL with PostgreSQL reporting that relation `tool_catalogs` does not exist.

- [ ] **Step 4: Add the Drizzle schema**

Add `toolCatalogStateEnum`, `config_revision` to the server and namespace-server mapping tables, and `title`, `output_schema`, and `annotations` to the existing `toolsTable` in the same schema change:

```ts
title: text("title"),
outputSchema: jsonb("output_schema").$type<Record<string, unknown> | null>(),
annotations: jsonb("annotations").$type<Record<string, unknown> | null>(),
```

Then add the catalog table:

```ts
export const toolCatalogsTable = pgTable(
  "tool_catalogs",
  {
    uuid: uuid("uuid").primaryKey().defaultRandom(),
    user_id: text("user_id").references(() => usersTable.id, {
      onDelete: "cascade",
    }),
    principal_key: text("principal_key").notNull(),
    namespace_uuid: uuid("namespace_uuid")
      .notNull()
      .references(() => namespacesTable.uuid, { onDelete: "cascade" }),
    mcp_server_uuid: uuid("mcp_server_uuid")
      .notNull()
      .references(() => mcpServersTable.uuid, { onDelete: "cascade" }),
    tools: jsonb("tools").$type<
      import("@modelcontextprotocol/sdk/types.js").Tool[] | null
    >(),
    state: toolCatalogStateEnum("state").notNull().default("missing"),
    catalog_hash: text("catalog_hash"),
    last_success_at: timestamp("last_success_at", { withTimezone: true }),
    last_attempt_at: timestamp("last_attempt_at", { withTimezone: true }),
    server_config_revision: text("server_config_revision").notNull(),
    auth_surface_revision: bigint("auth_surface_revision", {
      mode: "number",
    }).notNull(),
    authorization_epoch: text("authorization_epoch").notNull(),
    credential_generation: bigint("credential_generation", {
      mode: "number",
    }).notNull(),
    failure_count: integer("failure_count").notNull().default(0),
    next_refresh_at: timestamp("next_refresh_at", { withTimezone: true }),
    created_at: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    updated_at: timestamp("updated_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    unique("tool_catalogs_identity_unique").on(
      table.namespace_uuid,
      table.mcp_server_uuid,
      table.principal_key,
    ),
    index("tool_catalogs_namespace_idx").on(table.namespace_uuid),
    index("tool_catalogs_server_idx").on(table.mcp_server_uuid),
    index("tool_catalogs_user_idx").on(table.user_id),
    index("tool_catalogs_namespace_state_idx").on(
      table.namespace_uuid,
      table.state,
    ),
    sql`CONSTRAINT tool_catalogs_payload_state_check CHECK (
      (state = 'missing' AND tools IS NULL AND last_success_at IS NULL) OR
      (state IN ('fresh','stale','expired') AND tools IS NOT NULL AND last_success_at IS NOT NULL) OR
      state = 'invalidated'
    )`,
  ],
);
```

- [ ] **Step 5: Generate and inspect migration 0022**

Run:

```powershell
corepack pnpm --filter backend db:generate:dev -- --name persistent_tool_catalog
```

Expected: PASS and generation of `0022_persistent_tool_catalog.sql`, one snapshot, and one journal entry after the OAuth plan's `0021_resilient_oauth_credentials.sql`. Inspect the SQL and confirm it contains the enum, two revision columns, catalog table, unique constraint, indexes, FKs, check constraint, and the three additive `tools` projection columns. No later catalog task creates another migration.

- [ ] **Step 6: Write failing repository tests**

Create tests with an injected clock and mocked Drizzle store. Pin atomic replacement and failed-attempt preservation:

```ts
it("replaces the complete payload but recordAttempt preserves the LKG", async () => {
  await repo.replaceCompleteCatalog(key, [toolV1], "hash-v1", metadata, now);
  await repo.recordAttempt(key, metadata, new Date(now.getTime() + 60_000));
  expect((await repo.findByKey(key))?.tools).toEqual([toolV1]);
  await repo.replaceCompleteCatalog(key, [toolV2], "hash-v2", metadata, later);
  expect(await repo.findByKey(key)).toMatchObject({
    tools: [toolV2],
    catalog_hash: "hash-v2",
    failure_count: 0,
    next_refresh_at: null,
  });
});

it("stores a successful empty catalog rather than missing", async () => {
  await repo.replaceCompleteCatalog(key, [], emptyHash, metadata, now);
  expect(await repo.findByKey(key)).toMatchObject({
    tools: [],
    state: "fresh",
  });
});
```

```ts
it("isolates user, namespace, server, and principal keys", async () => {
  await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
  for (const other of [
    { ...key, namespaceUuid: otherNamespaceUuid },
    { ...key, mcpServerUuid: otherServerUuid },
    { ...key, principalKey: "oauth:credential-b:subject-b" },
  ]) {
    expect(await repo.findByKey(other)).toBeUndefined();
  }
});

it("records failure without replacing the successful payload", async () => {
  await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
  await repo.recordFailure(key, later, nextRefreshAt);
  expect(await repo.findByKey(key)).toMatchObject({
    tools: [toolV1],
    catalog_hash: "hash-a",
    failure_count: 1,
    next_refresh_at: nextRefreshAt,
  });
});

it("compare-and-set state cannot overwrite a concurrent replacement", async () => {
  await repo.replaceCompleteCatalog(key, [toolV2], "hash-new", metadata, later);
  await repo.updateDerivedState(key, "hash-old", "expired");
  expect(await repo.findByKey(key)).toMatchObject({
    state: "fresh",
    catalog_hash: "hash-new",
  });
});

it.each([
  ["key", () => repo.invalidateByKey(key)],
  ["namespace", () => repo.invalidateByNamespace(key.namespaceUuid)],
  ["server", () => repo.invalidateByServer(key.mcpServerUuid)],
  ["user", () => repo.invalidateByUser(metadata.userId!)],
  [
    "server and user",
    () => repo.invalidateByServerAndUser(key.mcpServerUuid, metadata.userId!),
  ],
])("invalidates by %s", async (_scope, invalidate) => {
  await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
  await invalidate();
  expect((await repo.findByKey(key))?.state).toBe("invalidated");
});

it("survives repository re-instantiation", async () => {
  await repo.replaceCompleteCatalog(key, [toolV1], "hash-a", metadata, now);
  const restarted = new ToolCatalogRepository(db);
  expect(await restarted.findByKey(key)).toMatchObject({ tools: [toolV1] });
});
```

- [ ] **Step 7: Run repository tests and confirm failure**

Run:

```powershell
corepack pnpm --filter backend exec vitest run src/db/repositories/__tests__/tool-catalogs.repo.test.ts
```

Expected: FAIL because `tool-catalogs.repo.ts` and its exports do not exist.

- [ ] **Step 8: Implement the repository contract**

Use exact exported types:

```ts
export type ToolCatalogKey = {
  namespaceUuid: string;
  mcpServerUuid: string;
  principalKey: string;
};

export type CatalogRevisionMetadata = {
  userId: string | null;
  serverConfigRevision: string;
  authSurfaceRevision: number;
  authorizationEpoch: string;
  credentialGeneration: number;
};

export class ToolCatalogRepository {
  constructor(database: typeof db = db);
  findByKey(key: ToolCatalogKey): Promise<DatabaseToolCatalog | undefined>;
  recordAttempt(
    key: ToolCatalogKey,
    metadata: CatalogRevisionMetadata,
    attemptedAt: Date,
  ): Promise<DatabaseToolCatalog>;
  replaceCompleteCatalog(
    key: ToolCatalogKey,
    tools: Tool[],
    catalogHash: string,
    metadata: CatalogRevisionMetadata,
    completedAt: Date,
  ): Promise<DatabaseToolCatalog>;
  recordFailure(
    key: ToolCatalogKey,
    attemptedAt: Date,
    nextRefreshAt: Date,
  ): Promise<void>;
  updateDerivedState(
    key: ToolCatalogKey,
    expectedCatalogHash: string,
    state: "stale" | "expired",
  ): Promise<void>;
  invalidateByKey(key: ToolCatalogKey): Promise<void>;
  invalidateByNamespace(namespaceUuid: string): Promise<void>;
  invalidateByServer(mcpServerUuid: string): Promise<void>;
  invalidateByUser(userId: string): Promise<void>;
  invalidateByServerAndUser(
    mcpServerUuid: string,
    userId: string,
  ): Promise<void>;
}
```

`replaceCompleteCatalog` must use one `INSERT ... ON CONFLICT DO UPDATE`; `recordAttempt` and `recordFailure` update only attempt/backoff fields. `updateDerivedState` uses `WHERE catalog_hash = expectedCatalogHash AND state <> 'invalidated'`, so a stale reader cannot overwrite a concurrent replacement or invalidation.

- [ ] **Step 9: Run Task 1 verification**

Run:

```powershell
corepack pnpm --filter backend exec vitest run src/db/repositories/__tests__/tool-catalogs.repo.test.ts
node apps/backend/scripts/verify-tool-catalog-migration.mjs
```

Expected: both PASS; verifier prints `PASS: tool catalog migration, constraints, JSON round-trip, and cascades`.

- [ ] **Step 10: Commit Task 1**

```powershell
git add apps/backend/src/db/schema.ts apps/backend/src/db/repositories/index.ts apps/backend/src/db/repositories/tool-catalogs.repo.ts apps/backend/src/db/repositories/__tests__/tool-catalogs.repo.test.ts apps/backend/scripts/verify-tool-catalog-migration.mjs apps/backend/package.json pnpm-lock.yaml apps/backend/drizzle
git commit -m "feat(catalog): add persistent tool catalog storage"
```

### Task 2: Feature flags, revisions, principal policy, and freshness state

**Files:**

- Create: `apps/backend/src/lib/metamcp/tool-catalog/config.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/config.test.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/revision.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/revision.test.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/policy.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/policy.test.ts`

**Interfaces:**

- Consumes: Task 1 `DatabaseToolCatalog`, server/mapping revisions, `serverRequiresForwardedHeaders`, and the required OAuth `CanonicalAuthorizationSnapshot`.
- Produces: `ToolCatalogConfig`, `resolveToolCatalogConfig`, `computeServerConfigRevision`, `hashCompleteTools`, `classifyCatalog`, and `buildCatalogIdentity`.

- [ ] **Step 1: Write failing configuration and policy tests**

```ts
it("defaults every behavioral flag off", () => {
  expect(resolveToolCatalogConfig({}, namespaceUuid)).toMatchObject({
    writesEnabled: false,
    readsEnabled: false,
    directRoutingEnabled: false,
    listChangedEnabled: false,
    freshMs: 300_000,
    hardHorizonMs: 86_400_000,
    discoveryTimeoutMs: 15_000,
  });
});

it.each([
  [0, "fresh"],
  [300_000, "fresh"],
  [300_001, "stale"],
  [86_400_000, "stale"],
  [86_400_001, "expired"],
])("classifies age %i as %s", (age, expected) => {
  expect(
    classifyCatalog(rowAtAge(age), canonical, revisions, now, config),
  ).toBe(expected);
});

it("makes terminal authorization ineligible regardless of row age", () => {
  expect(
    classifyCatalog(
      freshRow,
      { ...canonical, state: "REVOKED" },
      revisions,
      now,
      config,
    ),
  ).toBe("invalidated");
});
```

```ts
it("parses allowlists and falls back from invalid durations", () => {
  const env = {
    MCP_TOOL_CATALOG_READS_ENABLED: "true",
    MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST: `${namespaceUuid},${otherNamespaceUuid}`,
    MCP_TOOL_CATALOG_FRESH_MS: "not-a-number",
    MCP_TOOL_CATALOG_HARD_HORIZON_MS: "-1",
  };
  expect(resolveToolCatalogConfig(env, namespaceUuid)).toMatchObject({
    readsEnabled: true,
    freshMs: 300_000,
    hardHorizonMs: 86_400_000,
  });
  expect(resolveToolCatalogConfig(env, thirdNamespaceUuid).readsEnabled).toBe(
    false,
  );
});

it.each([
  [undefined, "missing"],
  [{ ...freshRow, tools: [] }, "fresh"],
  [{ ...freshRow, state: "invalidated" }, "invalidated"],
  [{ ...freshRow, server_config_revision: "old" }, "invalidated"],
  [
    { ...freshRow, auth_surface_revision: revisions.authSurfaceRevision - 1 },
    "invalidated",
  ],
  [{ ...freshRow, authorization_epoch: "old-epoch" }, "invalidated"],
])("classifies row %j as %s", (row, expected) => {
  expect(classifyCatalog(row, canonical, revisions, now, config)).toBe(
    expected,
  );
});

it("isolates principals and bypasses unstable forwarded identity", () => {
  expect(
    buildCatalogIdentity({
      namespaceUuid,
      serverUuid,
      userId: userA,
      canonical,
      requiresForwardedHeaders: false,
    }),
  ).toMatchObject({
    principalKey: `oauth:${canonical.credentialUuid}:${canonical.providerSubject}`,
  });
  expect(
    buildCatalogIdentity({
      namespaceUuid,
      serverUuid,
      userId: userB,
      canonical: { ...canonical, credentialUuid: "credential-b" },
      requiresForwardedHeaders: false,
    }),
  ).not.toEqual(
    buildCatalogIdentity({
      namespaceUuid,
      serverUuid,
      userId: userA,
      canonical,
      requiresForwardedHeaders: false,
    }),
  );
  expect(
    buildCatalogIdentity({
      namespaceUuid,
      serverUuid,
      userId: userA,
      canonical,
      requiresForwardedHeaders: true,
    }),
  ).toBe("bypass");
});
```

- [ ] **Step 2: Run tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/config.test.ts src/lib/metamcp/tool-catalog/revision.test.ts src/lib/metamcp/tool-catalog/policy.test.ts
```

Expected: FAIL with module-not-found errors for the three new modules.

- [ ] **Step 3: Implement exact flag parsing**

```ts
export interface ToolCatalogConfig {
  writesEnabled: boolean;
  readsEnabled: boolean;
  directRoutingEnabled: boolean;
  listChangedEnabled: boolean;
  freshMs: number;
  hardHorizonMs: number;
  discoveryTimeoutMs: number;
}

export function resolveToolCatalogConfig(
  env: NodeJS.ProcessEnv,
  namespaceUuid: string,
): ToolCatalogConfig;
```

Read exactly these variables:

```text
MCP_TOOL_CATALOG_WRITES_ENABLED=false
MCP_TOOL_CATALOG_READS_ENABLED=false
MCP_DIRECT_TOOL_ROUTING_ENABLED=false
MCP_TOOL_LIST_CHANGED_ENABLED=false
MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST=
MCP_TOOL_CATALOG_FRESH_MS=300000
MCP_TOOL_CATALOG_HARD_HORIZON_MS=86400000
MCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS=15000
```

An enabled behavior applies only when the comma-separated allowlist is empty or contains the exact namespace UUID.

- [ ] **Step 4: Implement canonical hashing without secret material**

```ts
export function computeServerConfigRevision(input: {
  serverRevision: number;
  mappingRevision: number;
  type: string;
  name: string;
  url: string | null;
  command: string | null;
  args: string[];
  forwardHeaders: Record<string, string>;
}): string {
  return sha256(
    stableJson({
      serverRevision: input.serverRevision,
      mappingRevision: input.mappingRevision,
      type: input.type,
      name: input.name,
      url: input.url,
      command: input.command,
      args: input.args,
      forwardedHeaderNames: Object.keys(input.forwardHeaders).sort(),
    }),
  );
}

export function hashCompleteTools(tools: Tool[]): string {
  return sha256(
    stableJson([...tools].sort((a, b) => a.name.localeCompare(b.name))),
  );
}
```

The stable serializer recursively sorts object keys but preserves array order except for the top-level tool-name sort. Never pass env values, header values, bearer tokens, or OAuth material into the revision function.

- [ ] **Step 5: Implement identity and state policy**

```ts
export type CatalogEligibility =
  | "fresh"
  | "stale"
  | "expired"
  | "invalidated"
  | "missing"
  | "bypass";

export interface CurrentCatalogRevisions {
  serverConfigRevision: string;
  authSurfaceRevision: number;
  authorizationEpoch: string;
}

export function buildCatalogIdentity(input: {
  namespaceUuid: string;
  serverUuid: string;
  userId: string | null;
  canonical: CanonicalAuthorizationSnapshot | undefined;
  requiresForwardedHeaders: boolean;
  stableForwardedPrincipalKey?: string;
}): ToolCatalogKey | "bypass";

export function classifyCatalog(
  row: DatabaseToolCatalog | undefined,
  canonical: CanonicalAuthorizationSnapshot | undefined,
  revisions: CurrentCatalogRevisions,
  now: Date,
  config: ToolCatalogConfig,
): CatalogEligibility;
```

OAuth states `PENDING`, `REAUTHORIZATION_REQUIRED`, and `REVOKED` are ineligible. An `AUTHORIZED` snapshot with a null epoch is invalid configuration and cannot read or write a catalog. Otherwise exact revision and epoch matches are mandatory; credential-generation differences alone do not invalidate. Static authentication uses the static principal key and stores `authorizationEpoch = static:${serverConfigRevision}:${authSurfaceRevision}`.

When `classifyCatalog` derives `stale` or `expired` from a row still persisted as `fresh`, the coordinator awaits `updateDerivedState(key, row.catalog_hash, derivedState)` before returning. The compare-and-set predicate prevents this bookkeeping write from reviving or downgrading a concurrently replaced/invalidated row.

- [ ] **Step 6: Run Task 2 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/config.test.ts src/lib/metamcp/tool-catalog/revision.test.ts src/lib/metamcp/tool-catalog/policy.test.ts
git add apps/backend/src/lib/metamcp/tool-catalog
git commit -m "feat(catalog): define catalog policy and feature flags"
```

Expected: all Task 2 tests PASS before commit.

### Task 3: Complete discovery, persistent backoff, and cross-process single-flight

**Files:**

- Create: `apps/backend/src/lib/metamcp/tool-catalog/discovery.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/discovery.test.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/coordinator.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/coordinator.test.ts`

**Interfaces:**

- Consumes: Tasks 1–2 repository/config/policy, PostgreSQL `pool`, MCP `ListToolsResultSchema`, and required OAuth executor.
- Produces: `discoverCompleteToolCatalog`, `ToolCatalogCoordinator`, `RefreshResult`, `CatalogUnavailableError`, and singleton `toolCatalogCoordinator`.

- [ ] **Step 1: Write failing complete-pagination tests**

```ts
it("commits only after every page succeeds", async () => {
  const requestPage = vi
    .fn()
    .mockResolvedValueOnce({ tools: [toolA], nextCursor: "page-2" })
    .mockResolvedValueOnce({ tools: [toolB] });
  await expect(
    discoverCompleteToolCatalog({ requestPage, deadlineAt: Date.now() + 1000 }),
  ).resolves.toEqual([toolA, toolB]);
  expect(requestPage).toHaveBeenNthCalledWith(
    1,
    undefined,
    expect.any(AbortSignal),
  );
  expect(requestPage).toHaveBeenNthCalledWith(
    2,
    "page-2",
    expect.any(AbortSignal),
  );
});

it("rejects a repeated cursor", async () => {
  const requestPage = vi
    .fn()
    .mockResolvedValue({ tools: [toolA], nextCursor: "same" });
  await expect(
    discoverCompleteToolCatalog({ requestPage, deadlineAt: Date.now() + 1000 }),
  ).rejects.toThrow("Repeated tools/list cursor");
});

it("aborts and rejects a page request that never settles", async () => {
  vi.useFakeTimers();
  const observedSignals: AbortSignal[] = [];
  const requestPage = vi.fn((_cursor, signal: AbortSignal) => {
    observedSignals.push(signal);
    return new Promise<ListToolsResult>(() => undefined);
  });
  const pending = discoverCompleteToolCatalog({
    requestPage,
    deadlineAt: Date.now() + 1_000,
  });
  const rejection = expect(pending).rejects.toBeInstanceOf(
    CatalogDiscoveryTimeoutError,
  );
  await vi.advanceTimersByTimeAsync(1_001);
  await rejection;
  expect(observedSignals[0].aborted).toBe(true);
  vi.useRealTimers();
});

it.each([
  [
    "invalid page",
    vi.fn().mockResolvedValue({ tools: [{ name: 42 }] }),
    ZodError,
  ],
  [
    "second page failure",
    vi
      .fn()
      .mockResolvedValueOnce({ tools: [toolA], nextCursor: "two" })
      .mockRejectedValueOnce(new Error("page two failed")),
    Error,
  ],
])(
  "rejects %s without returning partial tools",
  async (_name, requestPage, errorType) => {
    await expect(
      discoverCompleteToolCatalog({
        requestPage,
        deadlineAt: Date.now() + 1_000,
      }),
    ).rejects.toBeInstanceOf(errorType);
  },
);

it("returns a successful empty catalog", async () => {
  await expect(
    discoverCompleteToolCatalog({
      requestPage: vi.fn().mockResolvedValue({ tools: [] }),
      deadlineAt: Date.now() + 1_000,
    }),
  ).resolves.toEqual([]);
});
```

- [ ] **Step 2: Run discovery tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/discovery.test.ts
```

Expected: FAIL because `discoverCompleteToolCatalog` does not exist.

- [ ] **Step 3: Implement bounded discovery**

```ts
export async function discoverCompleteToolCatalog(input: {
  requestPage(
    cursor: string | undefined,
    signal: AbortSignal,
  ): Promise<ListToolsResult>;
  deadlineAt: number;
  signal?: AbortSignal;
}): Promise<Tool[]> {
  const seen = new Set<string>();
  const tools: Tool[] = [];
  let cursor: string | undefined;
  do {
    if (Date.now() >= input.deadlineAt || input.signal?.aborted)
      throw new CatalogDiscoveryTimeoutError();
    if (cursor && seen.has(cursor))
      throw new Error(`Repeated tools/list cursor: ${cursor}`);
    if (cursor) seen.add(cursor);
    const page = ListToolsResultSchema.parse(
      await withRemainingDeadline(
        (pageSignal) => input.requestPage(cursor, pageSignal),
        input.deadlineAt,
        input.signal,
      ),
    );
    tools.push(...page.tools);
    cursor = page.nextCursor;
  } while (cursor);
  return tools;
}

async function withRemainingDeadline<T>(
  start: (signal: AbortSignal) => Promise<T>,
  deadlineAt: number,
  parentSignal?: AbortSignal,
): Promise<T> {
  const remainingMs = deadlineAt - Date.now();
  if (remainingMs <= 0 || parentSignal?.aborted)
    throw new CatalogDiscoveryTimeoutError();
  const controller = new AbortController();
  const relayAbort = () => controller.abort(parentSignal?.reason);
  parentSignal?.addEventListener("abort", relayAbort, { once: true });
  let timeout: NodeJS.Timeout | undefined;
  try {
    const aborted = new Promise<never>((_resolve, reject) => {
      controller.signal.addEventListener(
        "abort",
        () => {
          const reason = controller.signal.reason;
          reject(
            reason instanceof Error
              ? reason
              : new CatalogDiscoveryTimeoutError(),
          );
        },
        { once: true },
      );
    });
    timeout = setTimeout(
      () => controller.abort(new CatalogDiscoveryTimeoutError()),
      remainingMs,
    );
    return await Promise.race([start(controller.signal), aborted]);
  } finally {
    if (timeout) clearTimeout(timeout);
    parentSignal?.removeEventListener("abort", relayAbort);
    controller.abort();
  }
}
```

- [ ] **Step 4: Write failing coordinator tests**

Pin every coordinator state and both single-flight layers:

```ts
it("returns stale immediately and launches one refresh", async () => {
  repository.findByKey.mockResolvedValue(staleRow);
  const first = await coordinator.getCatalog(source, { mode: "serve" });
  const second = await coordinator.getCatalog(source, { mode: "serve" });
  expect(first.tools).toEqual(staleRow.tools);
  expect(second.tools).toEqual(staleRow.tools);
  expect(executeMcpOperation).toHaveBeenCalledTimes(1);
});

it("returns fresh and successful-empty rows without upstream I/O", async () => {
  repository.findByKey.mockResolvedValue({ ...freshRow, tools: [] });
  await expect(
    coordinator.getCatalog(source, { mode: "serve" }),
  ).resolves.toEqual({
    tools: [],
    state: "fresh",
  });
  expect(executeMcpOperation).not.toHaveBeenCalled();
});

it("blocks missing catalogs until complete discovery commits", async () => {
  repository.findByKey.mockResolvedValueOnce(undefined);
  connected.client.request.mockResolvedValue({ tools: [toolA] });
  vi.mocked(executeMcpOperation).mockImplementation(({ attempt }) =>
    attempt(connected),
  );
  await expect(
    coordinator.getCatalog(source, { mode: "serve" }),
  ).resolves.toMatchObject({
    tools: [toolA],
    state: "fresh",
  });
  expect(repository.replaceCompleteCatalog).toHaveBeenCalledOnce();
});

it("retains stale LKG and persists exponential backoff on temporary failure", async () => {
  repository.findByKey.mockResolvedValue(staleRow);
  vi.mocked(executeMcpOperation).mockRejectedValue(
    new TemporaryUpstreamError(),
  );
  const result = await coordinator.getCatalog(source, { mode: "serve" });
  expect(result.tools).toEqual(staleRow.tools);
  await coordinator.flushRefresh(source.key);
  expect(repository.recordFailure).toHaveBeenCalledWith(
    source.key,
    expect.any(Date),
    new Date(now.getTime() + 5_000),
  );
  vi.mocked(executeMcpOperation).mockClear();
  repository.findByKey.mockResolvedValue({
    ...staleRow,
    failure_count: 1,
    next_refresh_at: new Date(now.getTime() + 5_000),
  });
  await coordinator.getCatalog(source, { mode: "serve" });
  expect(executeMcpOperation).not.toHaveBeenCalled();
});

it("shares one in-process refresh across concurrent callers", async () => {
  repository.findByKey.mockResolvedValue(undefined);
  connected.client.request.mockResolvedValue({ tools: [toolA] });
  vi.mocked(executeMcpOperation).mockImplementation(({ attempt }) =>
    attempt(connected),
  );
  await Promise.all([
    coordinator.forceRefresh(source),
    coordinator.forceRefresh(source),
    coordinator.forceRefresh(source),
  ]);
  expect(executeMcpOperation).toHaveBeenCalledTimes(1);
});

it("never commits a partial discovery", async () => {
  connected.client.request
    .mockResolvedValueOnce({ tools: [toolA], nextCursor: "two" })
    .mockRejectedValueOnce(new Error("upstream offline"));
  vi.mocked(executeMcpOperation).mockImplementation(({ attempt }) =>
    attempt(connected),
  );
  await expect(coordinator.forceRefresh(source)).rejects.toThrow(
    "upstream offline",
  );
  expect(repository.replaceCompleteCatalog).not.toHaveBeenCalled();
  expect(repository.recordFailure).toHaveBeenCalledOnce();
});

it("lets one cross-process lock owner discover while the loser reads its commit", async () => {
  lockClientA.query.mockResolvedValueOnce({ rows: [{ acquired: true }] });
  lockClientB.query.mockResolvedValueOnce({ rows: [{ acquired: false }] });
  repository.findByKey
    .mockResolvedValueOnce(undefined)
    .mockResolvedValueOnce(undefined)
    .mockResolvedValue({ ...freshRow, tools: [toolA] });
  connected.client.request.mockResolvedValue({ tools: [toolA] });
  vi.mocked(executeMcpOperation).mockImplementation(({ attempt }) =>
    attempt(connected),
  );
  await Promise.all([
    coordinatorA.forceRefresh(source),
    coordinatorB.forceRefresh(source),
  ]);
  expect(executeMcpOperation).toHaveBeenCalledTimes(1);
  expect(repository.replaceCompleteCatalog).toHaveBeenCalledTimes(1);
  expect(lockClientA.release).toHaveBeenCalledOnce();
  expect(lockClientB.release).toHaveBeenCalledOnce();
});
```

- [ ] **Step 5: Run coordinator tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/coordinator.test.ts
```

Expected: FAIL because `ToolCatalogCoordinator` does not exist.

- [ ] **Step 6: Implement coordinator interfaces and backoff**

```ts
export type CatalogSource = {
  key: ToolCatalogKey;
  params: ServerParameters;
  metadata: CatalogRevisionMetadata;
  serverConfigRevision: string;
  sessionId: string;
};

export type RefreshResult = {
  tools: Tool[];
  catalogHash: string;
  changed: boolean;
};

export class ToolCatalogCoordinator {
  getCatalog(
    source: CatalogSource,
    options: { mode: "serve" | "no-refresh" },
  ): Promise<{ tools: Tool[]; state: CatalogEligibility }>;
  forceRefresh(source: CatalogSource): Promise<RefreshResult>;
  scheduleRefresh(
    source: CatalogSource,
    reason: "stale" | "unknown_tool" | "scheduled",
  ): void;
  flushRefresh(key: ToolCatalogKey): Promise<void>;
}
```

Use an in-process `Map<string, Promise<RefreshResult>>`. Derive a signed 64-bit advisory key from the first eight SHA-256 bytes of `namespaceUuid\0serverUuid\0principalKey`. Hold a dedicated `pool.connect()` client and `pg_try_advisory_lock($1::bigint)` across attempt recording, complete discovery, atomic replacement/failure recording, and unlock in `finally`.

Run the complete page sequence inside one executor attempt so a safe executor retry restarts discovery at page one and cannot combine pages from different credential generations:

```ts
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
          { method: "tools/list", params: { cursor } },
          ListToolsResultSchema,
          {
            signal,
            timeout: Math.max(1, deadlineAt - Date.now()),
            maxTotalTimeout: Math.max(1, deadlineAt - Date.now()),
          },
        ),
    }),
});
```

Backoff is exactly:

```ts
const delayMs = Math.min(300_000, 5_000 * 2 ** Math.max(0, failureCount - 1));
```

Missing/expired/invalidated callers wait for the other lock owner by polling `findByKey` at 100 ms intervals until their discovery deadline. Stale background refresh skips when it does not own the lock.

- [ ] **Step 7: Run Task 3 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/discovery.test.ts src/lib/metamcp/tool-catalog/coordinator.test.ts
git add apps/backend/src/lib/metamcp/tool-catalog/discovery.ts apps/backend/src/lib/metamcp/tool-catalog/discovery.test.ts apps/backend/src/lib/metamcp/tool-catalog/coordinator.ts apps/backend/src/lib/metamcp/tool-catalog/coordinator.test.ts
git commit -m "feat(catalog): coordinate complete catalog refreshes"
```

Expected: all Task 3 tests PASS; test process exits without an open advisory-lock client.

### Task 4: Correct the asynchronous legacy tools projection

**Files:**

- Modify: `apps/backend/src/db/repositories/tools.repo.ts`
- Create: `apps/backend/src/db/repositories/__tests__/tools.repo.test.ts`
- Modify: `apps/backend/src/trpc/tools.impl.ts`
- Modify: `packages/zod-types/src/tools.zod.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/legacy-projection.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/legacy-projection.test.ts`
- Delete: `apps/backend/src/lib/metamcp/tools-sync-cache.ts`
- Delete: `apps/backend/src/lib/metamcp/tools-sync-cache.test.ts`
- Modify: `apps/backend/src/lib/metamcp/metamcp-proxy.ts` at the existing lines 358–396 projection block

**Interfaces:**

- Consumes: Task 3 complete successful catalog result.
- Produces: `LegacyToolProjection.enqueue(serverUuid, tools)`, `LegacyToolProjection.flush(serverUuid)`, and full-field administrative `ToolUpsertInput`.

- [ ] **Step 1: Write failing projection regression tests**

```ts
it("projects changed schemas even when names are unchanged", async () => {
  await projection.enqueue(serverUuid, [{ ...tool, description: "old" }]);
  await projection.enqueue(serverUuid, [
    {
      ...tool,
      description: "new",
      outputSchema: { type: "object", properties: { id: { type: "string" } } },
      annotations: { readOnlyHint: true },
    },
  ]);
  expect(repository.syncTools).toHaveBeenCalledTimes(2);
  expect(repository.syncTools.mock.calls[1][0].tools[0]).toMatchObject({
    description: "new",
    annotations: { readOnlyHint: true },
  });
});

it("deletes obsolete rows for a successful empty catalog", async () => {
  await projection.enqueue(serverUuid, []);
  expect(repository.syncTools).toHaveBeenCalledWith({
    mcpServerUuid: serverUuid,
    tools: [],
  });
});
```

```ts
it("projects one successful discovery exactly once", async () => {
  await catalogCoordinator.forceRefresh(source);
  await legacyToolProjection.flush(serverUuid);
  expect(repository.syncTools).toHaveBeenCalledTimes(1);
  expect(repository.syncTools).toHaveBeenCalledWith({
    mcpServerUuid: serverUuid,
    tools: [tool],
  });
});
```

- [ ] **Step 2: Run projection tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/legacy-projection.test.ts src/db/repositories/__tests__/tools.repo.test.ts
```

Expected: FAIL because full fields and `LegacyToolProjection` are absent.

- [ ] **Step 3: Consume the projection columns from migration 0022**

Do not generate a migration in this task. Task 1 already added nullable `title`, `output_schema`, and `annotations` columns to `toolsTable` and `0022_persistent_tool_catalog.sql`. Keep `tool_schema` as the full input schema without narrowing arbitrary JSON Schema keywords. Update Zod inputs to accept SDK fields:

```ts
export const ProjectedToolSchema = z.object({
  name: z.string(),
  title: z.string().optional(),
  description: z.string().optional(),
  inputSchema: z.record(z.string(), z.unknown()),
  outputSchema: z.record(z.string(), z.unknown()).optional(),
  annotations: z.record(z.string(), z.unknown()).optional(),
});
```

Verify schema ownership with `rg -n 'title: text\("title"\)|outputSchema: jsonb\("output_schema"\)|annotations: jsonb\("annotations"\)' apps/backend/src/db/schema.ts` and `rg -n 'ADD COLUMN "(title|output_schema|annotations)"' apps/backend/drizzle/0022_persistent_tool_catalog.sql`. Expected: both commands print all three columns and `Get-ChildItem apps/backend/drizzle/0022_*.sql` returns exactly one file.

- [ ] **Step 4: Fix repository semantics and remove both hash gates**

`ToolsRepository.syncTools({ tools: [] })` must call `deleteObsoleteTools(serverUuid, [])`. Upsert every projection field and update `updated_at`. Remove `ToolsSyncCache` imports from the proxy and TRPC implementation. The catalog commit is already the change boundary, so projection does not need a second hash.

Implement the per-server queue:

```ts
export class LegacyToolProjection {
  private tails = new Map<string, Promise<void>>();

  enqueue(mcpServerUuid: string, tools: Tool[]): Promise<void> {
    const previous = this.tails.get(mcpServerUuid) ?? Promise.resolve();
    const next = previous
      .then(async () => {
        const { upserted } = await toolsRepository.syncTools({
          mcpServerUuid,
          tools,
        });
        await projectNewNamespaceMappings(mcpServerUuid, upserted);
      })
      .finally(() => {
        if (this.tails.get(mcpServerUuid) === next)
          this.tails.delete(mcpServerUuid);
      });
    this.tails.set(mcpServerUuid, next);
    return next;
  }

  async flush(mcpServerUuid: string): Promise<void> {
    await (this.tails.get(mcpServerUuid) ?? Promise.resolve());
  }
}
```

`projectNewNamespaceMappings` inserts missing mappings for active namespace/server mappings with `ACTIVE`, but uses `ON CONFLICT DO NOTHING` so existing inactive statuses and overrides remain unchanged.

- [ ] **Step 5: Trigger projection only after catalog commit**

In Task 3 coordinator, after `replaceCompleteCatalog` resolves:

```ts
void legacyToolProjection.enqueue(source.key.mcpServerUuid, tools).catch(() => {
  logger.error("Administrative tool projection failed", {
    namespaceUuid: source.key.namespaceUuid,
    serverUuid: source.key.mcpServerUuid,
  });
});
```

Do not roll back or invalidate the complete catalog when this asynchronous projection fails.

- [ ] **Step 6: Run Task 4 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/legacy-projection.test.ts src/db/repositories/__tests__/tools.repo.test.ts
corepack pnpm --filter backend exec vitest run src/trpc
git add apps/backend/src/db apps/backend/src/trpc/tools.impl.ts apps/backend/src/lib/metamcp packages/zod-types/src/tools.zod.ts apps/backend/drizzle
git commit -m "fix(tools): project complete catalog changes"
```

Expected: tests PASS; `rg "toolsSyncCache" apps/backend/src` returns no matches.

### Task 5: Pure effective surface, deterministic collisions, and route index

**Files:**

- Create: `apps/backend/src/lib/metamcp/tool-catalog/effective-surface.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/effective-surface.test.ts`
- Modify: `apps/backend/src/lib/metamcp/metamcp-middleware/tool-overrides.functional.ts`
- Modify: `apps/backend/src/lib/metamcp/metamcp-middleware/filter-tools.functional.ts`

**Interfaces:**

- Consumes: raw complete catalogs and current namespace tool mappings.
- Produces: `resolveEffectiveToolSurface`, `EffectiveToolSurface`, `ToolRoute`, and `ToolCollision`.

- [ ] **Step 1: Write failing pure resolver tests**

```ts
it("omits every member of a collision independently of source order", () => {
  const forward = resolveEffectiveToolSurface([sourceA, sourceB]);
  const reverse = resolveEffectiveToolSurface([sourceB, sourceA]);
  expect(forward.tools).toEqual([]);
  expect(reverse.tools).toEqual([]);
  expect(forward.collisions).toEqual(reverse.collisions);
  expect(forward.collisions[0].effectiveName).toBe("railway__deploy");
  expect(
    forward.collisions[0].sources.map((source) => source.toolUuid),
  ).toEqual([toolAUuid, toolBUuid].sort());
});

it("keeps an explicitly configured unique alias", () => {
  const result = resolveEffectiveToolSurface([sourceWithAlias]);
  expect(result.tools.map((tool) => tool.name)).toEqual([
    "railway__deploy-production",
  ]);
  expect(result.routes.get("railway__deploy-production")).toMatchObject({
    serverUuid,
    upstreamName: "deploy",
  });
});
```

```ts
it("applies activation and every override field without corrupting nested names", () => {
  const result = resolveEffectiveToolSurface([
    {
      ...sourceA,
      tools: [
        {
          ...toolA,
          name: "child__deploy",
          title: "Old title",
          description: "Old description",
          annotations: { readOnlyHint: false },
        },
      ],
      mappings: [
        {
          toolName: "child__deploy",
          status: "ACTIVE",
          overrideName: "release",
          overrideTitle: "Release",
          overrideDescription: "Release safely",
          overrideAnnotations: { readOnlyHint: true },
        },
      ],
    },
  ]);
  expect(result.tools).toEqual([
    expect.objectContaining({
      name: "railway__release",
      title: "Release",
      description: "Release safely",
      annotations: { readOnlyHint: true },
    }),
  ]);
  expect(result.routes.get("railway__release")?.upstreamName).toBe(
    "child__deploy",
  );
});

it("drops inactive tools and accepts successful-empty sources", () => {
  const result = resolveEffectiveToolSurface([
    { ...sourceA, mappings: [{ toolName: toolA.name, status: "INACTIVE" }] },
    { ...sourceB, tools: [], mappings: [] },
  ]);
  expect(result).toMatchObject({ tools: [], collisions: [] });
});

it("isolates namespaces/users and sorts output stably", () => {
  const visible = resolveEffectiveToolSurface([sourceFor(userA, namespaceA)]);
  const otherUser = resolveEffectiveToolSurface([sourceFor(userB, namespaceA)]);
  const otherNamespace = resolveEffectiveToolSurface([
    sourceFor(userA, namespaceB),
  ]);
  expect(visible.hash).not.toBe(otherUser.hash);
  expect(visible.hash).not.toBe(otherNamespace.hash);
  expect(visible.tools.map(({ name }) => name)).toEqual(
    [...visible.tools.map(({ name }) => name)].sort(),
  );
});
```

- [ ] **Step 2: Run resolver tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/effective-surface.test.ts
```

Expected: FAIL because the resolver module is absent.

- [ ] **Step 3: Implement the pure resolver**

```ts
export type ToolRoute = {
  effectiveName: string;
  upstreamName: string;
  namespaceUuid: string;
  serverUuid: string;
  toolUuid?: string;
};

export type ToolCollision = {
  effectiveName: string;
  sources: Array<{
    serverUuid: string;
    toolUuid?: string;
    upstreamName: string;
  }>;
};

export type EffectiveToolSurface = {
  tools: Tool[];
  routes: ReadonlyMap<string, ToolRoute>;
  collisions: ToolCollision[];
  hash: string;
};

export function resolveEffectiveToolSurface(
  sources: RawCatalogSource[],
): EffectiveToolSurface;
```

For each source, prefix with `sanitizeName(serverName)`, drop inactive mappings, apply name/title/description/annotation overrides, then group by final effective name. Sort tools by effective name, collisions by effective name, and collision sources by `serverUuid`, `toolUuid`, then upstream name. Groups larger than one contribute no tool and no route.

- [ ] **Step 4: Make existing middleware delegate to shared pure helpers**

Export the read-time override/filter loading logic from the existing middleware files so both middleware compatibility paths and the new resolver use the same data. Do not keep two independent implementations of override merging or inactive-status interpretation.

- [ ] **Step 5: Run Task 5 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/effective-surface.test.ts src/lib/metamcp/metamcp-middleware
git add apps/backend/src/lib/metamcp/tool-catalog/effective-surface.ts apps/backend/src/lib/metamcp/tool-catalog/effective-surface.test.ts apps/backend/src/lib/metamcp/metamcp-middleware
git commit -m "feat(catalog): resolve effective tool surfaces"
```

Expected: all resolver and existing middleware tests PASS.

### Task 6: Catalog-backed list integration for MCP and OpenAPI

**Files:**

- Modify: `apps/backend/src/lib/metamcp/fetch-metamcp.ts`
- Modify: `apps/backend/src/lib/metamcp/fetch-metamcp.test.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/list-service.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/list-service.test.ts`
- Modify: `apps/backend/src/lib/metamcp/metamcp-proxy.ts` at `originalListToolsHandler`
- Modify: `apps/backend/src/routers/public-metamcp/openapi/handlers.ts` at `createOriginalListToolsHandler`
- Create: `apps/backend/src/routers/public-metamcp/openapi/handlers.test.ts`

**Interfaces:**

- Consumes: Tasks 2–5, required OAuth canonical state/executor, current mappings and request identity.
- Produces: `ToolCatalogListService.listTools(context, requestMeta)` shared by MCP and OpenAPI.

- [ ] **Step 1: Pin health-only eligibility**

Extend `fetch-metamcp.test.ts`:

```ts
it("returns an active server even when error_status is ERROR", async () => {
  databaseRows.push({ ...serverRow, status: "ACTIVE", error_status: "ERROR" });
  const servers = await getMcpServers(namespaceUuid);
  expect(servers[serverUuid]).toBeDefined();
  expect(servers[serverUuid].error_status).toBe("error");
});
```

- [ ] **Step 2: Write failing list-service tests**

```ts
it("serves a fresh catalog without upstream I/O", async () => {
  coordinator.getCatalog.mockResolvedValue({ tools: [tool], state: "fresh" });
  const result = await service.listTools(context, undefined);
  expect(result.tools).toHaveLength(1);
  expect(executeMcpOperation).not.toHaveBeenCalled();
});

it("returns healthy empty when at least one servable catalog is empty", async () => {
  coordinator.getCatalog.mockResolvedValue({ tools: [], state: "fresh" });
  await expect(service.listTools(context, undefined)).resolves.toEqual({
    tools: [],
  });
});

it("throws retryable error when no eligible catalog is servable", async () => {
  coordinator.getCatalog.mockRejectedValue(new TemporaryUpstreamError());
  await expect(service.listTools(context, undefined)).rejects.toMatchObject({
    retryable: true,
  });
});
```

```ts
it("serves stale LKG during a temporary refresh failure", async () => {
  coordinator.getCatalog.mockResolvedValue({ tools: [tool], state: "stale" });
  coordinator.scheduleRefresh.mockImplementation(() => undefined);
  await expect(service.listTools(context, undefined)).resolves.toMatchObject({
    tools: [expect.any(Object)],
  });
});

it.each(["invalidated", "expired"])(
  "excludes %s catalogs when bounded discovery fails",
  async (state) => {
    coordinator.getCatalog.mockRejectedValue(
      new CatalogUnavailableError(state),
    );
    await expect(service.listTools(context, undefined)).rejects.toMatchObject({
      retryable: true,
    });
  },
);

it("does not reuse another user or revision", async () => {
  repository.findByKey.mockImplementation(async (key) =>
    key.principalKey === userAPrincipal ? userARow : undefined,
  );
  await expect(
    service.listTools(userBContext, undefined),
  ).rejects.toBeInstanceOf(CatalogUnavailableError);
  repository.findByKey.mockResolvedValue({
    ...userARow,
    server_config_revision: "previous-revision",
  });
  await expect(
    service.listTools(userAContext, undefined),
  ).rejects.toBeInstanceOf(CatalogUnavailableError);
});

it("uses live discovery for unstable forwarded identity", async () => {
  serverRequiresForwardedHeaders.mockReturnValue(true);
  liveDiscovery.mockResolvedValue([tool]);
  await service.listTools(
    { ...context, clientRequestHeaders: { "x-tenant": "a" } },
    undefined,
  );
  expect(liveDiscovery).toHaveBeenCalledOnce();
  expect(repository.findByKey).not.toHaveBeenCalled();
  expect(repository.replaceCompleteCatalog).not.toHaveBeenCalled();
});

it("reports collisions and appends admin tools after resolving the effective surface", async () => {
  resolver.mockReturnValue({
    tools: [],
    routes: new Map(),
    collisions: [collision],
    hash: collisionHash,
  });
  getAdminToolsForMcp.mockReturnValue([adminTool]);
  const result = await service.listTools(adminContext, undefined);
  expect(configurationDiagnostics.reportCollision).toHaveBeenCalledWith(
    collision,
  );
  expect(result.tools).toEqual([adminTool]);
});
```

- [ ] **Step 3: Run list tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/fetch-metamcp.test.ts src/lib/metamcp/tool-catalog/list-service.test.ts src/routers/public-metamcp/openapi/handlers.test.ts
```

Expected: health-only test FAILS because `getMcpServers` filters `ERROR`; new modules fail to import.

- [ ] **Step 4: Remove `error_status` from eligibility and implement list service**

Delete only this predicate from `getMcpServers`:

```ts
eq(mcpServersTable.error_status, McpServerErrorStatusEnum.enum.NONE);
```

Retain `error_status` in returned `ServerParameters` for reporting. Implement:

```ts
export class ToolCatalogListService {
  async listTools(
    context: MetaMCPHandlerContext,
    requestMeta: Record<string, unknown> | undefined,
  ): Promise<ListToolsResult>;
}
```

For each currently active mapping, load canonical authorization, build identity and revisions, consult the coordinator, collect raw sources, and call `resolveEffectiveToolSurface`. Track `servableCatalogCount` separately from `tools.length`; if it is zero and at least one eligible server failed, throw `CatalogUnavailableError` instead of returning `{tools: []}`.

- [ ] **Step 5: Switch MCP and OpenAPI handlers behind flags**

In both list handlers:

```ts
const flags = resolveToolCatalogConfig(process.env, context.namespaceUuid);
if (flags.readsEnabled) {
  return toolCatalogListService.listTools(context, request.params?._meta);
}
return liveListToolsHandler(request, context, {
  writeCatalogs: flags.writesEnabled,
});
```

The live path writes only after complete pagination and must use the coordinator repository method rather than the legacy projection block. OpenAPI must use the same complete pagination behavior as MCP.

- [ ] **Step 6: Run Task 6 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/fetch-metamcp.test.ts src/lib/metamcp/tool-catalog/list-service.test.ts src/routers/public-metamcp/openapi/handlers.test.ts
git add apps/backend/src/lib/metamcp/fetch-metamcp.ts apps/backend/src/lib/metamcp/fetch-metamcp.test.ts apps/backend/src/lib/metamcp/metamcp-proxy.ts apps/backend/src/lib/metamcp/tool-catalog/list-service.ts apps/backend/src/lib/metamcp/tool-catalog/list-service.test.ts apps/backend/src/routers/public-metamcp/openapi
git commit -m "feat(catalog): serve catalog-backed tool lists"
```

Expected: tests PASS in both flag-off live mode and flag-on catalog mode.

### Task 7: Direct catalog routing for MCP and OpenAPI tool calls

**Files:**

- Create: `apps/backend/src/lib/metamcp/tool-catalog/call-service.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/call-service.test.ts`
- Modify: `apps/backend/src/lib/metamcp/metamcp-proxy.ts` at `originalCallToolHandler`
- Modify: `apps/backend/src/routers/public-metamcp/openapi/handlers.ts` at `createOriginalCallToolHandler`
- Modify: `apps/backend/src/lib/metamcp/metamcp-middleware/tool-identity.ts`

**Interfaces:**

- Consumes: Task 5 route index, Task 6 current eligibility resolution, and required OAuth executor.
- Produces: `ToolCatalogCallService.callTool(request, context)`.

- [ ] **Step 1: Write failing direct-routing tests**

```ts
it("targets one server without global tools/list discovery", async () => {
  surfaceResolver.resolveRoute.mockResolvedValue({
    effectiveName: "railway__deploy",
    upstreamName: "deploy",
    namespaceUuid,
    serverUuid: railwayUuid,
  });
  await service.callTool(request, context);
  expect(executeMcpOperation).toHaveBeenCalledOnce();
  expect(vi.mocked(executeMcpOperation).mock.calls[0][0].serverUuid).toBe(
    railwayUuid,
  );
  expect(
    upstreamRequests.filter((entry) => entry.method === "tools/list"),
  ).toEqual([]);
});

it("schedules refresh but never retries an unknown stale tool", async () => {
  vi.mocked(executeMcpOperation).mockRejectedValue(
    new McpError(ErrorCode.InvalidParams, "Unknown tool"),
  );
  await expect(service.callTool(request, context)).rejects.toMatchObject({
    code: ErrorCode.InvalidParams,
  });
  expect(coordinator.scheduleRefresh).toHaveBeenCalledOnce();
  expect(executeMcpOperation).toHaveBeenCalledOnce();
});
```

```ts
it.each([
  [
    "inactive mapping",
    { mappingStatus: "INACTIVE", authorizationState: "AUTHORIZED" },
  ],
  [
    "terminal authorization",
    { mappingStatus: "ACTIVE", authorizationState: "REVOKED" },
  ],
])("rejects %s before upstream I/O", async (_name, eligibility) => {
  loadCurrentEligibility.mockResolvedValue(eligibility);
  await expect(service.callTool(request, context)).rejects.toBeInstanceOf(
    ToolRouteIneligibleError,
  );
  expect(executeMcpOperation).not.toHaveBeenCalled();
});

it("routes an alias to its original upstream name", async () => {
  surfaceResolver.resolveRoute.mockResolvedValue({
    effectiveName: "railway__release",
    upstreamName: "deploy",
    namespaceUuid,
    serverUuid: railwayUuid,
  });
  await service.callTool(
    { ...request, params: { ...request.params, name: "railway__release" } },
    context,
  );
  expect(upstreamRequests[0].params.name).toBe("deploy");
});

it("rejects collisions and permission loss without falling back", async () => {
  surfaceResolver.resolveRoute.mockRejectedValueOnce(
    new ToolNameCollisionError("railway__deploy"),
  );
  await expect(service.callTool(request, context)).rejects.toBeInstanceOf(
    ToolNameCollisionError,
  );
  loadCurrentEligibility.mockResolvedValueOnce({ permission: "denied" });
  await expect(service.callTool(request, context)).rejects.toBeInstanceOf(
    ToolRouteIneligibleError,
  );
  expect(executeMcpOperation).not.toHaveBeenCalled();
  expect(secondServer.client.request).not.toHaveBeenCalled();
});
```

- [ ] **Step 2: Run direct-routing tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/call-service.test.ts
```

Expected: FAIL because `ToolCatalogCallService` is absent.

- [ ] **Step 3: Implement direct call service**

```ts
export class ToolCatalogCallService {
  async callTool(
    request: CallToolRequest,
    context: MetaMCPHandlerContext,
  ): Promise<CallToolResult>;
}
```

The method reloads current mapping and canonical authorization, resolves exactly one route from a currently eligible catalog, obtains only that server's parameters, and lets the shared executor acquire the credential-aware session:

```ts
executeMcpOperation({
  operation: "tools/call",
  sessionId: context.sessionId,
  namespaceUuid: context.namespaceUuid,
  serverUuid: route.serverUuid,
  params,
  deadlineAt: Date.now() + maxTotalTimeout,
  retryOnTransportLoss: false,
  attempt: (connected) =>
    connected.client.request(
      {
        method: "tools/call",
        params: {
          name: route.upstreamName,
          arguments: request.params.arguments ?? {},
          _meta: request.params._meta,
        },
      },
      CompatibilityCallToolResultSchema,
      requestOptions,
    ),
});
```

On `McpError` with `ErrorCode.InvalidParams`, schedule refresh for that catalog and rethrow unchanged. Do not retry ambiguous or non-idempotent calls.

- [ ] **Step 4: Integrate behind the direct-routing flag**

Both MCP and OpenAPI handlers use `ToolCatalogCallService` only when `MCP_DIRECT_TOOL_ROUTING_ENABLED` is effective for the namespace. Preserve the existing middleware order: audit, active-tool filter, override-name reversal, then call service.

- [ ] **Step 5: Run Task 7 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/call-service.test.ts src/lib/metamcp/metamcp-middleware/audit-requests.functional.test.ts src/routers/public-metamcp/openapi/handlers.test.ts
git add apps/backend/src/lib/metamcp/tool-catalog/call-service.ts apps/backend/src/lib/metamcp/tool-catalog/call-service.test.ts apps/backend/src/lib/metamcp/metamcp-proxy.ts apps/backend/src/lib/metamcp/metamcp-middleware/tool-identity.ts apps/backend/src/routers/public-metamcp/openapi/handlers.ts
git commit -m "feat(catalog): route tool calls directly"
```

Expected: direct-route tests PASS and audit identity still records the selected server.

### Task 8: Invalidation hooks and `tools/list_changed`

**Files:**

- Create: `apps/backend/src/lib/metamcp/tool-catalog/events.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/events.test.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/authorization-lifecycle.ts`
- Create: `apps/backend/src/lib/metamcp/tool-catalog/authorization-lifecycle.test.ts`
- Modify: `apps/backend/src/lib/metamcp/metamcp-proxy.ts` at server capabilities and cleanup
- Modify: `apps/backend/src/lib/metamcp/operation-executor.ts` at terminal-result handling
- Modify: `apps/backend/src/lib/metamcp/operation-executor.test.ts`
- Modify: `apps/backend/src/trpc/mcp-servers.impl.ts`
- Modify: `apps/backend/src/trpc/mcp-servers.impl.test.ts`
- Modify: `apps/backend/src/trpc/namespaces.impl.ts`
- Create: `apps/backend/src/trpc/namespaces.impl.test.ts`
- Modify: `apps/backend/src/trpc/oauth.impl.ts` at explicit revoke/disconnect handling
- Modify: `apps/backend/src/trpc/oauth.impl.test.ts`

**Interfaces:**

- Consumes: catalog repository invalidation API, effective list service in `no-refresh` mode, canonical `getCanonicalAuthorization`, and the sibling OAuth plan's injected `OAuthRefreshCoordinator.markTerminal(TerminalAuthorizationInput)` contract. Task 8 never writes terminal authorization through `OAuthSessionsRepository`.
- Produces: `ToolCatalogEvents.emitChanged`, `subscribe`, `CatalogAuthorizationLifecycle.markTerminal`, and synchronous invalidation at every configuration/auth mutation seam.

- [ ] **Step 1: Write failing event tests**

```ts
it("notifies exactly once when the effective hash changes", async () => {
  const unsubscribe = events.subscribe(namespaceUuid, listener);
  events.emitChanged(namespaceUuid);
  events.emitChanged(namespaceUuid);
  await flushPromises();
  expect(sendToolListChanged).toHaveBeenCalledOnce();
  unsubscribe();
});

it("does not notify after cleanup", async () => {
  unsubscribe();
  events.emitChanged(namespaceUuid);
  await flushPromises();
  expect(sendToolListChanged).not.toHaveBeenCalled();
});

it.each([
  ["unchanged effective hash", true, "hash-a", "hash-a", 0],
  ["notifications disabled", false, "hash-a", "hash-b", 0],
  ["changed effective hash", true, "hash-a", "hash-b", 1],
] as const)(
  "%s sends the expected notification count",
  async (_case, enabled, previousHash, nextHash, expectedCalls) => {
    const harness = createNotificationHarness({
      enabled,
      previousHash,
      listResult: { hash: nextHash, tools: [railwayTool] },
    });
    harness.events.emitChanged(namespaceUuid);
    await harness.flush();
    expect(harness.sendToolListChanged).toHaveBeenCalledTimes(expectedCalls);
  },
);

it("retains the previous hash when recomputation fails", async () => {
  const harness = createNotificationHarness({
    enabled: true,
    previousHash: "hash-a",
    listResults: [
      new Error("database unavailable"),
      { hash: "hash-b", tools: [] },
    ],
  });
  harness.events.emitChanged(namespaceUuid);
  await harness.flush();
  expect(harness.sendToolListChanged).not.toHaveBeenCalled();
  expect(harness.currentHash()).toBe("hash-a");

  harness.events.emitChanged(namespaceUuid);
  await harness.flush();
  expect(harness.sendToolListChanged).toHaveBeenCalledOnce();
  expect(harness.currentHash()).toBe("hash-b");
});
```

Implement `createNotificationHarness` in the test file with a real
`ToolCatalogEvents`, a queued `listTools(..., { mode: "no-refresh" })` mock, and
the server-side subscription adapter exported from `events.ts`; do not test a
second copy of the coalescing logic.

- [ ] **Step 2: Write failing mutation-hook tests**

```ts
it("invalidates every principal after a server configuration change", async () => {
  await mcpServersImplementations.update(
    { uuid: serverUuid, name: "Railway renamed" },
    userId,
  );
  expect(toolCatalogsRepository.invalidateByServer).toHaveBeenCalledWith(
    serverUuid,
  );
  expect(toolCatalogEvents.emitChanged).toHaveBeenCalledWith(namespaceUuid);
});

it("bumps auth_surface_revision for a low-entropy secret without hashing it", async () => {
  serverStore.seed({ uuid: serverUuid, bearerToken: "0" });
  await oauthSessionStore.seed({
    uuid: credentialUuid,
    mcpServerUuid: serverUuid,
    userId,
    authSurfaceRevision: 7,
  });

  await mcpServersImplementations.update(
    { uuid: serverUuid, bearerToken: "1" },
    userId,
  );

  expect(await oauthSessionStore.get(credentialUuid)).toMatchObject({
    authSurfaceRevision: 8,
  });
  expect(oauthSessionsRepository.bumpAuthSurfaceForServer).toHaveBeenCalledWith(
    serverUuid,
  );
  expect(toolCatalogsRepository.invalidateByServer).toHaveBeenCalledWith(
    serverUuid,
  );
  expect(computeServerConfigRevision).toHaveBeenCalledWith(
    expect.not.objectContaining({ bearerToken: expect.anything() }),
  );
  expect(JSON.stringify(computeServerConfigRevision.mock.calls)).not.toContain(
    '"1"',
  );
});

it.each([
  ["namespace membership removal", () => updateNamespaceWithoutServer()],
  ["server deactivation", () => updateServerStatus("INACTIVE")],
  ["server reactivation", () => updateServerStatus("ACTIVE")],
] as const)("invalidates the tuple on %s", async (_case, mutate) => {
  await mutate();
  expect(toolCatalogsRepository.invalidateByKey).toHaveBeenCalledWith({
    namespaceUuid,
    mcpServerUuid: serverUuid,
    principalKey,
  });
  expect(toolCatalogEvents.emitChanged).toHaveBeenCalledWith(namespaceUuid);
});

it("does not revive catalog JSON when a server is reactivated", async () => {
  await updateServerStatus("INACTIVE");
  await updateServerStatus("ACTIVE");
  expect(toolCatalogsRepository.replaceCompleteCatalog).not.toHaveBeenCalled();
  const row = await toolCatalogsRepository.findByKey(catalogKey);
  expect(row?.state).toBe("invalidated");
  expect(classifyCatalog(row, canonical, revisions, now, config)).toBe(
    "invalidated",
  );
});

it.each([
  [
    "redirect URI",
    () =>
      oauthSessionsRepository.updateRedirectUri(
        credentialUuid,
        "https://new.example/callback",
      ),
  ],
  [
    "client ID",
    () =>
      oauthSessionsRepository.updateClientRegistration(credentialUuid, {
        clientId: "new-client",
      }),
  ],
  [
    "provider subject",
    () =>
      oauthSessionsRepository.updateProviderSubject(
        credentialUuid,
        "subject-2",
      ),
  ],
  [
    "authorization epoch",
    () =>
      oauthSessionsRepository.beginAuthorizationEpoch(
        credentialUuid,
        "epoch-2",
      ),
  ],
  ["credential deletion", () => oauthSessionsRepository.delete(credentialUuid)],
] as const)(
  "invalidates user catalogs after OAuth %s mutation",
  async (_case, mutate) => {
    await mutate();
    expect(
      toolCatalogsRepository.invalidateByServerAndUser,
    ).toHaveBeenCalledWith(serverUuid, userId);
    expect(toolCatalogEvents.emitChanged).toHaveBeenCalledWith(namespaceUuid);
  },
);

const terminalInput: TerminalAuthorizationInput = {
  key: {
    credentialUuid,
    mcpServerUuid: serverUuid,
    userId,
  },
  observedGeneration: 7,
  deadlineAt: Date.now() + 5_000,
  reason: "revoked",
};

it("invalidates only after the coordinator wins the terminal CAS", async () => {
  refreshCoordinator.markTerminal.mockResolvedValue({
    kind: "terminal",
    credential: authorizedCredential({
      uuid: credentialUuid,
      authorization_state: "REAUTHORIZATION_REQUIRED",
      token_generation: 7,
    }),
    error: oauthError("reauthorization_required"),
  });

  await expect(
    authorizationLifecycle.markTerminal(terminalInput),
  ).resolves.toMatchObject({ kind: "terminal" });

  expect(refreshCoordinator.markTerminal).toHaveBeenCalledWith(terminalInput);
  expect(toolCatalogsRepository.invalidateByServerAndUser).toHaveBeenCalledWith(
    serverUuid,
    userId,
  );
  expect(toolCatalogEvents.emitChanged).toHaveBeenCalledWith(namespaceUuid);
});

it("reloads canonical state after already_current and keeps an authorized winner", async () => {
  refreshCoordinator.markTerminal.mockResolvedValue({
    kind: "already_current",
    credential: authorizedCredential({ token_generation: 8 }),
  });
  getCanonicalAuthorization.mockResolvedValue({
    ...canonical,
    state: "AUTHORIZED",
    tokenGeneration: 8,
  });

  await expect(
    authorizationLifecycle.markTerminal(terminalInput),
  ).resolves.toMatchObject({ kind: "already_current" });

  expect(getCanonicalAuthorization).toHaveBeenCalledWith({
    mcpServerUuid: serverUuid,
    userId,
  });
  expect(
    toolCatalogsRepository.invalidateByServerAndUser,
  ).not.toHaveBeenCalled();
  expect(toolCatalogEvents.emitChanged).not.toHaveBeenCalled();
});

it("invalidates when already_current reloads a terminal canonical state", async () => {
  refreshCoordinator.markTerminal.mockResolvedValue({
    kind: "already_current",
    credential: authorizedCredential({
      authorization_state: "REAUTHORIZATION_REQUIRED",
      token_generation: 8,
    }),
  });
  getCanonicalAuthorization.mockResolvedValue({
    ...canonical,
    state: "REAUTHORIZATION_REQUIRED",
    tokenGeneration: 8,
  });

  await authorizationLifecycle.markTerminal(terminalInput);

  expect(toolCatalogsRepository.invalidateByServerAndUser).toHaveBeenCalledWith(
    serverUuid,
    userId,
  );
  expect(toolCatalogEvents.emitChanged).toHaveBeenCalledWith(namespaceUuid);
});

it("preserves temporary failure without claiming revocation", async () => {
  const error = oauthError("temporary_upstream_failure");
  refreshCoordinator.markTerminal.mockResolvedValue({
    kind: "temporary_failure",
    error,
  });

  await expect(
    authorizationLifecycle.markTerminal(terminalInput),
  ).resolves.toEqual({ kind: "temporary_failure", error });

  expect(getCanonicalAuthorization).not.toHaveBeenCalled();
  expect(
    toolCatalogsRepository.invalidateByServerAndUser,
  ).not.toHaveBeenCalled();
  expect(toolCatalogEvents.emitChanged).not.toHaveBeenCalled();
});

it.each([
  ["tool activation", () => updateToolStatus(toolUuid, "ACTIVE")],
  [
    "tool override",
    () => updateToolOverrides(toolUuid, { name: "railway_deploy" }),
  ],
] as const)(
  "emits but preserves raw catalogs for %s",
  async (_case, mutate) => {
    await mutate();
    expect(toolCatalogEvents.emitChanged).toHaveBeenCalledWith(namespaceUuid);
    expect(toolCatalogsRepository.invalidateByKey).not.toHaveBeenCalled();
  },
);

it("does not invalidate on a token-only refresh", async () => {
  await oauthSessionsRepository.rotateTokens(credentialUuid, {
    accessToken: "access-2",
    refreshToken: "refresh-2",
    authorizationEpoch: "epoch-1",
    authSurfaceRevision: 7,
  });
  expect(
    toolCatalogsRepository.invalidateByServerAndUser,
  ).not.toHaveBeenCalled();
  expect(toolCatalogEvents.emitChanged).not.toHaveBeenCalled();
});

it("fails the mutation when security invalidation fails", async () => {
  toolCatalogsRepository.invalidateByServer.mockRejectedValueOnce(
    new Error("catalog database unavailable"),
  );
  await expect(
    mcpServersImplementations.update(
      { uuid: serverUuid, bearerToken: "1" },
      userId,
    ),
  ).rejects.toThrow("catalog database unavailable");
  expect(toolCatalogEvents.emitChanged).not.toHaveBeenCalled();
});
```

- [ ] **Step 3: Run invalidation tests and confirm failure**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/events.test.ts src/lib/metamcp/tool-catalog/authorization-lifecycle.test.ts src/lib/metamcp/operation-executor.test.ts src/trpc/mcp-servers.impl.test.ts src/trpc/namespaces.impl.test.ts src/trpc/oauth.impl.test.ts
```

Expected: FAIL because events and invalidation calls are absent.

- [ ] **Step 4: Implement the event bus and server notification**

```ts
export class ToolCatalogEvents {
  emitChanged(namespaceUuid: string): void;
  subscribe(
    namespaceUuid: string,
    listener: () => Promise<void> | void,
  ): () => void;
}
```

Implement the catalog-aware terminal adapter with the coordinator injected; it
must not import a terminal CAS/write method from the OAuth repository:

```ts
export class CatalogAuthorizationLifecycle {
  constructor(
    private readonly refreshCoordinator: OAuthRefreshCoordinator,
    private readonly catalogs: ToolCatalogRepository,
    private readonly events: ToolCatalogEvents,
    private readonly getCanonical: typeof getCanonicalAuthorization,
    private readonly listNamespaceUuids: (
      mcpServerUuid: string,
      userId: string,
    ) => Promise<string[]>,
  ) {}

  async markTerminal(
    input: TerminalAuthorizationInput,
  ): Promise<TerminalAuthorizationResult> {
    const result = await this.refreshCoordinator.markTerminal(input);
    if (result.kind === "temporary_failure") return result;

    let catalogIsIneligible = result.kind === "terminal";
    if (result.kind === "already_current") {
      const canonical = await this.getCanonical({
        mcpServerUuid: input.key.mcpServerUuid,
        userId: input.key.userId,
      });
      catalogIsIneligible = canonical?.state !== "AUTHORIZED";
    }
    if (!catalogIsIneligible) return result;

    await this.catalogs.invalidateByServerAndUser(
      input.key.mcpServerUuid,
      input.key.userId,
    );
    const namespaces = await this.listNamespaceUuids(
      input.key.mcpServerUuid,
      input.key.userId,
    );
    for (const namespaceUuid of new Set(namespaces))
      this.events.emitChanged(namespaceUuid);
    return result;
  }
}
```

Inject this adapter into the sibling executor's second-401 path and the explicit
revoke/disconnect action in `oauth.impl.ts`. A `terminal` result has already won
the coordinator CAS and closed credential transports before catalog
invalidation. `already_current` always reloads canonical state: an authorized
newer generation continues without catalog invalidation, while a terminal,
pending, or deleted canonical row invalidates. `temporary_failure` is returned
unchanged to the owning caller, which surfaces its safe error and must not emit
or claim revocation.

Advertise:

```ts
capabilities: { prompts: {}, resources: {}, tools: { listChanged: true } }
```

Each `createServer()` instance records the hash of its most recently returned effective list. On an event, call `listTools(..., {mode: "no-refresh"})`; only a different complete effective hash invokes `await server.sendToolListChanged()`. Coalesce concurrent events into one recomputation. Invoke the unsubscribe function inside `cleanup()`.

- [ ] **Step 5: Add synchronous invalidation hooks**

Apply these exact rules:

- `mcpServersImplementations.update`: increment `config_revision`, invalidate all rows for the server after the DB update and before reporting success, then emit for every affected namespace.
- `mcpServersImplementations.delete`: rely on FK cascade and emit for affected namespaces captured before deletion.
- `namespacesImplementations.update`: diff old/new server membership; invalidate removed and changed tuple rows, increment mapping revisions, emit once.
- `updateServerStatus`: setting `INACTIVE` invalidates the tuple; either status transition increments mapping revision and emits.
- `updateToolStatus` and `updateToolOverrides`: retain raw catalogs and emit.
- OAuth terminal state is requested only through `CatalogAuthorizationLifecycle.markTerminal`, which delegates to `OAuthRefreshCoordinator.markTerminal`; invalidate only for `terminal` or an `already_current` result whose reloaded canonical state is no longer `AUTHORIZED`.
- OAuth deletion, new auth epoch, redirect/client/subject/auth-surface mutation: invalidate server/user rows and emit affected namespaces.
- OAuth token-only refresh with unchanged epoch and auth-surface revision: do not invalidate or emit.

If invalidation fails, the mutation fails rather than returning a successful security-sensitive change with an eligible stale catalog.

- [ ] **Step 6: Run Task 8 verification and commit**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/events.test.ts src/lib/metamcp/tool-catalog/authorization-lifecycle.test.ts src/lib/metamcp/operation-executor.test.ts src/trpc/mcp-servers.impl.test.ts src/trpc/namespaces.impl.test.ts src/trpc/oauth.impl.test.ts
git add apps/backend/src/lib/metamcp/tool-catalog/events.ts apps/backend/src/lib/metamcp/tool-catalog/events.test.ts apps/backend/src/lib/metamcp/tool-catalog/authorization-lifecycle.ts apps/backend/src/lib/metamcp/tool-catalog/authorization-lifecycle.test.ts apps/backend/src/lib/metamcp/metamcp-proxy.ts apps/backend/src/lib/metamcp/operation-executor.ts apps/backend/src/lib/metamcp/operation-executor.test.ts apps/backend/src/trpc/mcp-servers.impl.ts apps/backend/src/trpc/mcp-servers.impl.test.ts apps/backend/src/trpc/namespaces.impl.ts apps/backend/src/trpc/namespaces.impl.test.ts apps/backend/src/trpc/oauth.impl.ts apps/backend/src/trpc/oauth.impl.test.ts
git commit -m "feat(catalog): invalidate and notify tool changes"
```

Expected: all Task 8 tests PASS and notification tests leave no listeners after cleanup.

### Task 9: Full verification, controlled Mimir rollout, and rollback proof

**Files:**

- Create: `apps/backend/src/lib/metamcp/tool-catalog/catalog-flow.integration.test.ts`
- Modify: `example.env`
- Modify: `deploy/kubernetes/example.env`
- Modify: `deploy/kubernetes/metamcp.yaml`
- Modify: `docs/superpowers/specs/2026-09-24-persistent-tool-catalog-design.md` only if implementation discovered a factual interface divergence; otherwise leave the approved spec unchanged

**Interfaces:**

- Consumes: Tasks 1–8 and the completed OAuth executor.
- Produces: verified feature-flag rollout with no schema rollback dependency.

- [ ] **Step 1: Write the end-to-end integration test before rollout**

Use an in-memory fake upstream, repository backed by the test database, and two downstream sessions:

```ts
it("keeps tools visible across outage, routes directly, and survives restart", async () => {
  upstream.listPages = [[railwayTool]];
  expect((await firstService.listTools(context, undefined)).tools).toHaveLength(
    1,
  );
  upstream.offline = true;
  clock.advance(301_000);
  expect((await firstService.listTools(context, undefined)).tools).toHaveLength(
    1,
  );
  const restartedService = createServiceWithFreshInMemoryState(sharedDatabase);
  expect(
    (await restartedService.listTools(context, undefined)).tools,
  ).toHaveLength(1);
  upstream.offline = false;
  await restartedService.callTool(callRequest, context);
  expect(upstream.requests.map((entry) => entry.method)).toEqual([
    "tools/call",
  ]);
});

it("single-flights simultaneous refresh while an OAuth credential rotates", async () => {
  upstream.listPages = [[railwayTool]];
  oauth.rotateOnNextUse({ accessToken: "access-2", refreshToken: "refresh-2" });
  const [left, right] = await Promise.all([
    firstService.listTools(context, undefined),
    secondService.listTools(context, undefined),
  ]);
  expect(left.tools).toEqual([railwayTool]);
  expect(right.tools).toEqual([railwayTool]);
  expect(oauth.refreshRequests).toBe(1);
  expect(
    upstream.requests.filter((request) => request.method === "tools/list"),
  ).toHaveLength(1);
});

it("uses the persisted rotated credential after an application restart", async () => {
  oauth.rotateOnNextUse({ accessToken: "access-2", refreshToken: "refresh-2" });
  await firstService.listTools(context, undefined);
  firstService.close();

  const restarted = createServiceWithFreshInMemoryState(sharedDatabase);
  await restarted.callTool(callRequest, context);
  expect(upstream.lastAuthorization).toBe("Bearer access-2");
  expect(oauth.authorizationPrompts).toBe(0);
});

it("commits a successful empty catalog instead of preserving old tools", async () => {
  await seedSuccessfulCatalog([railwayTool]);
  upstream.listPages = [[]];
  await coordinator.forceRefresh(source);
  expect(await repository.findByKey(catalogKey)).toMatchObject({
    state: "fresh",
    tools: [],
    failure_count: 0,
    next_refresh_at: null,
  });
  expect((await service.listTools(context, undefined)).tools).toEqual([]);
});

it("omits both owners of an exposed-name collision", async () => {
  await seedCatalog(railwayKey, [{ ...railwayTool, name: "deploy" }]);
  await seedCatalog(reclaimKey, [{ ...reclaimTool, name: "deploy" }]);
  const result = await service.listTools(context, undefined);
  expect(result.tools.map((tool) => tool.name)).not.toContain("deploy");
  expect(result.diagnostics).toContainEqual({
    kind: "tool_name_collision",
    exposedName: "deploy",
    serverUuids: [railwayServerUuid, reclaimServerUuid].sort(),
  });
  await expect(
    service.callTool({ name: "deploy", arguments: {} }, context),
  ).rejects.toMatchObject({ code: ErrorCode.InvalidParams });
});

it("hides a catalog immediately after terminal OAuth revocation", async () => {
  await seedSuccessfulCatalog([railwayTool]);
  await expect(
    authorizationLifecycle.markTerminal({
      key: {
        credentialUuid,
        mcpServerUuid: railwayServerUuid,
        userId,
      },
      observedGeneration: 7,
      deadlineAt: Date.now() + 5_000,
      reason: "revoked",
    }),
  ).resolves.toMatchObject({
    kind: "terminal",
    credential: {
      uuid: credentialUuid,
      authorization_state: "REAUTHORIZATION_REQUIRED",
    },
  });
  expect((await service.listTools(context, undefined)).tools).toEqual([]);
  expect(upstream.requests).toEqual([]);
});

it("rejects a catalog beyond the 24-hour hard horizon", async () => {
  await seedSuccessfulCatalog([railwayTool]);
  upstream.offline = true;
  clock.advance(86_400_001);
  await expect(service.listTools(context, undefined)).rejects.toBeInstanceOf(
    CatalogUnavailableError,
  );
});

it("preserves InvalidParams and schedules one refresh for unknown tools", async () => {
  await seedSuccessfulCatalog([railwayTool]);
  upstream.callError = new McpError(ErrorCode.InvalidParams, "unknown tool");
  await expect(
    service.callTool({ name: railwayTool.name, arguments: {} }, context),
  ).rejects.toMatchObject({
    code: ErrorCode.InvalidParams,
    message: "unknown tool",
  });
  expect(coordinator.scheduleRefresh).toHaveBeenCalledOnce();
  expect(
    upstream.requests.filter((request) => request.method === "tools/call"),
  ).toHaveLength(1);
});

it("emits one list_changed notification for one effective hash change", async () => {
  await firstService.listTools(context, undefined);
  upstream.listPages = [[railwayTool, railwayStatusTool]];
  await coordinator.forceRefresh(source);
  await notificationHarness.flush();
  expect(notificationHarness.sendToolListChanged).toHaveBeenCalledOnce();
  expect((await firstService.listTools(context, undefined)).tools).toEqual(
    [railwayStatusTool, railwayTool].sort((left, right) =>
      left.name.localeCompare(right.name),
    ),
  );
});
```

Create `createCatalogFlowHarness()` in the same test file. It must instantiate the
real repository, policy, coordinator, effective-list service, call service,
events adapter, OAuth executor, `OAuthRefreshCoordinator`, and
`CatalogAuthorizationLifecycle` over the test database; only the upstream
transport and clock are fakes. `firstService` and `secondService` share the
database and lock provider but have separate in-memory maps, so the rotating
credential test exercises the cross-process single-flight path.

- [ ] **Step 2: Run the integration test and confirm it detects any missing wiring**

```powershell
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/catalog-flow.integration.test.ts
```

Expected before final wiring corrections: FAIL at the first unconnected behavior. Correct only the owning implementation, rerunning until PASS.

- [ ] **Step 3: Document all flags in both deployment examples**

Append this block to `example.env`:

```dotenv
MCP_TOOL_CATALOG_WRITES_ENABLED=false
MCP_TOOL_CATALOG_READS_ENABLED=false
MCP_DIRECT_TOOL_ROUTING_ENABLED=false
MCP_TOOL_LIST_CHANGED_ENABLED=false
MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST=
MCP_TOOL_CATALOG_FRESH_MS=300000
MCP_TOOL_CATALOG_HARD_HORIZON_MS=86400000
MCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS=15000
```

Append the corresponding deploy-time variables to
`deploy/kubernetes/example.env`:

```dotenv
METAMCP_TOOL_CATALOG_WRITES_ENABLED=false
METAMCP_TOOL_CATALOG_READS_ENABLED=false
METAMCP_DIRECT_TOOL_ROUTING_ENABLED=false
METAMCP_TOOL_LIST_CHANGED_ENABLED=false
METAMCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST=
METAMCP_TOOL_CATALOG_FRESH_MS=300000
METAMCP_TOOL_CATALOG_HARD_HORIZON_MS=86400000
METAMCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS=15000
```

Map every value in `deploy/kubernetes/metamcp.yaml` under the application
container's `env` list:

```yaml
- name: MCP_TOOL_CATALOG_WRITES_ENABLED
  value: "${METAMCP_TOOL_CATALOG_WRITES_ENABLED}"
- name: MCP_TOOL_CATALOG_READS_ENABLED
  value: "${METAMCP_TOOL_CATALOG_READS_ENABLED}"
- name: MCP_DIRECT_TOOL_ROUTING_ENABLED
  value: "${METAMCP_DIRECT_TOOL_ROUTING_ENABLED}"
- name: MCP_TOOL_LIST_CHANGED_ENABLED
  value: "${METAMCP_TOOL_LIST_CHANGED_ENABLED}"
- name: MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST
  value: "${METAMCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST}"
- name: MCP_TOOL_CATALOG_FRESH_MS
  value: "${METAMCP_TOOL_CATALOG_FRESH_MS}"
- name: MCP_TOOL_CATALOG_HARD_HORIZON_MS
  value: "${METAMCP_TOOL_CATALOG_HARD_HORIZON_MS}"
- name: MCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS
  value: "${METAMCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS}"
```

Verify all three files contain all eight names:

```powershell
$pairs = @(
  @('MCP_TOOL_CATALOG_WRITES_ENABLED', 'METAMCP_TOOL_CATALOG_WRITES_ENABLED'),
  @('MCP_TOOL_CATALOG_READS_ENABLED', 'METAMCP_TOOL_CATALOG_READS_ENABLED'),
  @('MCP_DIRECT_TOOL_ROUTING_ENABLED', 'METAMCP_DIRECT_TOOL_ROUTING_ENABLED'),
  @('MCP_TOOL_LIST_CHANGED_ENABLED', 'METAMCP_TOOL_LIST_CHANGED_ENABLED'),
  @('MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST', 'METAMCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST'),
  @('MCP_TOOL_CATALOG_FRESH_MS', 'METAMCP_TOOL_CATALOG_FRESH_MS'),
  @('MCP_TOOL_CATALOG_HARD_HORIZON_MS', 'METAMCP_TOOL_CATALOG_HARD_HORIZON_MS'),
  @('MCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS', 'METAMCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS')
)
foreach ($pair in $pairs) {
  if (-not (Select-String -Quiet -SimpleMatch $pair[0] example.env)) { throw "missing $($pair[0]) in example.env" }
  if (-not (Select-String -Quiet -SimpleMatch $pair[1] deploy/kubernetes/example.env)) { throw "missing $($pair[1]) in deploy/kubernetes/example.env" }
  if (-not (Select-String -Quiet -SimpleMatch $pair[0] deploy/kubernetes/metamcp.yaml)) { throw "missing $($pair[0]) in deploy/kubernetes/metamcp.yaml" }
  if (-not (Select-String -Quiet -SimpleMatch $pair[1] deploy/kubernetes/metamcp.yaml)) { throw "missing $($pair[1]) in deploy/kubernetes/metamcp.yaml" }
}
```

Expected: the script exits 0 without output.

- [ ] **Step 4: Run complete local verification**

```powershell
corepack pnpm --filter backend test
corepack pnpm --filter backend lint
corepack pnpm --filter backend build
corepack pnpm check-types
git diff --check
```

Expected: every command exits 0; no lint warnings, TypeScript errors, or whitespace errors.

- [ ] **Step 5: Commit verification and configuration**

```powershell
git add apps/backend/src/lib/metamcp/tool-catalog/catalog-flow.integration.test.ts example.env deploy/kubernetes/example.env deploy/kubernetes/metamcp.yaml
git commit -m "test(catalog): verify resilient catalog flow"
```

- [ ] **Step 6: Deploy schema and code to Mimir with every behavior flag disabled**

Build and select the release-SHA image using the existing Mimir release
procedure. Before recreating `app`, run this exact preflight and verification;
it discovers the Compose directory from the currently running `metamcp`
container and never prints environment contents:

```powershell
$remoteScript = @'
set -eu
container="$(docker ps --filter 'name=^/metamcp$' --format '{{.ID}}')"
test -n "$container"
compose_dir="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$container")"
test -f "$compose_dir/docker-compose.yml"
cd "$compose_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p backups
docker compose exec -T postgres sh -lc 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" -Fc' > "backups/pre-catalog-$stamp.dump"
test -s "backups/pre-catalog-$stamp.dump"
sha256sum "backups/pre-catalog-$stamp.dump"
cp .env "backups/pre-catalog-$stamp.env"
docker compose up -d --no-deps --force-recreate --pull never --wait --wait-timeout 180 app
curl -fsS http://127.0.0.1:12008/health >/dev/null
docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -Atqc "SELECT to_regclass('"'"'public.tool_catalogs'"'"') IS NOT NULL"' | grep -qx t
docker logs --since 10m metamcp 2>&1 | grep -Eiq 'migration|ready|listening'
'@
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $remoteScript
```

Expected: the backup path and SHA-256 print, every later command exits 0,
`tool_catalogs` exists, and the health endpoint answers. Abort before changing a
flag if any assertion fails.

- [ ] **Step 7: Enable catalog writes only and compare catalogs against live discovery**

Use this remote helper for every rollout phase. It removes earlier occurrences,
appends exactly one value for each flag, keeps a timestamped `.env` backup, and
recreates only `app`:

```powershell
$writesOnly = @'
set -eu
container="$(docker ps --filter 'name=^/metamcp$' --format '{{.ID}}')"
compose_dir="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$container")"
cd "$compose_dir"
cp .env "backups/pre-catalog-writes-$(date -u +%Y%m%dT%H%M%SZ).env"
set_flag() {
  key="$1"; value="$2"; tmp="$(mktemp .env.catalog.XXXXXX)"
  awk -v key="$key" 'index($0, key "=") != 1 { print }' .env > "$tmp"
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  mv "$tmp" .env
}
namespace_uuid="$(docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "SELECT uuid FROM namespaces WHERE lower(name) = '"'"'personal'"'"'"')"
test "$(printf '%s\n' "$namespace_uuid" | sed '/^$/d' | wc -l)" -eq 1
set_flag MCP_TOOL_CATALOG_WRITES_ENABLED true
set_flag MCP_TOOL_CATALOG_READS_ENABLED false
set_flag MCP_DIRECT_TOOL_ROUTING_ENABLED false
set_flag MCP_TOOL_LIST_CHANGED_ENABLED false
set_flag MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST "$namespace_uuid"
docker compose up -d --no-deps --force-recreate --pull never --wait --wait-timeout 180 app
docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' metamcp | grep -qx 'MCP_TOOL_CATALOG_WRITES_ENABLED=true'
'@
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $writesOnly
```

Reconnect the `personal` endpoint once so the live path performs discovery and
the shadow writer persists the same complete payload. Then run:

```powershell
$verifyWrites = @'
set -eu
compose_dir="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' metamcp)"
cd "$compose_dir"
docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -P pager=off -c "
SELECT s.name, c.state, jsonb_array_length(c.tools) AS tool_count,
       length(c.catalog_hash) AS hash_length, c.failure_count
FROM tool_catalogs c
JOIN mcp_servers s ON s.uuid = c.mcp_server_uuid
JOIN namespaces n ON n.uuid = c.namespace_uuid
WHERE lower(n.name) = '"'"'personal'"'"'
ORDER BY lower(s.name);"'
docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "
SELECT count(*) = 0 FROM tool_catalogs c
JOIN namespaces n ON n.uuid = c.namespace_uuid
WHERE lower(n.name) = '"'"'personal'"'"'
  AND (c.state <> '"'"'fresh'"'"' OR c.tools IS NULL OR c.catalog_hash IS NULL);"' | grep -qx t
'@
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $verifyWrites
```

Expected: Railway, Reclaim, ElevenLabs, and every other eligible non-forwarded
server each print a non-null tool count and hash length; the final boolean is
`t`. Claude still receives the live result because reads remain disabled. If an
upstream itself fails discovery, stop the rollout and diagnose it rather than
enabling reads from an incomplete shadow set.

- [ ] **Step 8: Enable catalog reads for the selected namespace and perform outage tests**

First rerun the release-SHA integration fault tests that provide deterministic
offline and hanging transports. A missing disposable database URL must stop
the rollout; a Vitest file with every test skipped is not a passing gate:

```powershell
if ([string]::IsNullOrWhiteSpace($env:CATALOG_FLOW_TEST_DATABASE_URL)) {
  throw 'CATALOG_FLOW_TEST_DATABASE_URL is required for rollout tests'
}
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/catalog-flow.integration.test.ts -t "keeps tools visible across outage|rejects a catalog beyond the 24-hour hard horizon|single-flights simultaneous refresh"
if ($LASTEXITCODE -ne 0) { throw 'Catalog outage integration gate failed' }
```

Expected: all three tests PASS. Then enable reads without changing the
allowlist:

```powershell
$enableReads = $writesOnly.Replace(
  'set_flag MCP_TOOL_CATALOG_READS_ENABLED false',
  'set_flag MCP_TOOL_CATALOG_READS_ENABLED true'
).Replace(
  "pre-catalog-writes-",
  "pre-catalog-reads-"
)
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $enableReads
```

Reconnect Claude twice within one freshness interval and assert the count shown
by Claude equals the sum of `tool_count` printed in Step 7 after collision and
activation filtering. During the limited allowlist soak, an organic upstream
failure must leave that count unchanged and increment `failure_count`; verify
the latter with the Step 7 query. Do not create a production network fault or
revoke a real grant merely to test stale fallback.

- [ ] **Step 9: Enable direct routing and notifications for the selected namespace**

The running Mimir release uses `MCP_OAUTH_EXECUTOR_MODE=list`; OAuth direct
calls need `all`. Switch it first with a timestamped `.env` backup while direct
routing remains disabled, then verify both values in the running container:

```powershell
$oauthAll = $enableReads.Replace(
  'docker compose up -d --no-deps --force-recreate --pull never --wait --wait-timeout 180 app',
  "set_flag MCP_OAUTH_EXECUTOR_MODE all`ndocker compose up -d --no-deps --force-recreate --pull never --wait --wait-timeout 180 app"
).Replace('pre-catalog-reads-', 'pre-catalog-oauth-all-')
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $oauthAll
if ($LASTEXITCODE -ne 0) { throw 'OAuth executor mode change failed' }
$verifyOAuthAll = @'
set -eu
docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' metamcp | grep -qx 'MCP_OAUTH_EXECUTOR_MODE=all'
docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' metamcp | grep -qx 'MCP_DIRECT_TOOL_ROUTING_ENABLED=false'
'@
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $verifyOAuthAll
if ($LASTEXITCODE -ne 0) { throw 'OAuth executor preflight failed; keep direct routing disabled' }
```

```powershell
$directAndNotify = $enableReads.Replace(
  'set_flag MCP_DIRECT_TOOL_ROUTING_ENABLED false',
  'set_flag MCP_DIRECT_TOOL_ROUTING_ENABLED true'
).Replace(
  'set_flag MCP_TOOL_LIST_CHANGED_ENABLED false',
  'set_flag MCP_TOOL_LIST_CHANGED_ENABLED true'
).Replace(
  "pre-catalog-reads-",
  "pre-catalog-direct-"
)
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $directAndNotify
if ($LASTEXITCODE -ne 0) { throw 'Direct routing enablement failed' }
$verifyDirect = $verifyOAuthAll.Replace('MCP_DIRECT_TOOL_ROUTING_ENABLED=false', 'MCP_DIRECT_TOOL_ROUTING_ENABLED=true')
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $verifyDirect
if ($LASTEXITCODE -ne 0) { throw 'Executor mode or direct routing verification failed' }
```

Run the executable proofs for all seven behavior gates before making a production
call:

```powershell
if ([string]::IsNullOrWhiteSpace($env:CATALOG_FLOW_TEST_DATABASE_URL)) {
  throw 'CATALOG_FLOW_TEST_DATABASE_URL is required for rollout tests'
}
corepack pnpm --filter backend exec vitest run src/lib/metamcp/tool-catalog/catalog-flow.integration.test.ts src/lib/metamcp/tool-catalog/production-notification.integration.test.ts -t "routes directly|single-flights simultaneous OAuth credential rotation|real executor for paginated OAuth discovery|emits one list_changed|terminal OAuth revocation|sends exactly one MCP list_changed|omits both collision owners"
if ($LASTEXITCODE -ne 0) { throw 'Catalog direct-routing integration gate failed' }
```

Expected: all seven tests PASS, proving owner-only `tools/call`, OAuth
single-flight refresh, real-executor pagination and restart reuse of the
rotated credential, one notification per changed hash through the MCP adapter,
client-visible collision omission, and immediate hiding after terminal
revocation. Then run one harmless Railway tool from Claude and perform
one harmless tool activation toggle in MetaMCP; the call must succeed and the
connected client must receive the changed list without reauthentication.

Do not revoke a real grant during rollout. The terminal-revocation integration
test is the executable proof for the last item; production verification waits
for an actual provider revocation.
Step 11 rolls back catalog flags only; `MCP_OAUTH_EXECUTOR_MODE=all` remains in
place. Reverting that mode requires a separate decision and verification.

- [ ] **Step 10: Soak and expand**

Keep the allowlist limited through at least one freshness interval, one
token-expiry cycle for Railway/ElevenLabs, and a Reclaim refresh. At each
checkpoint, run this invariant query:

```powershell
$soakCheck = @'
set -eu
compose_dir="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' metamcp)"
cd "$compose_dir"
docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -Atqc "
WITH personal AS (
  SELECT c.* FROM tool_catalogs c
  JOIN namespaces n ON n.uuid = c.namespace_uuid
  WHERE lower(n.name) = '"'"'personal'"'"'
), duplicate_keys AS (
  SELECT namespace_uuid, mcp_server_uuid, principal_key
  FROM personal GROUP BY 1,2,3 HAVING count(*) > 1
)
SELECT
  NOT EXISTS (SELECT 1 FROM duplicate_keys)
  AND NOT EXISTS (
    SELECT 1 FROM personal
    WHERE state IN ('"'"'expired'"'"','"'"'invalidated'"'"','"'"'missing'"'"')
       OR tools IS NULL OR catalog_hash IS NULL
  );"' | grep -qx t
docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -Atqc "
SELECT count(*) = 0 FROM oauth_sessions o
JOIN mcp_servers s ON s.uuid = o.mcp_server_uuid
WHERE lower(s.name) IN ('"'"'railway'"'"','"'"'reclaim'"'"','"'"'elevenlabs'"'"')
  AND o.authorization_state <> '"'"'AUTHORIZED'"'"';"' | grep -qx t
'@
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $soakCheck
```

Expected: both assertions exit 0 at every checkpoint. Add namespaces one at a
time by changing `MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST` with the Step 7 helper
and rerun the same query with the namespace predicate expanded. Remove the
allowlist only after the checks remain green for every selected namespace and
the Task 9 single-flight test remains green for the release SHA.

- [ ] **Step 11: Prove rollback without schema removal**

Execute rollback by deriving a fourth script from the same idempotent helper:

```powershell
$rollbackFlags = $directAndNotify.Replace(
  'set_flag MCP_TOOL_CATALOG_WRITES_ENABLED true',
  'set_flag MCP_TOOL_CATALOG_WRITES_ENABLED false'
).Replace(
  'set_flag MCP_TOOL_CATALOG_READS_ENABLED true',
  'set_flag MCP_TOOL_CATALOG_READS_ENABLED false'
).Replace(
  'set_flag MCP_DIRECT_TOOL_ROUTING_ENABLED true',
  'set_flag MCP_DIRECT_TOOL_ROUTING_ENABLED false'
).Replace(
  'set_flag MCP_TOOL_LIST_CHANGED_ENABLED true',
  'set_flag MCP_TOOL_LIST_CHANGED_ENABLED false'
).Replace(
  "pre-catalog-direct-",
  "pre-catalog-rollback-"
)
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $rollbackFlags

$verifyRollback = @'
set -eu
for flag in MCP_TOOL_CATALOG_WRITES_ENABLED MCP_TOOL_CATALOG_READS_ENABLED MCP_DIRECT_TOOL_ROUTING_ENABLED MCP_TOOL_LIST_CHANGED_ENABLED; do
  docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' metamcp | grep -qx "$flag=false"
done
compose_dir="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' metamcp)"
cd "$compose_dir"
docker compose exec -T postgres sh -lc 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "SELECT count(*) > 0 FROM tool_catalogs"' | grep -qx t
curl -fsS http://127.0.0.1:12008/health >/dev/null
'@
& 'C:\Windows\System32\OpenSSH\ssh.exe' -p 2222 fabrimat@mimir.larosa.work $verifyRollback
```

Expected: all four environment assertions pass, catalog rows still exist, the
health check passes, and reconnect uses the legacy live path. Do not drop the
table during application rollback; schema removal requires a separate
migration.

## Final Self-Review Checklist

- [ ] Every spec requirement from listing, freshness, identity, full pagination, routing, collision handling, invalidation, notifications, projection, rollout, and rollback maps to a task above.
- [ ] Search this plan for unresolved stand-in language and replace it with executable code or commands.
- [ ] Confirm every later signature exactly matches the Tasks 1–5 producer interfaces.
- [ ] Confirm each Review Focus item has an explicit failing test in its owning task.
- [ ] Confirm catalog code never serializes secrets, raw provider errors, forwarded headers, or tool arguments.
- [ ] Confirm subagent-driven execution remains the selected implementation method.

Plan execution method is preselected: use `superpowers:subagent-driven-development`, one implementation subagent and one independent reviewer per task, followed by a whole-branch review before the Mimir rollout.
