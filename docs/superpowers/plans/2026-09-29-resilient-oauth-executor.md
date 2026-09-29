# Resilient OAuth Executor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make normal upstream OAuth token expiry self-healing across every MCP operation, invalidate stale pooled transports by credential generation, and require manual reauthorization only after a terminal grant failure.

**Architecture:** Persist explicit authorization state and monotonically increasing credential revisions in `oauth_sessions`. A PostgreSQL advisory-lock refresh coordinator becomes the only writer of refreshed tokens; a credential manager prepares canonical credentials, a generation-aware pool replaces stale transports, and one operation executor performs status-based refresh plus one retry. A credential-aware direct transport protects arbitrary Inspector JSON-RPC traffic, while provider profiles add the narrowly required Railway, Reclaim, and ElevenLabs compatibility behavior.

**Tech Stack:** TypeScript 5.9, Node.js 20-compatible runtime, MCP TypeScript SDK 1.29, Drizzle ORM 0.44, PostgreSQL 16 advisory locks, Zod 4, Vitest 4, pnpm 10.

**Spec:** `docs/superpowers/specs/2026-09-24-persistent-tool-catalog-design.md`

## Global Constraints

- This plan implements only the credential-aware OAuth executor portion of the spec; the persistent tool catalog is a separate implementation plan.
- A token endpoint POST has a hard maximum duration of 10,000 ms and may be shorter when the enclosing operation deadline is nearer.
- Every refresh acquires a dedicated PostgreSQL connection-scoped advisory lock keyed by `oauth_sessions.uuid`, including single-process deployments.
- The lock remains held across canonical reload, provider POST, transaction, compare-and-swap persistence, and commit.
- No timeout-based lock takeover and no concurrent reuse of one observed rotating refresh token are permitted.
- Exactly one refresh and one operation retry are allowed after a structured HTTP 401; message text never decides whether an error is an authentication failure.
- Network errors, 429, 5xx, and token-endpoint timeouts are temporary failures and never request user login.
- `invalid_grant`, explicit revocation, missing required confidential-client authentication, and a second 401 transition the credential to `REAUTHORIZATION_REQUIRED`.
- Tokens, authorization codes, client secrets, auth headers, tool arguments, raw bodies, raw errors, provider descriptions, and unapproved provider fields must never be logged or persisted as diagnostics.
- Routine refresh increments `token_generation` but not `auth_surface_revision`; reauthorization without a verified subject creates a new authorization epoch and increments both.
- `error_status` remains health information and cannot exclude an otherwise active and authorized server.
- Forwarded-identity transports remain per-request and must not be shared between principals.
- Executor rollout is controlled by `MCP_OAUTH_EXECUTOR_MODE=off|list|all`; rollback to `off` leaves the additive schema in place.
- Subagents must not alter the persistent catalog spec or implement catalog reads/writes in this plan.

## Review Focus

- A lock waiter whose operation deadline expires must stop waiting without issuing `pg_advisory_unlock`, calling the provider, or taking over the holder's work; Task 4 adds a real-PostgreSQL test that proves all three conditions while the holder still owns the lock.
- A provider that rotates a refresh token and then loses the application before commit must cause one later `invalid_grant`, one terminal CAS, and no refresh loop; Task 4 adds the crash-window test.
- An SDK error whose message contains `401` but has no structured status must not consume a refresh token; Task 2 and Task 6 pin this behavior.
- A public MCP server used by two users must invalidate only the affected OAuth principal after refresh, but must bump both principals after a server auth-surface edit; Tasks 5 and 9 test both sides.
- Arbitrary Inspector methods and notifications, including completion, logging, subscriptions, and future JSON-RPC methods, must rebuild on generation mismatch before sending to the upstream; Task 8 explicitly proves the old delegate closes and the message reaches only the replacement, while Task 10 scans source for bypasses.

---

### Task 1: Persist credential state, generations, and authorization epochs

**Files:**

- Modify: `packages/zod-types/src/oauth.zod.ts:20` and `packages/zod-types/src/oauth.zod.ts:327`
- Modify: `packages/zod-types/src/metamcp.zod.ts:8`
- Modify: `apps/backend/src/db/schema.ts:112`
- Modify: `apps/backend/src/db/repositories/oauth-sessions.repo.ts:13`
- Modify: `apps/backend/src/db/serializers/oauth-sessions.serializer.ts:4`
- Modify: `apps/backend/src/db/repositories/__tests__/oauth-sessions.repo.test.ts`
- Create: `apps/backend/drizzle/0021_resilient_oauth_credentials.sql`
- Create: `apps/backend/drizzle/meta/0021_snapshot.json`
- Modify: `apps/backend/drizzle/meta/_journal.json`
- Create: `apps/backend/scripts/verify-resilient-oauth-migration.mjs`

**Interfaces:**

- Consumes: existing `OAuthSessionKey`, `UpstreamTokenResponse`, and composite `(mcp_server_uuid, user_id)` identity.
- Produces: `OAuthAuthorizationState`, `OAuthCredentialSnapshot`, generation-CAS repository methods, and non-secret generation fields on `ServerParameters`.

- [ ] **Step 1: Write failing schema and repository tests**

Add assertions covering defaults, refresh CAS, terminal CAS, grant commit, and multi-principal surface bumps. Define local `seedAuthorized(overrides): Promise<OAuthCredentialSnapshot>` and `seedForUser(userId, overrides): Promise<OAuthCredentialSnapshot>` helpers in the test file; each inserts through the repository and returns the stored row:

```ts
it("increments only token generation for a routine refresh", async () => {
  const before = await seedAuthorized({
    token_generation: 7,
    auth_surface_revision: 3,
  });
  const after = await repo.compareAndSetRefreshedTokens({
    credentialUuid: before.uuid,
    observedGeneration: 7,
    tokens: {
      access_token: "new",
      token_type: "Bearer",
      refresh_token: "rotated",
    },
  });
  expect(after).toMatchObject({
    token_generation: 8,
    auth_surface_revision: 3,
    authorization_state: "AUTHORIZED",
  });
});

it("refuses stale success and terminal writes", async () => {
  const before = await seedAuthorized({ token_generation: 4 });
  expect(
    await repo.compareAndSetRefreshedTokens({
      credentialUuid: before.uuid,
      observedGeneration: 3,
      tokens: { access_token: "stale", token_type: "Bearer" },
    }),
  ).toBeUndefined();
  expect(
    await repo.compareAndSetTerminalAuthorization({
      credentialUuid: before.uuid,
      observedGeneration: 3,
      state: "REAUTHORIZATION_REQUIRED",
    }),
  ).toBeUndefined();
});

it("bumps every principal after a public server auth-surface edit", async () => {
  await seedForUser("user-a", { auth_surface_revision: 2 });
  await seedForUser("user-b", { auth_surface_revision: 8 });
  const rows = await repo.bumpAuthSurfaceForServer(serverId);
  expect(rows.map((row) => [row.user_id, row.auth_surface_revision])).toEqual([
    ["user-a", 3],
    ["user-b", 9],
  ]);
});
```

- [ ] **Step 2: Run the focused test and verify red**

Run:

```powershell
corepack pnpm --filter backend test -- src/db/repositories/__tests__/oauth-sessions.repo.test.ts
```

Expected: FAIL because the new columns and repository methods do not exist.

- [ ] **Step 3: Add Zod and database types**

Add:

```ts
export const OAuthAuthorizationStateSchema = z.enum([
  "PENDING",
  "AUTHORIZED",
  "REAUTHORIZATION_REQUIRED",
  "REVOKED",
]);
export type OAuthAuthorizationState = z.infer<
  typeof OAuthAuthorizationStateSchema
>;
```

Extend `DatabaseOAuthSessionSchema` with `authorization_state`, `token_generation`, `auth_surface_revision`, `authorization_epoch`, `provider_subject`, and `tokens_issued_at`. Extend `ServerParametersSchema` with:

```ts
oauth_credential_uuid: z.string().uuid().optional(),
oauth_token_generation: z.number().int().nonnegative().optional(),
oauth_authorization_state: OAuthAuthorizationStateSchema.optional(),
```

- [ ] **Step 4: Add the schema migration**

Generate the named migration, then ensure its SQL has the following data migration:

```powershell
corepack pnpm --filter backend db:generate -- --name resilient_oauth_credentials
```

```sql
CREATE TYPE "oauth_authorization_state" AS ENUM
  ('PENDING', 'AUTHORIZED', 'REAUTHORIZATION_REQUIRED', 'REVOKED');
ALTER TABLE "oauth_sessions"
  ADD COLUMN "authorization_state" "oauth_authorization_state" NOT NULL DEFAULT 'PENDING',
  ADD COLUMN "token_generation" integer NOT NULL DEFAULT 0,
  ADD COLUMN "auth_surface_revision" integer NOT NULL DEFAULT 0,
  ADD COLUMN "authorization_epoch" uuid,
  ADD COLUMN "provider_subject" text,
  ADD COLUMN "tokens_issued_at" timestamptz;
UPDATE "oauth_sessions" SET
  "authorization_state" = CASE WHEN "tokens" IS NULL THEN 'PENDING' ELSE 'AUTHORIZED' END,
  "token_generation" = CASE WHEN "tokens" IS NULL THEN 0 ELSE 1 END,
  "auth_surface_revision" = CASE
    WHEN "tokens" IS NOT NULL OR "client_information" <> '{}'::jsonb THEN 1 ELSE 0 END,
  "authorization_epoch" = CASE WHEN "tokens" IS NULL THEN NULL ELSE gen_random_uuid() END,
  "tokens_issued_at" = CASE WHEN "tokens" IS NULL THEN NULL ELSE "updated_at" END;
```

- [ ] **Step 5: Implement explicit repository mutations**

Add these methods with `UPDATE ... WHERE uuid = ... AND token_generation = observedGeneration RETURNING *` semantics:

```ts
findCredential(key: OAuthCredentialKey, executor: OAuthDbExecutor = db): Promise<OAuthCredentialSnapshot | undefined>;
findCredentialByUuid(uuid: string, executor: OAuthDbExecutor): Promise<OAuthCredentialSnapshot | undefined>;
saveAuthorizationArtifacts(input: AuthorizationArtifactsInput): Promise<OAuthCredentialSnapshot>;
saveClientRegistration(input: ClientRegistrationInput): Promise<OAuthCredentialSnapshot>;
commitAuthorizationGrant(input: AuthorizationGrantInput): Promise<OAuthCredentialSnapshot | undefined>;
compareAndSetRefreshedTokens(input: RefreshedTokensInput, executor?: OAuthDbExecutor): Promise<OAuthCredentialSnapshot | undefined>;
compareAndSetTerminalAuthorization(input: TerminalAuthorizationInput, executor?: OAuthDbExecutor): Promise<OAuthCredentialSnapshot | undefined>;
bumpAuthSurfaceForServer(mcpServerUuid: string): Promise<OAuthCredentialSnapshot[]>;
```

`commitAuthorizationGrant` sets `AUTHORIZED`, `tokens_issued_at=NOW()`, increments both counters, and writes a caller-generated `authorization_epoch`. `compareAndSetTerminalAuthorization` clears tokens and increments both counters.

- [ ] **Step 6: Add and run the disposable migration verifier**

Implement the verifier as a complete disposable-database program. Drizzle SQL files use `--> statement-breakpoint`, so execute each non-empty segment in order:

```js
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const databaseUrl = process.env.OAUTH_MIGRATION_TEST_DATABASE_URL;
if (!databaseUrl)
  throw new Error("OAUTH_MIGRATION_TEST_DATABASE_URL is required");
const parsed = new URL(databaseUrl);
if (!["localhost", "127.0.0.1"].includes(parsed.hostname)) {
  throw new Error(
    `Refusing non-local migration database host: ${parsed.hostname}`,
  );
}

const migrationDir = join(
  dirname(fileURLToPath(import.meta.url)),
  "../drizzle",
);
const files = (await readdir(migrationDir))
  .filter((name) => /^\d{4}_.+\.sql$/.test(name))
  .sort();
assert(files.some((name) => name.startsWith("0021_")));
const client = new pg.Client({ connectionString: databaseUrl });
await client.connect();

async function apply(name) {
  const sql = await readFile(join(migrationDir, name), "utf8");
  for (const statement of sql.split("--> statement-breakpoint")) {
    if (statement.trim()) await client.query(statement);
  }
}

try {
  await client.query('DROP SCHEMA IF EXISTS "public" CASCADE');
  await client.query('CREATE SCHEMA "public"');
  for (const name of files.filter((name) => name < "0021_")) await apply(name);

  await client.query(`
    INSERT INTO users (id, name, email, email_verified)
    VALUES ('migration-user', 'Migration User', 'migration@example.test', true)
  `);
  const { rows: servers } = await client.query(`
    INSERT INTO mcp_servers (name, type, url, user_id)
    VALUES
      ('migration-token', 'STREAMABLE_HTTP', 'https://token.example.test/mcp', 'migration-user'),
      ('migration-empty', 'STREAMABLE_HTTP', 'https://empty.example.test/mcp', 'migration-user')
    RETURNING uuid, name
  `);
  const byName = Object.fromEntries(servers.map((row) => [row.name, row.uuid]));
  await client.query(
    `INSERT INTO oauth_sessions
       (mcp_server_uuid, user_id, client_information, tokens, updated_at)
     VALUES ($1, 'migration-user', '{"client_id":"client"}',
       '{"access_token":"secret","token_type":"Bearer"}',
       '2026-09-01T12:00:00Z'),
       ($2, 'migration-user', '{}'::jsonb, NULL, '2026-09-02T12:00:00Z')`,
    [byName["migration-token"], byName["migration-empty"]],
  );

  await apply(files.find((name) => name.startsWith("0021_")));
  const { rows } = await client.query(`
    SELECT ms.name, os.authorization_state, os.token_generation,
           os.auth_surface_revision, os.authorization_epoch,
           os.tokens_issued_at
    FROM oauth_sessions os
    JOIN mcp_servers ms ON ms.uuid = os.mcp_server_uuid
    ORDER BY ms.name
  `);
  const indexed = Object.fromEntries(rows.map((row) => [row.name, row]));
  assert.deepEqual(
    {
      state: indexed["migration-token"].authorization_state,
      generation: indexed["migration-token"].token_generation,
      revision: indexed["migration-token"].auth_surface_revision,
      hasEpoch: indexed["migration-token"].authorization_epoch !== null,
      issuedAt: indexed["migration-token"].tokens_issued_at.toISOString(),
    },
    {
      state: "AUTHORIZED",
      generation: 1,
      revision: 1,
      hasEpoch: true,
      issuedAt: "2026-09-01T12:00:00.000Z",
    },
  );
  assert.deepEqual(
    {
      state: indexed["migration-empty"].authorization_state,
      generation: indexed["migration-empty"].token_generation,
      revision: indexed["migration-empty"].auth_surface_revision,
      epoch: indexed["migration-empty"].authorization_epoch,
      issuedAt: indexed["migration-empty"].tokens_issued_at,
    },
    {
      state: "PENDING",
      generation: 0,
      revision: 0,
      epoch: null,
      issuedAt: null,
    },
  );
  console.log("PASS: resilient OAuth credential migration and backfill.");
} finally {
  await client.end();
}
```

Run:

```powershell
docker compose -f docker-compose.test.yml up -d postgres
$env:OAUTH_MIGRATION_TEST_DATABASE_URL='postgresql://metamcp_user:m3t4mcp@localhost:9433/metamcp_db'
node apps/backend/scripts/verify-resilient-oauth-migration.mjs
```

Expected: `PASS: resilient OAuth credential migration and backfill.`

- [ ] **Step 7: Run green tests and commit**

```powershell
corepack pnpm --filter backend test -- src/db/repositories/__tests__/oauth-sessions.repo.test.ts
git add packages/zod-types/src/oauth.zod.ts packages/zod-types/src/metamcp.zod.ts apps/backend/src/db/schema.ts apps/backend/src/db/repositories/oauth-sessions.repo.ts apps/backend/src/db/serializers/oauth-sessions.serializer.ts apps/backend/src/db/repositories/__tests__/oauth-sessions.repo.test.ts apps/backend/drizzle apps/backend/scripts/verify-resilient-oauth-migration.mjs
git commit -m "feat(oauth): version persisted upstream credentials"
```

Expected: focused tests PASS and migration verifier PASS.

### Task 2: Sanitize token endpoint failures and classify structured authentication status

**Files:**

- Create: `apps/backend/src/lib/oauth-upstream/oauth-errors.ts`
- Create: `apps/backend/src/lib/oauth-upstream/oauth-errors.test.ts`
- Modify: `apps/backend/src/lib/oauth-upstream/token-exchange.ts:23-161`
- Modify: `apps/backend/src/lib/oauth-upstream/token-exchange.test.ts`
- Modify: `apps/backend/src/trpc/oauth.impl.ts:86-92`

**Interfaces:**

- Consumes: HTTP `Response` status and headers plus a parsed JSON value that is immediately discarded after allowlisting.
- Produces: `SafeOAuthDiagnostic`, `OAuthExecutionError`, `isStructuredUnauthorized()`, and fixed local messages used by later tasks.

- [ ] **Step 1: Write failing diagnostic tests**

Define a local `captureTokenError(response: Response): Promise<OAuthExecutionError>` helper by injecting `vi.fn().mockResolvedValue(response)` into `refreshAccessToken()` and returning the rejected error after asserting its class.

```ts
it("maps unknown provider codes and discards descriptions", async () => {
  const error = await captureTokenError(
    new Response(
      JSON.stringify({
        error: "vendor_secret_code",
        error_description: "client_secret=do-not-log",
      }),
      {
        status: 400,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "x-request-id": "req_123",
        },
      },
    ),
  );
  expect(error.diagnostic).toEqual({
    httpStatus: 400,
    mediaType: "application/json",
    oauthCode: "unknown_oauth_error",
    correlationId: "req_123",
  });
  expect(JSON.stringify(error)).not.toContain("do-not-log");
});

it("does not infer authentication from message text", () => {
  expect(isStructuredUnauthorized(new Error("HTTP 401 Unauthorized"))).toBe(
    false,
  );
  expect(isStructuredUnauthorized({ status: 401 })).toBe(true);
});
```

Add a logger-sink test whose sentinel values cover token, secret, authorization header, raw HTML, provider description, raw error object, and tool arguments; assert every serialized logger argument excludes every sentinel.

- [ ] **Step 2: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/oauth-errors.test.ts src/lib/oauth-upstream/token-exchange.test.ts
```

Expected: FAIL because safe diagnostic types and structured classifier are absent.

- [ ] **Step 3: Implement the closed diagnostic vocabulary**

```ts
export type KnownOAuthErrorCode =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unauthorized_client"
  | "unsupported_grant_type"
  | "invalid_scope"
  | "invalid_token"
  | "expired_token"
  | "insufficient_scope"
  | "temporarily_unavailable"
  | "server_error"
  | "unknown_oauth_error";

export type OAuthExecutionFailureCode =
  | "reauthorization_required"
  | "temporary_upstream_failure"
  | "timeout"
  | "invalid_configuration"
  | "protocol_error";

export const FIXED_OAUTH_MESSAGES: Record<OAuthExecutionFailureCode, string> = {
  reauthorization_required: "Authorization must be renewed.",
  temporary_upstream_failure:
    "The upstream service is temporarily unavailable.",
  timeout: "The upstream operation timed out.",
  invalid_configuration: "The OAuth client configuration is incomplete.",
  protocol_error: "The upstream service returned an invalid protocol response.",
};
```

Normalize content type with `/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/`; normalize correlation IDs with `/^[A-Za-z0-9._:-]{1,128}$/` and allow only `x-request-id` then `x-correlation-id`.

- [ ] **Step 4: Harden token POSTs**

Pass `deadlineAt` into `exchangeAuthorizationCode()` and `refreshAccessToken()`. Use:

```ts
const timeoutMs = Math.max(1, Math.min(10_000, deadlineAt - Date.now()));
const response = await doFetch(tokenEndpoint, {
  method: "POST",
  headers,
  body: params,
  signal: AbortSignal.timeout(timeoutMs),
});
```

On non-2xx, extract only the closed `error` value and allowlisted headers, then throw `OAuthExecutionError`. Do not retain `error_description`, response body, or raw thrown object. Replace `upstreamErrorResponse()` in `oauth.impl.ts` with fixed local messages.

- [ ] **Step 5: Remove token fragments from logs and run green tests**

Remove `redactToken()` from all log statements in `provider.ts`, `refresh-on-401.ts`, `oauth.impl.ts`, and `client.ts`; log only server UUID, typed code, status, and validated request ID.

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/oauth-errors.test.ts src/lib/oauth-upstream/token-exchange.test.ts src/trpc/oauth.impl.test.ts
git add apps/backend/src/lib/oauth-upstream/oauth-errors.ts apps/backend/src/lib/oauth-upstream/oauth-errors.test.ts apps/backend/src/lib/oauth-upstream/token-exchange.ts apps/backend/src/lib/oauth-upstream/token-exchange.test.ts apps/backend/src/trpc/oauth.impl.ts apps/backend/src/lib/oauth-upstream/provider.ts apps/backend/src/lib/oauth-upstream/refresh-on-401.ts apps/backend/src/lib/metamcp/client.ts
git commit -m "fix(oauth): sanitize upstream token failures"
```

Expected: tests PASS and logger sentinel assertions prove no sensitive diagnostic output.

### Task 3: Add durable Railway, Reclaim, and ElevenLabs authorization profiles

**Files:**

- Create: `apps/backend/src/lib/oauth-upstream/provider-profile.ts`
- Create: `apps/backend/src/lib/oauth-upstream/provider-profile.test.ts`
- Modify: `apps/backend/src/lib/oauth-upstream/provider.ts:62-188`
- Modify: `apps/backend/src/lib/oauth-upstream/provider.test.ts`
- Modify: `apps/backend/src/lib/oauth-upstream/token-exchange.ts:270-509`
- Modify: `apps/backend/src/lib/oauth-upstream/token-exchange.test.ts`
- Modify: `apps/backend/src/trpc/oauth.impl.ts:551-713`
- Modify: `apps/backend/src/trpc/oauth.impl.test.ts`

**Interfaces:**

- Consumes: discovered authorization metadata, configured server URL, persisted client registration, and constructed authorization URL.
- Produces: `OAuthProviderProfile`, durable Railway authorization parameters, confidential Reclaim validation, and explicit ElevenLabs CIMD behavior.

- [ ] **Step 1: Write failing provider matrix tests**

Define `startElevenLabsAuthorization()` in the test file to instantiate `OAuthUpstreamClientProvider` with `https://api.elevenlabs.io/v1/mcp`, inject mocked protected-resource and authorization-server metadata with no `registration_endpoint`, and call `auth()`. Define `registrationFetch` as the fetch mock branch that records calls to registration endpoints, and capture `savedClient` through the mocked repository.

```ts
it("adds durable Railway consent without duplicating scopes", () => {
  const url = new URL(
    "https://backboard.railway.com/oauth/auth?scope=openid+workspace%3Aviewer",
  );
  applyAuthorizationProfile(
    url,
    resolveOAuthProviderProfile({ authorizationUrl: url }),
  );
  expect(new Set(url.searchParams.get("scope")!.split(" "))).toEqual(
    new Set(["openid", "workspace:viewer", "offline_access"]),
  );
  expect(url.searchParams.get("prompt")).toBe("consent");
});

it("requires the advertised Reclaim confidential credential", () => {
  expect(() =>
    resolveTokenEndpointAuthMethod({
      clientInformation: { client_id: "registered" },
      discovered: {
        token_endpoint_auth_methods_supported: ["client_secret_basic"],
      },
      hasSecret: false,
    }),
  ).toThrowError(expect.objectContaining({ code: "invalid_configuration" }));
});

it("uses ElevenLabs CIMD without attempting DCR", async () => {
  await startElevenLabsAuthorization();
  expect(registrationFetch).not.toHaveBeenCalled();
  expect(savedClient.client_id).toBe(
    "https://mimir.ermine-city.ts.net/oauth/client-metadata",
  );
});
```

- [ ] **Step 2: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/provider-profile.test.ts src/lib/oauth-upstream/provider.test.ts src/lib/oauth-upstream/token-exchange.test.ts src/trpc/oauth.impl.test.ts
```

Expected: FAIL on Railway parameters, missing-secret classification, or CIMD assertion.

- [ ] **Step 3: Implement profiles**

```ts
export interface OAuthProviderProfile {
  kind: "standard" | "railway" | "reclaim" | "elevenlabs";
  requiredScopes: readonly string[];
  authorizationParams: Readonly<Record<string, string>>;
  requireCimdWithoutDcr: boolean;
}
```

Recognize Railway only from the verified authorization origin `https://backboard.railway.com`. Recognize Reclaim from `mcp.reclaim.ai` plus discovered metadata. Recognize official ElevenLabs global/regional hosts ending in `.elevenlabs.io` with path `/v1/mcp`. Explicit valid configuration and discovery override compatibility defaults.

- [ ] **Step 4: Apply provider behavior**

After SDK `auth()` constructs the URL, merge `offline_access` and `prompt=consent` for Railway. Preserve the complete DCR response, including `client_secret`, for Reclaim; select advertised `client_secret_basic` before `client_secret_post`, and fail locally if neither can be satisfied. Preserve exact `/mcp` resource indicators. For ElevenLabs, keep the HTTPS metadata URL as `client_id`, retain PKCE/resource, and skip DCR when discovery provides no registration endpoint.

- [ ] **Step 5: Run green tests and commit**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/provider-profile.test.ts src/lib/oauth-upstream/provider.test.ts src/lib/oauth-upstream/token-exchange.test.ts src/trpc/oauth.impl.test.ts
git add apps/backend/src/lib/oauth-upstream/provider-profile.ts apps/backend/src/lib/oauth-upstream/provider-profile.test.ts apps/backend/src/lib/oauth-upstream/provider.ts apps/backend/src/lib/oauth-upstream/provider.test.ts apps/backend/src/lib/oauth-upstream/token-exchange.ts apps/backend/src/lib/oauth-upstream/token-exchange.test.ts apps/backend/src/trpc/oauth.impl.ts apps/backend/src/trpc/oauth.impl.test.ts
git commit -m "feat(oauth): add durable provider authorization profiles"
```

Expected: provider matrix PASS, including non-JSON ElevenLabs refresh error classified without body text.

### Task 4: Coordinate refresh with a PostgreSQL advisory lock and generation CAS

**Files:**

- Create: `apps/backend/src/lib/oauth-upstream/refresh-coordinator.ts`
- Create: `apps/backend/src/lib/oauth-upstream/refresh-coordinator.test.ts`
- Create: `apps/backend/src/lib/oauth-upstream/refresh-coordinator.integration.test.ts`
- Create: `apps/backend/src/lib/oauth-upstream/credential-transport-registry.ts`
- Create: `apps/backend/src/lib/oauth-upstream/credential-transport-registry.test.ts`
- Modify: `apps/backend/src/db/index.ts:17-33` only if a typed `PoolClient` export is required

**Interfaces:**

- Consumes: Task 1 repository CAS, Task 2 safe errors, Task 3 auth method/profile resolution, exported PostgreSQL `pool`.
- Produces: `OAuthRefreshCoordinator.refresh()` and `markTerminal()` as the sole refresh-token/state writer, plus a process-local `CredentialTransportRegistry` that closes every transport bound to a credential after a successful terminal CAS and before that terminal result resolves; lost CAS calls never invalidate transports.

- [ ] **Step 1: Write unit tests for decision behavior**

Use the following table to pin every decision before implementing the coordinator. `makeRefreshHarness()` exposes repository/fetch spies, `run()` invokes `refresh()`, and each arrangement returns the exact canonical row or token response shown:

```ts
it.each([
  {
    name: "missing session",
    arrange: (h: RefreshHarness) =>
      h.repository.findByKey.mockResolvedValue(undefined),
    expected: { kind: "not_oauth" },
    posts: 0,
  },
  {
    name: "already advanced generation",
    arrange: (h: RefreshHarness) =>
      h.repository.findByKey.mockResolvedValue(
        authorizedCredential({ token_generation: 4 }),
      ),
    expected: { kind: "already_current", credential: { token_generation: 4 } },
    posts: 0,
  },
  {
    name: "missing refresh token",
    arrange: (h: RefreshHarness) =>
      h.repository.findByKey.mockResolvedValue(
        authorizedCredential({
          tokens: { access_token: "access", token_type: "Bearer" },
        }),
      ),
    expected: { kind: "terminal", error: { code: "reauthorization_required" } },
    posts: 0,
  },
  {
    name: "missing confidential client authentication",
    arrange: (h: RefreshHarness) => {
      h.repository.findByKey.mockResolvedValue(
        authorizedCredential({ client_information: { client_id: "reclaim" } }),
      );
      h.profile = providerProfile({
        tokenEndpointAuthMethod: "client_secret_basic",
      });
    },
    expected: { kind: "terminal", error: { code: "reauthorization_required" } },
    posts: 0,
  },
  {
    name: "rotating refresh success",
    arrange: (h: RefreshHarness) => {
      h.repository.findByKey.mockResolvedValue(
        authorizedCredential({ token_generation: 3 }),
      );
      h.fetch.mockResolvedValue(
        tokenResponse({ access_token: "next", refresh_token: "rotated" }),
      );
      h.repository.compareAndSetRefreshedTokens.mockResolvedValue(
        authorizedCredential({ token_generation: 4 }),
      );
    },
    expected: { kind: "refreshed", credential: { token_generation: 4 } },
    posts: 1,
  },
  {
    name: "temporary provider failure",
    arrange: (h: RefreshHarness) => {
      h.repository.findByKey.mockResolvedValue(
        authorizedCredential({ token_generation: 3 }),
      );
      h.fetch.mockRejectedValue(oauthError("temporary_upstream_failure"));
    },
    expected: {
      kind: "temporary_failure",
      error: { code: "temporary_upstream_failure" },
    },
    posts: 1,
  },
  {
    name: "terminal invalid_grant",
    arrange: (h: RefreshHarness) => {
      h.repository.findByKey.mockResolvedValue(
        authorizedCredential({ token_generation: 3 }),
      );
      h.fetch.mockResolvedValue(tokenError("invalid_grant"));
      h.repository.compareAndSetTerminalAuthorization.mockResolvedValue(
        terminalCredential({ token_generation: 4 }),
      );
    },
    expected: { kind: "terminal", error: { code: "reauthorization_required" } },
    posts: 1,
  },
] as const)("returns $name", async ({ arrange, expected, posts }) => {
  const harness = makeRefreshHarness();
  arrange(harness);
  await expect(
    harness.run({ expectedGeneration: 3, deadlineAt: Date.now() + 10_000 }),
  ).resolves.toMatchObject(expected);
  expect(harness.fetch).toHaveBeenCalledTimes(posts);
});

it("caps the provider POST at ten seconds", async () => {
  vi.useFakeTimers();
  const harness = makeRefreshHarness({ fetch: abortAwarePendingFetch() });
  const result = harness.run({ deadlineAt: Date.now() + 60_000 });
  await vi.advanceTimersByTimeAsync(10_001);
  await expect(result).resolves.toMatchObject({
    kind: "temporary_failure",
    error: { code: "timeout" },
  });
  vi.useRealTimers();
});
```

Pin immediate transport invalidation for every terminal cause. `makeRefreshHarness()` supplies a real registry, an in-memory repository with generation CAS, and a controllable token endpoint; `registerTransport()` registers two `vi.fn().mockResolvedValue(undefined)` close callbacks for the credential and returns them as `closes`:

```ts
function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

it.each([
  ["invalid_grant", 1, () => ({ error: "invalid_grant" })],
  ["revoked", 0, () => ({ explicitTerminalReason: "revoked" as const })],
  [
    "missing_client_auth",
    0,
    () => ({ explicitTerminalReason: "missing_client_auth" as const }),
  ],
] as const)(
  "closes all credential transports before returning %s",
  async (_, expectedProviderCalls, arrange) => {
    const gate = deferred();
    const harness = makeRefreshHarness({
      ...arrange(),
      beforeTransportClose: () => gate.promise,
    });
    const closes = [
      harness.registerTransport("pool-active"),
      harness.registerTransport("direct-proxy"),
    ];

    let settled = false;
    const resultPromise = harness.runTerminalPath().then((result) => {
      settled = true;
      return result;
    });
    await vi.waitFor(() => expect(harness.invalidate).toHaveBeenCalledTimes(1));
    expect(settled).toBe(false);
    expect(harness.fetch).toHaveBeenCalledTimes(expectedProviderCalls);
    expect(closes).toEqual([expect.any(Function), expect.any(Function)]);

    gate.resolve();
    await expect(resultPromise).resolves.toMatchObject({ kind: "terminal" });
    for (const close of closes) expect(close).toHaveBeenCalledTimes(1);
  },
);

it("does not invalidate newer transports after a stale terminal CAS", async () => {
  const harness = makeRefreshHarness();
  harness.repository.compareAndSetTerminalAuthorization.mockResolvedValue(
    undefined,
  );
  harness.repository.findByKey.mockResolvedValue(
    authorizedCredential({ uuid: "credential-a", token_generation: 12 }),
  );
  const closeNewer = harness.registerTransport("generation-12");

  await expect(
    harness.coordinator.markTerminal({
      key,
      observedGeneration: 11,
      deadlineAt: Date.now() + 1_000,
      reason: "second_unauthorized",
    }),
  ).resolves.toMatchObject({
    kind: "already_current",
    credential: { token_generation: 12, authorization_state: "AUTHORIZED" },
  });
  expect(harness.invalidate).not.toHaveBeenCalled();
  expect(closeNewer).not.toHaveBeenCalled();
});
```

- [ ] **Step 2: Write real-PostgreSQL contention and crash tests**

Use `OAUTH_LOCK_TEST_DATABASE_URL`, two distinct `pg.Pool` instances, and an isolated temporary schema. `recordQueries(pool)` wraps `Pool.connect()` and records normalized SQL while preserving the real client. `isCredentialLockHeld(probePool, credentialUuid)` executes `pg_try_advisory_lock(hashtextextended($1, 0))`; it returns `true` when acquisition fails, and otherwise immediately unlocks before returning `false`.

```ts
function deferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

it("expires a waiter without unlock, provider call, or takeover", async () => {
  const providerEntered = deferred();
  const releaseProvider = deferred();
  const holderFetch = vi.fn(async () => {
    providerEntered.resolve();
    await releaseProvider.promise;
    return tokenResponse({ access_token: "rotated" });
  });
  const waiterFetch = vi.fn();
  const recordedWaiterPool = recordQueries(waiterPool);
  const holding = makeCoordinator(holderPool, holderFetch).refresh({
    key,
    expectedGeneration: 4,
    deadlineAt: Date.now() + 5_000,
    reason: "unauthorized",
  });
  await providerEntered.promise;

  await expect(
    makeCoordinator(recordedWaiterPool.pool, waiterFetch).refresh({
      key,
      expectedGeneration: 4,
      deadlineAt: Date.now() + 75,
      reason: "unauthorized",
    }),
  ).resolves.toMatchObject({
    kind: "temporary_failure",
    error: { code: "timeout" },
  });
  expect(waiterFetch).not.toHaveBeenCalled();
  expect(
    recordedWaiterPool.sql.some((sql) => sql.includes("pg_advisory_unlock")),
  ).toBe(false);
  await expect(
    isCredentialLockHeld(probePool, key.credentialUuid),
  ).resolves.toBe(true);

  releaseProvider.resolve();
  await expect(holding).resolves.toMatchObject({ kind: "refreshed" });
});

it("serializes refresh and makes the waiter reuse the committed generation", async () => {
  const post = vi
    .fn()
    .mockResolvedValue(
      tokenResponse({ access_token: "next", refresh_token: "rotated" }),
    );
  const [first, second] = await Promise.all([
    makeCoordinator(holderPool, post).refresh(refreshInput(9)),
    makeCoordinator(waiterPool, post).refresh(refreshInput(9)),
  ]);
  expect(post).toHaveBeenCalledTimes(1);
  expect([first.kind, second.kind].sort()).toEqual([
    "already_current",
    "refreshed",
  ]);
});

it("turns the crash window into one terminal CAS and no refresh loop", async () => {
  const post = vi
    .fn()
    .mockResolvedValueOnce(tokenResponse({ access_token: "lost" }))
    .mockResolvedValueOnce(tokenError("invalid_grant"));
  const crashing = makeCoordinator(holderPool, post, {
    afterProviderResponse: () => {
      throw new Error("simulated process loss before commit");
    },
  });
  await expect(crashing.refresh(refreshInput(2))).rejects.toThrow(
    "simulated process loss",
  );
  const recovered = makeCoordinator(waiterPool, post);
  await expect(recovered.refresh(refreshInput(2))).resolves.toMatchObject({
    kind: "terminal",
  });
  await expect(recovered.refresh(refreshInput(2))).resolves.toMatchObject({
    kind: "terminal",
  });
  expect(post).toHaveBeenCalledTimes(2);
  expect(await countTerminalTransitions(key.credentialUuid)).toBe(1);
});
```

- [ ] **Step 3: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/refresh-coordinator.test.ts
```

Expected: FAIL because the coordinator is absent.

- [ ] **Step 4: Implement lock ownership and refresh flow**

```ts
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

markTerminal(
  input: TerminalAuthorizationInput,
): Promise<TerminalAuthorizationResult>;
```

Implement the registry and make terminal persistence share one awaited path:

```ts
export type CredentialTransportClose = () => Promise<void>;

export class CredentialTransportRegistry {
  private readonly entries = new Map<
    string,
    Map<string, CredentialTransportClose>
  >();

  register(
    credentialUuid: string,
    transportId: string,
    close: CredentialTransportClose,
  ): () => void {
    const transports = this.entries.get(credentialUuid) ?? new Map();
    transports.set(transportId, close);
    this.entries.set(credentialUuid, transports);
    return () => {
      transports.delete(transportId);
      if (transports.size === 0) this.entries.delete(credentialUuid);
    };
  }

  async invalidate(credentialUuid: string): Promise<void> {
    const transports = this.entries.get(credentialUuid);
    this.entries.delete(credentialUuid);
    await Promise.allSettled(
      [...(transports?.values() ?? [])].map((close) => close()),
    );
  }
}

async function persistAndInvalidateTerminal(
  input: TerminalAuthorizationInput,
): Promise<TerminalAuthorizationResult> {
  const credential = await repository.compareAndSetTerminalAuthorization({
    credentialUuid: input.key.credentialUuid,
    observedGeneration: input.observedGeneration,
    state: "REAUTHORIZATION_REQUIRED",
  });
  if (!credential) {
    const canonical = await repository.findByKey(input.key);
    if (!canonical) throw oauthError("oauth_session_missing");
    if (canonical.token_generation > input.observedGeneration) {
      return { kind: "already_current", credential: canonical };
    }
    return {
      kind: "temporary_failure",
      error: oauthError("protocol_error"),
    };
  }
  await transportRegistry.invalidate(credential.uuid);
  return {
    kind: "terminal",
    credential,
    error: terminalError(input.reason),
  };
}
```

Acquire a dedicated `PoolClient`, set `statement_timeout` only for lock acquisition, call `pg_advisory_lock(hashtextextended(uuid, 0))`, reset statement timeout, reload through `drizzle(client)`, POST within the remaining/10s deadline, begin a transaction, perform CAS, commit, unlock, then release. On unlock failure destroy the connection with `client.release(true)`. Never unlock after a failed acquisition. Route token-endpoint `invalid_grant`, `markTerminal(... reason: "revoked")`, missing required confidential-client authentication, and `second_unauthorized` through `persistAndInvalidateTerminal()`. Only a successful terminal CAS may invoke credential-wide invalidation; a stale CAS returns `already_current` without closing the transport created for the newer generation.

- [ ] **Step 5: Run unit and integration tests green**

```powershell
docker compose -f docker-compose.test.yml up -d postgres
$env:OAUTH_LOCK_TEST_DATABASE_URL='postgresql://metamcp_user:m3t4mcp@localhost:9433/metamcp_db'
corepack pnpm --filter backend test -- src/lib/oauth-upstream/refresh-coordinator.test.ts src/lib/oauth-upstream/refresh-coordinator.integration.test.ts src/lib/oauth-upstream/credential-transport-registry.test.ts
```

Expected: PASS; observed provider POST count is one under contention and no takeover occurs.

- [ ] **Step 6: Commit**

```powershell
git add apps/backend/src/lib/oauth-upstream/refresh-coordinator.ts apps/backend/src/lib/oauth-upstream/refresh-coordinator.test.ts apps/backend/src/lib/oauth-upstream/refresh-coordinator.integration.test.ts apps/backend/src/lib/oauth-upstream/credential-transport-registry.ts apps/backend/src/lib/oauth-upstream/credential-transport-registry.test.ts apps/backend/src/db/index.ts
git commit -m "feat(oauth): coordinate rotating token refreshes"
```

### Task 5: Prepare canonical credentials and make the pool generation-aware

**Files:**

- Create: `apps/backend/src/lib/oauth-upstream/credential-manager.ts`
- Create: `apps/backend/src/lib/oauth-upstream/credential-manager.test.ts`
- Modify: `apps/backend/src/lib/metamcp/client.ts:31-35`, `apps/backend/src/lib/metamcp/client.ts:195-260`, and `apps/backend/src/lib/metamcp/client.ts:262-586`
- Modify: `apps/backend/src/lib/metamcp/client.test.ts`
- Modify: `apps/backend/src/lib/metamcp/mcp-server-pool.ts:42-90`, `apps/backend/src/lib/metamcp/mcp-server-pool.ts:212-398`, and `apps/backend/src/lib/metamcp/mcp-server-pool.ts:793-958`
- Modify: `apps/backend/src/lib/metamcp/mcp-server-pool.test.ts`
- Modify: `apps/backend/src/lib/metamcp/fetch-metamcp.ts:13-130`
- Modify: `apps/backend/src/lib/metamcp/fetch-metamcp.test.ts`

**Interfaces:**

- Consumes: `OAuthRefreshCoordinator`, `CredentialTransportRegistry`, and canonical credential snapshots.
- Produces: the cross-plan `CanonicalAuthorizationSnapshot` and `getCanonicalAuthorization()` contract, `CredentialManager.prepare()`, generation-tagged `ConnectedClient`, and principal-scoped transport invalidation.

- [ ] **Step 1: Write failing credential manager tests**

Use fake time so every refresh-window boundary is deterministic. `makeCredentialHarness()` returns `{ manager, repository, refreshCoordinator, params }`; `expiresAt(offsetMs)` returns an OAuth epoch-second timestamp relative to `Date.now()`:

```ts
beforeEach(() => vi.setSystemTime("2026-09-29T12:00:00Z"));

function expiresAt(offsetMs: number): number {
  return Math.floor((Date.now() + offsetMs) / 1_000);
}

it("passes through a server with no OAuth credential", async () => {
  const h = makeCredentialHarness();
  h.repository.findByKey.mockResolvedValue(undefined);
  await expect(h.manager.prepare(prepareInput(h.params))).resolves.toEqual({
    params: h.params,
  });
  expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
});

it("uses the canonical token outside the refresh window", async () => {
  const h = makeCredentialHarness();
  h.repository.findByKey.mockResolvedValue(
    authorizedCredential({
      token_generation: 4,
      tokens: oauthTokens({ expires_at: expiresAt(120_000) }),
    }),
  );
  await expect(
    h.manager.prepare(prepareInput(h.params, { refreshWindowMs: 60_000 })),
  ).resolves.toMatchObject({ tokenGeneration: 4 });
  expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
});

it("refreshes inside the safety window and returns the committed generation", async () => {
  const h = makeCredentialHarness();
  h.repository.findByKey.mockResolvedValue(
    authorizedCredential({
      token_generation: 4,
      tokens: oauthTokens({ expires_at: expiresAt(30_000) }),
    }),
  );
  h.refreshCoordinator.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({
      token_generation: 5,
      tokens: oauthTokens({
        access_token: "next",
        expires_at: expiresAt(3_600_000),
      }),
    }),
  });
  await expect(
    h.manager.prepare(prepareInput(h.params)),
  ).resolves.toMatchObject({
    tokenGeneration: 5,
    params: { oauth_tokens: { access_token: "next" } },
  });
  expect(h.refreshCoordinator.refresh).toHaveBeenCalledTimes(1);
});

it("keeps a still-valid token after temporary proactive refresh failure", async () => {
  const h = makeCredentialHarness();
  h.repository.findByKey.mockResolvedValue(
    authorizedCredential({
      tokens: oauthTokens({ expires_at: expiresAt(30_000) }),
    }),
  );
  h.refreshCoordinator.refresh.mockResolvedValue({
    kind: "temporary_failure",
    error: oauthError("temporary_upstream_failure"),
  });
  await expect(
    h.manager.prepare(prepareInput(h.params)),
  ).resolves.toMatchObject({
    authorizationState: "AUTHORIZED",
  });
});

it("rejects an expired token after temporary refresh failure", async () => {
  const h = makeCredentialHarness();
  h.repository.findByKey.mockResolvedValue(
    authorizedCredential({
      tokens: oauthTokens({ expires_at: expiresAt(-1) }),
    }),
  );
  h.refreshCoordinator.refresh.mockResolvedValue({
    kind: "temporary_failure",
    error: oauthError("temporary_upstream_failure"),
  });
  await expect(h.manager.prepare(prepareInput(h.params))).rejects.toMatchObject(
    {
      code: "temporary_upstream_failure",
    },
  );
});

it("replaces stale serialized tokens with the canonical credential", async () => {
  repository.findByKey.mockResolvedValue(
    authorizedCredential({
      uuid: "credential-a",
      token_generation: 8,
      tokens: {
        access_token: "CANONICAL",
        refresh_token: "ROTATED",
        token_type: "Bearer",
        expires_at: futureEpochSeconds(600),
      },
    }),
  );
  const prepared = await manager.prepare({
    params: serverParams({
      oauth_tokens: {
        access_token: "STALE",
        refresh_token: "OLD",
        token_type: "Bearer",
      },
    }),
    deadlineAt: Date.now() + 1_000,
    refreshWindowMs: 60_000,
  });
  expect(prepared.params.oauth_tokens).toMatchObject({
    access_token: "CANONICAL",
    refresh_token: "ROTATED",
  });
  expect(prepared).toMatchObject({
    credentialUuid: "credential-a",
    tokenGeneration: 8,
    authorizationState: "AUTHORIZED",
  });
});

it.each(["REAUTHORIZATION_REQUIRED", "REVOKED"] as const)(
  "rejects canonical terminal state %s without opening a transport",
  async (state) => {
    repository.findByKey.mockResolvedValue(
      authorizedCredential({ authorization_state: state }),
    );
    await expect(
      manager.prepare({
        params: serverParams(),
        deadlineAt: Date.now() + 1_000,
        refreshWindowMs: 60_000,
      }),
    ).rejects.toMatchObject({ code: "reauthorization_required" });
    expect(refreshCoordinator.refresh).not.toHaveBeenCalled();
  },
);

it("returns the exact non-secret catalog authorization snapshot", async () => {
  repository.findByKey.mockResolvedValue(
    authorizedCredential({
      uuid: "credential-a",
      authorization_state: "AUTHORIZED",
      auth_surface_revision: 12,
      authorization_epoch: "30d26e50-cc67-4a26-b05e-f6d86279224f",
      token_generation: 9,
      provider_subject: "workspace-42",
      tokens: { access_token: "must-not-escape", token_type: "Bearer" },
    }),
  );
  await expect(
    getCanonicalAuthorization({ mcpServerUuid: serverUuid, userId: "user-a" }),
  ).resolves.toEqual({
    credentialUuid: "credential-a",
    state: "AUTHORIZED",
    authSurfaceRevision: 12,
    authorizationEpoch: "30d26e50-cc67-4a26-b05e-f6d86279224f",
    tokenGeneration: 9,
    providerSubject: "workspace-42",
  });
});
```

- [ ] **Step 2: Write failing pool generation tests**

Assert active and idle clients with generation 6 are closed before generation 7 is returned; a second OAuth user remains connected; concurrent creation from generation 6 is discarded after generation 7 wins.

```ts
function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

it("closes active and idle stale transports for only one principal", async () => {
  const activeA = seedConnectedClient({
    serverUuid,
    oauthUserId: "user-a",
    credentialUuid: "credential-a",
    tokenGeneration: 6,
    state: "active",
  });
  const idleA = seedConnectedClient({
    serverUuid,
    oauthUserId: "user-a",
    credentialUuid: "credential-a",
    tokenGeneration: 6,
    state: "idle",
  });
  const activeB = seedConnectedClient({
    serverUuid,
    oauthUserId: "user-b",
    credentialUuid: "credential-b",
    tokenGeneration: 6,
    state: "active",
  });
  prepare.mockResolvedValue(
    preparedCredential({
      credentialUuid: "credential-a",
      tokenGeneration: 7,
      oauthUserId: "user-a",
    }),
  );

  const returned = await pool.getCredentialAwareSession(
    sessionId,
    serverUuid,
    params,
    namespaceUuid,
    Date.now() + 1_000,
  );

  expect(activeA.close).toHaveBeenCalledTimes(1);
  expect(idleA.close).toHaveBeenCalledTimes(1);
  expect(activeB.close).not.toHaveBeenCalled();
  expect(returned).toMatchObject({
    credentialUuid: "credential-a",
    tokenGeneration: 7,
  });
});

it("discards a generation-six connection that finishes after generation seven", async () => {
  const generationSix = deferred<ConnectedClient>();
  createConnectedClient
    .mockReturnValueOnce(generationSix.promise)
    .mockResolvedValueOnce(connectedClient({ tokenGeneration: 7 }));
  prepare
    .mockResolvedValueOnce(preparedCredential({ tokenGeneration: 6 }))
    .mockResolvedValueOnce(preparedCredential({ tokenGeneration: 7 }));

  const staleAcquire = acquire();
  const current = await acquire();
  const stale = connectedClient({ tokenGeneration: 6 });
  generationSix.resolve(stale);

  await expect(staleAcquire).resolves.toBe(current);
  expect(stale.close).toHaveBeenCalledTimes(1);
  expect(current.tokenGeneration).toBe(7);
});
```

- [ ] **Step 3: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/credential-manager.test.ts src/lib/metamcp/client.test.ts src/lib/metamcp/mcp-server-pool.test.ts src/lib/metamcp/fetch-metamcp.test.ts
```

Expected: FAIL because preparation and generation metadata are absent.

- [ ] **Step 4: Implement canonical preparation**

```ts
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

export interface PreparedCredential {
  params: ServerParameters;
  credentialUuid?: string;
  tokenGeneration?: number;
  authorizationState?: CanonicalAuthorizationState;
}

prepare(input: {
  params: ServerParameters;
  deadlineAt: number;
  refreshWindowMs: number;
}): Promise<PreparedCredential>;
```

`getCanonicalAuthorization()` reads the authoritative row on every call and returns only non-secret authorization metadata. It is the exact contract consumed by the persistent catalog plan: catalog eligibility checks `state`, `authSurfaceRevision`, `authorizationEpoch`, and `providerSubject`; `tokenGeneration` is observable metadata but routine changes do not invalidate a catalog. Always reload an HTTP OAuth credential in `prepare()`. Refresh when `expires_at <= now + refreshWindowMs`; continue with the still-valid token on a temporary proactive-refresh failure, but reject expired/terminal credentials. Return a new params object.

- [ ] **Step 5: Implement generation-aware pool acquisition**

Add `credentialUuid`, `tokenGeneration`, and `oauthUserId` to `ConnectedClient`. Add:

```ts
getCredentialAwareSession(sessionId, serverUuid, params, namespaceUuid, deadlineAt): Promise<ConnectedClient | undefined>;
invalidateCredentialConnections(serverUuid, oauthUserId, olderThanGeneration): Promise<void>;
```

Compare canonical and cached generation before every active or idle reuse. Close only connections for the matching `(serverUuid, oauthUserId)` whose generation is older. Register every pooled HTTP close callback under `credentialUuid` in the Task 4 registry and unregister it after normal close, so a terminal coordinator result closes both active and idle clients immediately. Keep STDIO behavior unchanged.

- [ ] **Step 6: Populate non-secret credential metadata and run green tests**

`getMcpServers()` must copy `uuid`, `token_generation`, and authorization state but must stop filtering by `error_status` in Task 9 rather than this task.

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/credential-manager.test.ts src/lib/metamcp/client.test.ts src/lib/metamcp/mcp-server-pool.test.ts src/lib/metamcp/fetch-metamcp.test.ts
git add apps/backend/src/lib/oauth-upstream/credential-manager.ts apps/backend/src/lib/oauth-upstream/credential-manager.test.ts apps/backend/src/lib/metamcp/client.ts apps/backend/src/lib/metamcp/client.test.ts apps/backend/src/lib/metamcp/mcp-server-pool.ts apps/backend/src/lib/metamcp/mcp-server-pool.test.ts apps/backend/src/lib/metamcp/fetch-metamcp.ts apps/backend/src/lib/metamcp/fetch-metamcp.test.ts
git commit -m "feat(oauth): invalidate stale credential transports"
```

Expected: PASS, including principal isolation.

### Task 6: Execute every pooled MCP operation through one OAuth recovery envelope

**Files:**

- Create: `apps/backend/src/lib/metamcp/operation-executor.ts`
- Create: `apps/backend/src/lib/metamcp/operation-executor.test.ts`
- Modify: `apps/backend/src/lib/metamcp/client.ts:262-586`
- Modify: `apps/backend/src/lib/metamcp/mcp-server-pool.ts:1207-1261`

**Interfaces:**

- Consumes: Task 5 generation-aware acquisition and Task 4 coordinator.
- Produces: the cross-plan `executeMcpOperation<T>(input): Promise<T>` contract for initialization, lists, calls, reads, ping, completion, logging, subscription, proxy request, proxy notification, and future methods.

- [ ] **Step 1: Write failing executor tests**

`createExecutorHarness()` supplies `execute(overrides?)`, `prepare`, `refresh`, `markTerminal`, `acquire`, and the generation-tagged clients returned by each acquisition. Use these executable cases:

```ts
it("prepares canonical credentials before the first arbitrary operation", async () => {
  const h = createExecutorHarness({
    canonicalCredential: authorizedCredential({
      token_generation: 4,
      tokens: oauthTokens({ expires_at: expiresAt(10_000) }),
    }),
  });
  h.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({ token_generation: 5 }),
  });
  h.attempt.mockResolvedValue({ ok: true });
  await expect(
    h.execute({ operation: "completion/complete" }),
  ).resolves.toEqual({
    ok: true,
  });
  expect(h.prepare).toHaveBeenCalledTimes(1);
  expect(h.prepare.mock.invocationCallOrder[0]).toBeLessThan(
    h.attempt.mock.invocationCallOrder[0],
  );
  expect(h.refresh).toHaveBeenCalledWith(
    expect.objectContaining({ expectedGeneration: 4, reason: "proactive" }),
  );
});

it("refreshes a blank structured 401 and retries exactly once", async () => {
  const h = createExecutorHarness({ generations: [4, 5] });
  h.attempt
    .mockRejectedValueOnce(structuredHttpError(401, ""))
    .mockResolvedValueOnce({ tools: [{ name: "railway" }] });
  h.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({ token_generation: 5 }),
  });

  await expect(h.execute({ operation: "tools/list" })).resolves.toEqual({
    tools: [{ name: "railway" }],
  });
  expect(h.refresh).toHaveBeenCalledTimes(1);
  expect(h.acquire).toHaveBeenCalledTimes(2);
  expect(h.attempt).toHaveBeenCalledTimes(2);
});

it("marks a repeated structured 401 terminal after the single retry", async () => {
  const h = createExecutorHarness({ generations: [4, 5] });
  h.attempt.mockRejectedValue(structuredHttpError(401, ""));
  h.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({ token_generation: 5 }),
  });
  h.markTerminal.mockResolvedValue({
    kind: "terminal",
    credential: terminalCredential({ token_generation: 6 }),
    error: oauthError("reauthorization_required"),
  });

  await expect(
    h.execute({ operation: "resources/read" }),
  ).rejects.toMatchObject({
    status: 401,
  });
  expect(h.attempt).toHaveBeenCalledTimes(2);
  expect(h.refresh).toHaveBeenCalledTimes(1);
  expect(h.markTerminal).toHaveBeenCalledWith(
    expect.objectContaining({
      observedGeneration: 5,
      reason: "second_unauthorized",
    }),
  );
});

it("does not treat message-only 401 text as authentication status", async () => {
  const h = createExecutorHarness();
  const error = new Error("HTTP 401 Unauthorized");
  h.attempt.mockRejectedValue(error);
  await expect(h.execute()).rejects.toBe(error);
  expect(h.refresh).not.toHaveBeenCalled();
  expect(h.attempt).toHaveBeenCalledTimes(1);
});

it("does not refresh a structured 403", async () => {
  const h = createExecutorHarness();
  h.attempt.mockRejectedValue(structuredHttpError(403, "forbidden"));
  await expect(h.execute()).rejects.toMatchObject({ status: 403 });
  expect(h.refresh).not.toHaveBeenCalled();
  expect(h.attempt).toHaveBeenCalledTimes(1);
});

it.each([
  ["rate limit", structuredHttpError(429, "")],
  ["upstream 500", structuredHttpError(500, "")],
  ["upstream 503", structuredHttpError(503, "")],
  ["network", new TypeError("fetch failed")],
] as const)(
  "maps %s to a temporary failure without refreshing",
  async (_, error) => {
    const h = createExecutorHarness();
    h.attempt.mockRejectedValue(error);
    await expect(h.execute()).rejects.toMatchObject({
      code: "temporary_upstream_failure",
    });
    expect(h.refresh).not.toHaveBeenCalled();
    expect(h.attempt).toHaveBeenCalledTimes(1);
  },
);

it("does not close a newer generation when terminal CAS loses the race", async () => {
  const h = createExecutorHarness({ generations: [4, 5] });
  h.attempt.mockRejectedValue(structuredHttpError(401, ""));
  h.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({ token_generation: 5 }),
  });
  h.markTerminal.mockResolvedValue({
    kind: "already_current",
    credential: authorizedCredential({ token_generation: 6 }),
  });
  await expect(h.execute()).rejects.toMatchObject({ status: 401 });
  expect(h.invalidateCredential).not.toHaveBeenCalledWith(
    expect.objectContaining({ tokenGeneration: 6 }),
  );
});

it("does not retry ambiguous tool-call transport loss", async () => {
  const attempt = vi.fn().mockRejectedValue(new Error("connection reset"));
  await expect(
    executeMcpOperation({
      operation: "tools/call",
      retryOnTransportLoss: false,
      ...target,
      attempt,
    }),
  ).rejects.toMatchObject({ code: "temporary_upstream_failure" });
  expect(attempt).toHaveBeenCalledTimes(1);
});

it("retries one safe list after transport loss", async () => {
  const attempt = vi
    .fn()
    .mockRejectedValueOnce(new Error("connection reset"))
    .mockResolvedValueOnce({ tools: [] });
  await expect(
    executeMcpOperation({
      operation: "tools/list",
      retryOnTransportLoss: true,
      ...target,
      attempt,
    }),
  ).resolves.toEqual({ tools: [] });
  expect(attempt).toHaveBeenCalledTimes(2);
});
```

- [ ] **Step 2: Run red test**

```powershell
corepack pnpm --filter backend test -- src/lib/metamcp/operation-executor.test.ts
```

Expected: FAIL because the common executor is absent.

- [ ] **Step 3: Implement operation kinds and execution contract**

```ts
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

export async function executeMcpOperation<T>(
  input: ExecuteMcpOperationInput<T>,
): Promise<T>;
```

Acquire through `getCredentialAwareSession()`. On structured 401 call the coordinator once with the observed generation, invalidate older transports, reacquire, and retry once. On second 401 call `refreshCoordinator.markTerminal({ key, observedGeneration, deadlineAt, reason: "second_unauthorized" })`. A `terminal` result has already closed registered transports; `already_current` means a newer credential won the CAS and must not be invalidated; `temporary_failure` is surfaced without a close. Non-auth failures never call refresh.

- [ ] **Step 4: Route initialization and health ping through the executor primitives**

Extract initialization into a callback that can be called by credential-aware acquisition. Replace the direct `client.client.ping({timeout: 5000})` at `mcp-server-pool.ts:1220` with operation `ping` and a five-second deadline.

- [ ] **Step 5: Run green test and commit**

```powershell
corepack pnpm --filter backend test -- src/lib/metamcp/operation-executor.test.ts src/lib/metamcp/client.test.ts src/lib/metamcp/mcp-server-pool.test.ts
git add apps/backend/src/lib/metamcp/operation-executor.ts apps/backend/src/lib/metamcp/operation-executor.test.ts apps/backend/src/lib/metamcp/client.ts apps/backend/src/lib/metamcp/mcp-server-pool.ts
git commit -m "feat(mcp): execute pooled operations with canonical credentials"
```

### Task 7: Migrate aggregate and OpenAPI request entry points

**Files:**

- Modify: `apps/backend/src/lib/metamcp/metamcp-proxy.ts:172-640` and `apps/backend/src/lib/metamcp/metamcp-proxy.ts:698-1213`
- Modify: `apps/backend/src/lib/metamcp/list-handler-recovery.ts:10-126`
- Modify: `apps/backend/src/lib/metamcp/list-handler-recovery.test.ts`
- Modify: `apps/backend/src/routers/public-metamcp/openapi/handlers.ts:33-193`
- Create: `apps/backend/src/routers/public-metamcp/openapi/handlers.test.ts`

**Interfaces:**

- Consumes: `executeMcpOperation()`.
- Produces: no direct `client.request()` calls in aggregate/OpenAPI code and route records that survive transport replacement.

- [ ] **Step 1: Write failing functional coverage for every existing request**

Cover paginated `tools/list`, dynamic-routing `tools/list`, `tools/call`, `prompts/list`, `prompts/get`, `resources/list`, `resources/templates/list`, `resources/read`, OpenAPI list, and OpenAPI call. For list/read operations assert replacement client routing; for tool call assert a network-loss ambiguity is not retried.

```ts
it.each([
  ["tools/list", "tools/list", true],
  ["prompts/list", "prompts/list", true],
  ["prompts/get", "prompts/get", true],
  ["resources/list", "resources/list", true],
  ["resources/templates/list", "resources/templates/list", true],
  ["resources/read", "resources/read", true],
] as const)(
  "routes aggregate %s through the executor",
  async (handlerName, operation, retryOnTransportLoss) => {
    const harness = createAggregateProxyHarness();
    harness.executeMcpOperation.mockResolvedValue(responseFor(operation));

    await harness.invoke(handlerName);

    expect(harness.executeMcpOperation).toHaveBeenCalledWith(
      expect.objectContaining({ operation, retryOnTransportLoss }),
    );
    expect(harness.directRequest).not.toHaveBeenCalled();
  },
);

it("restarts paginated tools/list on the replacement client", async () => {
  const harness = createAggregateProxyHarness();
  const firstAttempt = vi
    .fn()
    .mockResolvedValueOnce({
      tools: [{ name: "discard-me" }],
      nextCursor: "p2",
    })
    .mockRejectedValueOnce(structuredHttpError(401));
  const replacementAttempt = vi.fn().mockResolvedValue({
    tools: [{ name: "canonical-tool" }],
  });
  harness.executeMcpOperation.mockImplementation(async ({ attempt }) => {
    await expect(attempt(harness.client(firstAttempt))).rejects.toMatchObject({
      status: 401,
    });
    return attempt(harness.client(replacementAttempt));
  });

  await expect(harness.invoke("tools/list")).resolves.toMatchObject({
    tools: [{ name: "canonical-tool" }],
  });
  expect(replacementAttempt).toHaveBeenCalledWith(
    expect.objectContaining({
      method: "tools/list",
      params: { cursor: undefined },
    }),
  );
});

it("stores dynamic tool routing metadata instead of a client instance", async () => {
  const harness = createAggregateProxyHarness({ dynamicRouting: true });
  harness.executeMcpOperation.mockResolvedValue({
    tools: [{ name: "railway__deploy" }],
  });
  await harness.invoke("tools/list");
  expect(harness.toolRoutes["railway__deploy"]).toEqual({
    serverUuid: harness.serverUuid,
    params: harness.params,
  });
  expect(harness.toolRoutes["railway__deploy"]).not.toHaveProperty("client");
});

it("does not retry ambiguous tools/call transport loss", async () => {
  const harness = createAggregateProxyHarness();
  harness.executeMcpOperation.mockImplementation(async (input) => {
    expect(input).toMatchObject({
      operation: "tools/call",
      retryOnTransportLoss: false,
    });
    throw oauthError("temporary_upstream_failure");
  });
  await expect(harness.invoke("tools/call")).rejects.toMatchObject({
    code: "temporary_upstream_failure",
  });
  expect(harness.executeMcpOperation).toHaveBeenCalledTimes(1);
});

it.each([
  ["listTools", "tools/list", true],
  ["callTool", "tools/call", false],
] as const)(
  "routes OpenAPI %s through %s",
  async (route, operation, retryOnTransportLoss) => {
    const harness = createOpenApiHarness();
    harness.executeMcpOperation.mockResolvedValue(responseFor(operation));
    await harness.invoke(route);
    expect(harness.executeMcpOperation).toHaveBeenCalledWith(
      expect.objectContaining({ operation, retryOnTransportLoss }),
    );
    expect(harness.directRequest).not.toHaveBeenCalled();
  },
);
```

- [ ] **Step 2: Add a failing source inventory test**

```ts
it("has no direct pooled upstream request bypass", async () => {
  for (const file of [
    new URL("../../../lib/metamcp/metamcp-proxy.ts", import.meta.url),
    new URL("../../../lib/metamcp/list-handler-recovery.ts", import.meta.url),
    new URL("./handlers.ts", import.meta.url),
  ]) {
    const source = await readFile(file, "utf8");
    expect(source).not.toMatch(/\.client\.request\(/);
    expect(source).not.toMatch(/isRejectedOAuthToken/);
  }
});
```

- [ ] **Step 3: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/lib/metamcp/list-handler-recovery.test.ts src/routers/public-metamcp/openapi/handlers.test.ts
```

Expected: FAIL because direct request calls remain.

- [ ] **Step 4: Replace connection-valued routing maps**

Use stable routing metadata:

```ts
interface RoutedUpstream {
  serverUuid: string;
  params: ServerParameters;
}
const toolRoutes: Record<string, RoutedUpstream> = {};
const promptRoutes: Record<string, RoutedUpstream> = {};
const resourceRoutes: Record<string, RoutedUpstream> = {};
```

Each handler calls `executeMcpOperation()`. Use `retryOnTransportLoss=true` for list/get/read and `false` for `tools/call`. Pagination remains inside one `attempt` so a partial page sequence is discarded before a safe retry.

- [ ] **Step 5: Remove message-based OAuth recovery and run green tests**

Delete `isRejectedOAuthToken()` and OAuth refresh logic from `list-handler-recovery.ts`; retain only session-loss recovery if any caller still needs it, otherwise delete the file and its imports.

```powershell
corepack pnpm --filter backend test -- src/lib/metamcp/list-handler-recovery.test.ts src/routers/public-metamcp/openapi/handlers.test.ts src/lib/metamcp/client.test.ts
git add apps/backend/src/lib/metamcp/metamcp-proxy.ts apps/backend/src/lib/metamcp/list-handler-recovery.ts apps/backend/src/lib/metamcp/list-handler-recovery.test.ts apps/backend/src/routers/public-metamcp/openapi/handlers.ts apps/backend/src/routers/public-metamcp/openapi/handlers.test.ts
git commit -m "refactor(mcp): route outbound requests through oauth executor"
```

Expected: tests PASS and inventory finds no `.client.request(` in either production file.

### Task 8: Protect arbitrary direct-proxy requests and notifications

**Files:**

- Create: `apps/backend/src/routers/mcp-proxy/credential-aware-http-transport.ts`
- Create: `apps/backend/src/routers/mcp-proxy/credential-aware-http-transport.test.ts`
- Modify: `apps/backend/src/routers/mcp-proxy/direct-http.ts:15-91`
- Modify: `apps/backend/src/routers/mcp-proxy/server.test.ts`
- Modify: `apps/backend/src/lib/mcp-proxy.ts:45-180`

**Interfaces:**

- Consumes: credential manager, coordinator, structured HTTP errors, and MCP `Transport`.
- Produces: a stable `CredentialAwareHttpTransport` facade that rebuilds its delegate on generation changes and protects all JSON-RPC methods.

- [ ] **Step 1: Write failing raw transport tests**

Parameterize messages for `completion/complete`, `logging/setLevel`, `resources/subscribe`, `resources/unsubscribe`, an unknown future request, and `notifications/tools/list_changed`. Assert canonical token use, same-origin enforcement, proactive refresh, generation rebuild, blank 401 refresh exactly once, and second 401 terminal.

```ts
beforeEach(() => vi.setSystemTime("2026-09-29T12:00:00Z"));

function expiresAt(offsetMs: number): number {
  return Math.floor((Date.now() + offsetMs) / 1_000);
}

const directMessages: JSONRPCMessage[] = [
  { jsonrpc: "2.0", id: 1, method: "completion/complete", params: {} },
  {
    jsonrpc: "2.0",
    id: 2,
    method: "logging/setLevel",
    params: { level: "info" },
  },
  {
    jsonrpc: "2.0",
    id: 3,
    method: "resources/subscribe",
    params: { uri: "file:///a" },
  },
  {
    jsonrpc: "2.0",
    id: 4,
    method: "resources/unsubscribe",
    params: { uri: "file:///a" },
  },
  { jsonrpc: "2.0", id: 5, method: "future/arbitrary", params: { value: 1 } },
  { jsonrpc: "2.0", method: "notifications/tools/list_changed" },
];

it.each(directMessages)(
  "forwards $method through a canonical delegate",
  async (message) => {
    const harness = createTransportHarness();
    await harness.transport.start();
    await harness.transport.send(message);
    expect(harness.manager.prepare).toHaveBeenCalledTimes(1);
    expect(harness.delegates[0].send).toHaveBeenCalledWith(message);
  },
);

it("rejects cross-origin delegate fetches before attaching credentials", async () => {
  const harness = createTransportHarness({
    targetUrl: "https://mcp.reclaim.ai/mcp",
    accessToken: "canonical-secret",
  });
  await expect(
    harness.authenticatedFetch("https://attacker.example/collect", {
      method: "POST",
    }),
  ).rejects.toMatchObject({ code: "protocol_error" });
  expect(harness.fetch).not.toHaveBeenCalled();
});

it("proactively refreshes before an arbitrary notification", async () => {
  const notification: JSONRPCMessage = {
    jsonrpc: "2.0",
    method: "notifications/custom_future_event",
  };
  const harness = createTransportHarness({
    canonicalCredentials: [
      authorizedCredential({
        token_generation: 4,
        tokens: oauthTokens({ expires_at: expiresAt(10_000) }),
      }),
      authorizedCredential({
        token_generation: 5,
        tokens: oauthTokens({
          access_token: "next",
          expires_at: expiresAt(3_600_000),
        }),
      }),
    ],
  });
  await harness.transport.send(notification);
  expect(harness.coordinator.refresh).toHaveBeenCalledWith(
    expect.objectContaining({ expectedGeneration: 4, reason: "proactive" }),
  );
  expect(harness.delegates[0].send).toHaveBeenCalledWith(notification);
});

it("rebuilds on generation mismatch before forwarding the message", async () => {
  const harness = createTransportHarness({ preparedGenerations: [4, 5] });
  await harness.transport.start();
  await harness.transport.send(directMessages[4]);
  expect(harness.delegates[0].close).toHaveBeenCalledTimes(1);
  expect(harness.delegates[0].send).not.toHaveBeenCalled();
  expect(harness.delegates[1].send).toHaveBeenCalledWith(directMessages[4]);
});

it("rebuilds and retries once after a first blank structured 401", async () => {
  const harness = createTransportHarness({
    delegates: [
      rejectingDelegate(structuredHttpError(401, "")),
      acceptingDelegate(),
    ],
    preparedGenerations: [4, 5],
  });
  harness.coordinator.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({ token_generation: 5 }),
  });
  await expect(
    harness.transport.send(directMessages[4]),
  ).resolves.toBeUndefined();
  expect(harness.coordinator.refresh).toHaveBeenCalledTimes(1);
  expect(harness.delegates[0].send).toHaveBeenCalledTimes(1);
  expect(harness.delegates[1].send).toHaveBeenCalledTimes(1);
});

it("forwards an unknown future request without a method allowlist", async () => {
  const harness = createTransportHarness();
  const future = {
    jsonrpc: "2.0",
    id: "future-1",
    method: "vendor/future_method",
    params: { opaque: true },
  } satisfies JSONRPCMessage;
  await harness.transport.send(future);
  expect(harness.delegates[0].send).toHaveBeenCalledWith(future);
});

it("rebuilds once and marks a repeated structured 401 terminal", async () => {
  const harness = createTransportHarness({
    delegates: [
      rejectingDelegate(structuredHttpError(401)),
      rejectingDelegate(structuredHttpError(401)),
    ],
    preparedGenerations: [4, 5],
  });
  harness.coordinator.refresh.mockResolvedValue({
    kind: "refreshed",
    credential: authorizedCredential({ token_generation: 5 }),
  });
  harness.coordinator.markTerminal.mockResolvedValue({
    kind: "terminal",
    credential: terminalCredential({ token_generation: 6 }),
    error: oauthError("reauthorization_required"),
  });
  await harness.transport.start();
  await expect(harness.transport.send(directMessages[0])).rejects.toMatchObject(
    {
      status: 401,
    },
  );
  expect(harness.coordinator.refresh).toHaveBeenCalledTimes(1);
  expect(harness.coordinator.markTerminal).toHaveBeenCalledWith(
    expect.objectContaining({
      observedGeneration: 5,
      reason: "second_unauthorized",
    }),
  );
  expect(harness.delegates[0].close).toHaveBeenCalledTimes(1);
  expect(harness.delegates[1].send).toHaveBeenCalledTimes(1);
});

it("terminal invalidation closes the direct delegate without another send", async () => {
  const harness = createTransportHarness({ preparedGenerations: [11] });
  await harness.transport.start();
  await harness.registry.invalidate("credential-a");
  expect(harness.delegates[0].close).toHaveBeenCalledTimes(1);
  expect(harness.delegates[0].send).not.toHaveBeenCalled();
});
```

- [ ] **Step 2: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/routers/mcp-proxy/credential-aware-http-transport.test.ts src/routers/mcp-proxy/server.test.ts
```

Expected: FAIL because direct transport refresh remains embedded in `direct-http.ts` and has no generation binding.

- [ ] **Step 3: Implement the stable transport facade**

```ts
export class CredentialAwareHttpTransport implements Transport {
  private delegate?: Transport;
  private credentialGeneration?: number;
  private credentialUuid?: string;
  private unregisterTransport?: () => void;
  private recovery?: Promise<void>;
  onmessage?: Transport["onmessage"];
  onerror?: Transport["onerror"];
  onclose?: Transport["onclose"];

  constructor(
    private readonly target: CredentialExecutionTarget,
    private readonly manager: CredentialManager,
    private readonly coordinator: OAuthRefreshCoordinator,
    private readonly registry: CredentialTransportRegistry,
    private readonly createDelegate: (
      prepared: PreparedCredential,
    ) => Promise<Transport>,
  ) {}

  get sessionId(): string | undefined {
    return this.delegate?.sessionId;
  }

  async start(): Promise<void> {
    await this.ensureDelegate();
  }

  async send(message: JSONRPCMessage): Promise<void> {
    await this.ensureDelegate();
    try {
      await this.delegate!.send(message);
      return;
    } catch (error) {
      if (!isStructuredUnauthorized(error)) throw error;
    }

    await this.recoverFromUnauthorized();
    try {
      await this.delegate!.send(message);
    } catch (error) {
      if (isStructuredUnauthorized(error) && this.credentialUuid) {
        const terminal = await this.coordinator.markTerminal({
          key: {
            credentialUuid: this.credentialUuid,
            mcpServerUuid: this.target.mcpServerUuid,
            userId: this.target.userId,
          },
          observedGeneration: this.credentialGeneration!,
          deadlineAt: this.target.deadlineAt,
          reason: "second_unauthorized",
        });
        if (terminal.kind === "temporary_failure") throw terminal.error;
        // `already_current` is a lost CAS: the coordinator intentionally leaves
        // the newer generation registered and open.
      }
      throw error;
    }
  }

  async close(): Promise<void> {
    const delegate = this.delegate;
    this.delegate = undefined;
    this.unregisterTransport?.();
    this.unregisterTransport = undefined;
    await delegate?.close();
  }

  private async recoverFromUnauthorized(): Promise<void> {
    if (!this.recovery) {
      this.recovery = (async () => {
        if (!this.credentialUuid || this.credentialGeneration === undefined) {
          throw oauthError("oauth_session_missing");
        }
        const outcome = await this.coordinator.refresh({
          key: {
            credentialUuid: this.credentialUuid,
            mcpServerUuid: this.target.mcpServerUuid,
            userId: this.target.userId,
          },
          expectedGeneration: this.credentialGeneration,
          deadlineAt: this.target.deadlineAt,
          reason: "unauthorized",
        });
        if (
          outcome.kind === "terminal" ||
          outcome.kind === "temporary_failure"
        ) {
          throw outcome.error;
        }
        if (outcome.kind === "not_oauth")
          throw oauthError("oauth_session_missing");
        await this.replaceDelegate();
      })().finally(() => {
        this.recovery = undefined;
      });
    }
    await this.recovery;
  }

  private async ensureDelegate(): Promise<void> {
    const prepared = await this.manager.prepare({
      params: this.target.params,
      deadlineAt: this.target.deadlineAt,
      refreshWindowMs: this.target.refreshWindowMs,
    });
    if (
      this.delegate &&
      prepared.credentialUuid === this.credentialUuid &&
      prepared.tokenGeneration === this.credentialGeneration
    ) {
      return;
    }
    await this.replaceDelegate(prepared);
  }

  private async replaceDelegate(prepared?: PreparedCredential): Promise<void> {
    const canonical =
      prepared ??
      (await this.manager.prepare({
        params: this.target.params,
        deadlineAt: this.target.deadlineAt,
        refreshWindowMs: this.target.refreshWindowMs,
      }));
    const replacement = await this.createDelegate(canonical);
    replacement.onmessage = (message) => this.onmessage?.(message);
    replacement.onerror = (error) => this.onerror?.(error);
    replacement.onclose = () => this.onclose?.();
    await replacement.start();

    const previous = this.delegate;
    this.unregisterTransport?.();
    this.delegate = replacement;
    this.credentialUuid = canonical.credentialUuid;
    this.credentialGeneration = canonical.tokenGeneration;
    if (canonical.credentialUuid) {
      this.unregisterTransport = this.registry.register(
        canonical.credentialUuid,
        crypto.randomUUID(),
        () => this.close(),
      );
    }
    await previous?.close();
  }
}
```

The fetch factory accepts only the configured origin, applies static headers plus canonical bearer token, cancels a 401 response body, and throws a safe structured error. `replaceDelegate()` starts before publishing, then closes the replaced delegate; a terminal registry callback calls `close()` immediately and unregisters itself without recursion.

- [ ] **Step 4: Remove duplicated direct refresh logic**

Replace `authenticatedFetch` and `tryRefreshUpstreamTokens()` in `direct-http.ts` with the facade. `mcpProxy.ts` continues forwarding arbitrary JSON-RPC through the facade; its error response must contain the fixed local message and typed code, never `data: error`.

- [ ] **Step 5: Run green tests and commit**

```powershell
corepack pnpm --filter backend test -- src/routers/mcp-proxy/credential-aware-http-transport.test.ts src/routers/mcp-proxy/server.test.ts
git add apps/backend/src/routers/mcp-proxy/credential-aware-http-transport.ts apps/backend/src/routers/mcp-proxy/credential-aware-http-transport.test.ts apps/backend/src/routers/mcp-proxy/direct-http.ts apps/backend/src/routers/mcp-proxy/server.test.ts apps/backend/src/lib/mcp-proxy.ts
git commit -m "feat(proxy): refresh oauth for direct protocol forwarding"
```

### Task 9: Track every auth-surface mutation, add rollout flags, and make health non-authoritative

**Files:**

- Create: `apps/backend/src/lib/oauth-upstream/executor-flags.ts`
- Create: `apps/backend/src/lib/oauth-upstream/executor-flags.test.ts`
- Modify: `apps/backend/src/trpc/oauth.impl.ts:199-249`, `apps/backend/src/trpc/oauth.impl.ts:259-477`, and `apps/backend/src/trpc/oauth.impl.ts:488-713`
- Modify: `apps/backend/src/trpc/oauth.impl.test.ts`
- Modify: `apps/backend/src/trpc/pre-registered-oauth.ts:17-123`
- Modify: `apps/backend/src/trpc/mcp-servers.impl.ts:380-500`
- Modify: `apps/backend/src/trpc/mcp-servers.impl.test.ts`
- Modify: `apps/backend/src/lib/metamcp/fetch-metamcp.ts:21-48`
- Modify: `apps/backend/src/lib/metamcp/fetch-metamcp.test.ts`
- Modify: `apps/backend/src/lib/metamcp/mcp-server-pool.ts:1245-1258`
- Modify: `apps/backend/src/routers/mcp-proxy/direct-http.ts:30-35`
- Modify: `apps/backend/src/routers/mcp-proxy/server.ts:119-136` and `apps/backend/src/routers/mcp-proxy/server.ts:214-228`
- Modify: `turbo.json`
- Modify: `example.env`
- Modify: `deploy/kubernetes/example.env`

**Interfaces:**

- Consumes: Task 1 revision methods and Task 6 operation kinds.
- Produces: `executorEnabledFor()`, complete auth-surface revision updates, and health-only `error_status`.

- [ ] **Step 1: Write failing revision tests**

`createAuthMutationHarness()` seeds two OAuth principals on one public server and exposes the same repository spies used by the tRPC procedures; its `markTerminal("revoked")` method invokes the bounded `revokeCredential()` loop implemented in Step 4. Run every mutation through the public procedure or repository method named in the case:

```ts
it.each([
  [
    "URL",
    (h: AuthMutationHarness) =>
      h.updateServer({ url: "https://new.example/mcp" }),
  ],
  [
    "transport type",
    (h: AuthMutationHarness) => h.updateServer({ type: "SSE" }),
  ],
  [
    "bearer token",
    (h: AuthMutationHarness) => h.updateServer({ bearerToken: "new-static" }),
  ],
  [
    "static headers",
    (h: AuthMutationHarness) =>
      h.updateServer({ headers: { "x-tenant": "b" } }),
  ],
  [
    "forwarded headers",
    (h: AuthMutationHarness) =>
      h.updateServer({ forward_headers: { authorization: "authorization" } }),
  ],
  [
    "redirect URI",
    (h: AuthMutationHarness) =>
      h.updateServer({ redirect_uri: "http://127.0.0.1:8765/callback" }),
  ],
] as const)(
  "increments both principals for server-wide %s",
  async (_, mutate) => {
    const h = createAuthMutationHarness();
    await mutate(h);
    expect(h.bumpAuthSurfaceForServer).toHaveBeenCalledWith(h.serverUuid);
    expect(await h.revisions()).toEqual([
      ["user-a", 4],
      ["user-b", 8],
    ]);
  },
);

it.each([
  [
    "scope",
    (h: AuthMutationHarness) =>
      h.saveDiscovery({ scopes: ["openid", "offline_access"] }),
  ],
  [
    "provider endpoints",
    (h: AuthMutationHarness) =>
      h.saveDiscovery({
        token_endpoint: "https://issuer.example/oauth/token-v2",
      }),
  ],
  [
    "token auth method",
    (h: AuthMutationHarness) =>
      h.saveDiscovery({
        token_endpoint_auth_methods_supported: ["client_secret_basic"],
      }),
  ],
  [
    "client registration",
    (h: AuthMutationHarness) => h.saveClientRegistration({ client_id: "next" }),
  ],
  ["terminal state", (h: AuthMutationHarness) => h.markTerminal("revoked")],
  [
    "successful reauthorization",
    (h: AuthMutationHarness) => h.commitGrant({ access_token: "next" }),
  ],
] as const)(
  "increments only the affected credential for %s",
  async (_, mutate) => {
    const h = createAuthMutationHarness();
    await mutate(h);
    expect(h.bumpAuthSurfaceForServer).not.toHaveBeenCalled();
    expect(await h.revisions()).toEqual([
      ["user-a", 4],
      ["user-b", 7],
    ]);
  },
);

it.each([
  [
    "PKCE verifier",
    (h: AuthMutationHarness) => h.saveTransient({ code_verifier: "next" }),
  ],
  [
    "OAuth state",
    (h: AuthMutationHarness) => h.saveTransient({ expected_state: "next" }),
  ],
  [
    "equivalent discovery",
    (h: AuthMutationHarness) =>
      h.saveDiscovery({ token_endpoint: "https://issuer.example/oauth/token" }),
  ],
  [
    "routine refresh",
    (h: AuthMutationHarness) => h.commitRefresh({ access_token: "rotated" }),
  ],
] as const)("does not increment the auth surface for %s", async (_, mutate) => {
  const h = createAuthMutationHarness();
  await mutate(h);
  expect(h.bumpAuthSurfaceForServer).not.toHaveBeenCalled();
  expect(await h.revisions()).toEqual([
    ["user-a", 3],
    ["user-b", 7],
  ]);
});

it("retries revoke after a concurrent refresh and closes only the terminal generation", async () => {
  const h = createRevokeHarness({
    initial: authorizedCredential({ token_generation: 5 }),
    terminalCasResults: [
      undefined,
      terminalCredential({
        token_generation: 7,
        authorization_state: "REAUTHORIZATION_REQUIRED",
      }),
    ],
    reloads: [authorizedCredential({ token_generation: 6 })],
  });
  const close = h.registerTransport("generation-6");

  await expect(
    h.revoke({ deadlineAt: Date.now() + 5_000 }),
  ).resolves.toMatchObject({
    token_generation: 7,
    authorization_state: "REAUTHORIZATION_REQUIRED",
  });
  expect(
    h.repository.compareAndSetTerminalAuthorization.mock.calls.map(
      ([input]) => input.observedGeneration,
    ),
  ).toEqual([5, 6]);
  expect(h.registry.invalidate).toHaveBeenCalledTimes(1);
  expect(close).toHaveBeenCalledTimes(1);
});

it("does not report revoke complete after bounded authorized conflicts", async () => {
  const h = createRevokeHarness({
    initial: authorizedCredential({ token_generation: 5 }),
    terminalCasResults: [undefined, undefined, undefined, undefined],
    reloads: [6, 7, 8, 9].map((token_generation) =>
      authorizedCredential({ token_generation }),
    ),
  });
  await expect(
    h.revoke({ deadlineAt: Date.now() + 5_000 }),
  ).rejects.toMatchObject({ code: "temporary_upstream_failure" });
  expect(h.registry.invalidate).not.toHaveBeenCalled();
  expect(
    h.serializeAuthorizationState.mock.calls.some(
      ([snapshot]) => snapshot.authorization_state === "AUTHORIZED",
    ),
  ).toBe(false);
});
```

- [ ] **Step 2: Write failing flag and health tests**

```ts
it.each([
  ["list", "tools/list", true],
  ["list", "tools/call", false],
  ["all", "proxy/notification", true],
  ["off", "tools/list", false],
] as const)(
  "maps mode %s and operation %s to %s",
  (mode, operation, enabled) => {
    expect(executorEnabledFor(mode, operation)).toBe(enabled);
  },
);

it("keeps an ERROR-health server in aggregate discovery", async () => {
  const h = await seedMappedServer({ active: true, error_status: "ERROR" });
  const servers = await getMcpServers(h.userId, h.namespaceUuid);
  expect(servers.map((server) => server.uuid)).toContain(h.serverUuid);
});

it("attempts direct acquisition despite ERROR health", async () => {
  const h = createDirectProxyHarness({ error_status: "ERROR", active: true });
  h.createCredentialAwareTransport.mockResolvedValue(acceptingTransport());
  await expect(h.connect()).resolves.toBeDefined();
  expect(h.createCredentialAwareTransport).toHaveBeenCalledWith(
    expect.objectContaining({ mcpServerUuid: h.serverUuid }),
  );
});

it("lets the health loop probe an ERROR-health server", async () => {
  const h = createPoolHarness({ error_status: "ERROR", active: true });
  await h.runHealthIteration();
  expect(h.executeMcpOperation).toHaveBeenCalledWith(
    expect.objectContaining({ operation: "ping", serverUuid: h.serverUuid }),
  );
});
```

- [ ] **Step 3: Run red tests**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/executor-flags.test.ts src/trpc/oauth.impl.test.ts src/trpc/mcp-servers.impl.test.ts src/lib/metamcp/fetch-metamcp.test.ts src/routers/mcp-proxy/server.test.ts
```

Expected: FAIL because flags, revision comparisons, and health-only eligibility are absent.

- [ ] **Step 4: Implement exact auth-surface comparison**

```ts
const authSurfaceChanged =
  before.url !== after.url ||
  before.type !== after.type ||
  before.bearerToken !== after.bearerToken ||
  !isDeepStrictEqual(before.headers, after.headers) ||
  !isDeepStrictEqual(before.forward_headers, after.forward_headers) ||
  before.redirect_uri !== after.redirect_uri;
if (authSurfaceChanged)
  await oauthSessionsRepository.bumpAuthSurfaceForServer(after.uuid);
```

Client registration changes increment both revisions. Authorization-code exchange calls `commitAuthorizationGrant()` with `randomUUID()` because no verified provider subject is currently collected. Refresh leaves the auth surface unchanged.

Explicit revoke/disconnect actions must not write terminal state through the repository directly. A refresh can advance the generation between the read and terminal CAS, so retry an `already_current` result with its returned generation. Bound the conflict loop to three generation advances and the original deadline; only return a terminal snapshot. Exhaustion is a temporary failure, never revoke success:

```ts
const MAX_REVOKE_CAS_CONFLICTS = 3;

async function revokeCredential(
  initial: OAuthCredentialSnapshot,
  deadlineAt: number,
): Promise<OAuthCredentialSnapshot> {
  let current = initial;
  for (let conflicts = 0; conflicts <= MAX_REVOKE_CAS_CONFLICTS; conflicts++) {
    if (Date.now() >= deadlineAt) throw oauthError("timeout");
    const result = await refreshCoordinator.markTerminal({
      key: {
        credentialUuid: current.uuid,
        mcpServerUuid: current.mcp_server_uuid,
        userId: current.user_id,
      },
      observedGeneration: current.token_generation,
      deadlineAt,
      reason: "revoked",
    });
    if (result.kind === "terminal") return result.credential;
    if (result.kind === "temporary_failure") throw result.error;
    if (
      result.credential.authorization_state === "REAUTHORIZATION_REQUIRED" ||
      result.credential.authorization_state === "REVOKED"
    ) {
      return result.credential;
    }
    current = result.credential;
  }
  throw oauthError("temporary_upstream_failure");
}

const terminalCredential = await revokeCredential(
  credential,
  Date.now() + 5_000,
);
return serializeAuthorizationState(terminalCredential);
```

- [ ] **Step 5: Implement rollout flags**

Parse `MCP_OAUTH_EXECUTOR_MODE` strictly as `off|list|all`, default `off`; parse `MCP_OAUTH_REFRESH_SAFETY_WINDOW_MS`, default `60000`, integer range `0..300000`. Add both variables to `turbo.json` global env and example env files. Switching mode to `off` calls pool cleanup for credential-aware connections before legacy acquisition resumes.

- [ ] **Step 6: Remove every eligibility gate based on health**

Remove the SQL condition in `fetch-metamcp.ts`, the direct proxy error-state throw, the STDIO proxy precheck, and the pool health-loop `isServerInErrorState()` gate. Keep health writes, admin reporting, and UI serialization unchanged.

- [ ] **Step 7: Run green tests and commit**

```powershell
corepack pnpm --filter backend test -- src/lib/oauth-upstream/executor-flags.test.ts src/trpc/oauth.impl.test.ts src/trpc/mcp-servers.impl.test.ts src/lib/metamcp/fetch-metamcp.test.ts src/routers/mcp-proxy/server.test.ts
git add apps/backend/src/lib/oauth-upstream/executor-flags.ts apps/backend/src/lib/oauth-upstream/executor-flags.test.ts apps/backend/src/trpc/oauth.impl.ts apps/backend/src/trpc/oauth.impl.test.ts apps/backend/src/trpc/pre-registered-oauth.ts apps/backend/src/trpc/mcp-servers.impl.ts apps/backend/src/trpc/mcp-servers.impl.test.ts apps/backend/src/lib/metamcp/fetch-metamcp.ts apps/backend/src/lib/metamcp/fetch-metamcp.test.ts apps/backend/src/lib/metamcp/mcp-server-pool.ts apps/backend/src/routers/mcp-proxy/direct-http.ts apps/backend/src/routers/mcp-proxy/server.ts turbo.json example.env deploy/kubernetes/example.env
git commit -m "feat(oauth): track authorization surface revisions"
```

### Task 10: Remove legacy refresh paths and prove full executor coverage

**Files:**

- Delete: `apps/backend/src/lib/oauth-upstream/refresh-on-401.ts`
- Delete: `apps/backend/src/lib/oauth-upstream/refresh-on-401.test.ts`
- Delete or reduce to transport-only recovery: `apps/backend/src/lib/metamcp/list-handler-recovery.ts`
- Delete or update: `apps/backend/src/lib/metamcp/list-handler-recovery.test.ts`
- Modify: `apps/backend/src/lib/metamcp/client.ts:174-260` and `apps/backend/src/lib/metamcp/client.ts:425-515`
- Modify: `apps/backend/src/lib/metamcp/client.test.ts`
- Modify: `apps/backend/src/trpc/oauth.impl.ts:488-537`
- Modify: `apps/backend/src/routers/mcp-proxy/direct-http.ts:39-79`
- Create: `apps/backend/src/lib/metamcp/oauth-executor-coverage.test.ts`

**Interfaces:**

- Consumes: all prior tasks.
- Produces: one refresh implementation, source-level bypass guard, and final regression evidence.

- [ ] **Step 1: Write the failing bypass and legacy-removal test**

Define `productionTypeScriptFiles(root)` in the test file as a recursive `readdir({withFileTypes:true})` traversal that returns `.ts` files while excluding `.test.ts`, `operation-executor.ts`, generated output, and `node_modules`.

```ts
it("contains no message-based auth recovery or direct refresh bypass", async () => {
  const files = await productionTypeScriptFiles("src");
  const source = (
    await Promise.all(files.map((file) => readFile(file, "utf8")))
  ).join("\n");
  expect(source).not.toContain("Invalid or expired OAuth access token");
  expect(source).not.toContain("tryRefreshUpstreamTokens");
  expect(source).not.toMatch(/\.client\.(request|ping)\(/);
});
```

Exclude the executor internals and tests from the `.client.request` scan; include aggregate, OpenAPI, pool, and proxy production files.

- [ ] **Step 2: Run red coverage test**

```powershell
corepack pnpm --filter backend test -- src/lib/metamcp/oauth-executor-coverage.test.ts
```

Expected: FAIL while legacy helper names or bypasses remain.

- [ ] **Step 3: Remove legacy implementations and update callers**

Delete the in-memory `inFlightRefreshes`, proactive mutation of cached `ServerParameters`, reactive connect cascade, message regex, and direct-proxy refresh function. The manual frontend refresh tRPC mutation must delegate to `OAuthRefreshCoordinator.refresh({reason:"manual"})`.

- [ ] **Step 4: Run all backend verification**

```powershell
corepack pnpm --filter backend test
corepack pnpm --filter backend lint
corepack pnpm --filter backend build
corepack pnpm check-types
```

Expected: all tests PASS, ESLint exits 0, backend build succeeds, workspace typecheck succeeds.

- [ ] **Step 5: Run migration and real-lock verification again**

```powershell
$env:OAUTH_MIGRATION_TEST_DATABASE_URL='postgresql://metamcp_user:m3t4mcp@localhost:9433/metamcp_db'
node apps/backend/scripts/verify-resilient-oauth-migration.mjs
$env:OAUTH_LOCK_TEST_DATABASE_URL='postgresql://metamcp_user:m3t4mcp@localhost:9433/metamcp_db'
corepack pnpm --filter backend test -- src/lib/oauth-upstream/refresh-coordinator.integration.test.ts
```

Expected: migration verifier PASS and concurrency suite PASS.

- [ ] **Step 6: Commit the cleanup**

```powershell
git add -A apps/backend/src/lib/oauth-upstream apps/backend/src/lib/metamcp apps/backend/src/trpc/oauth.impl.ts apps/backend/src/routers/mcp-proxy
git commit -m "refactor(oauth): remove legacy message-based recovery"
```

- [ ] **Step 7: Execute staged Mimir soak verification**

Deploy with `MCP_OAUTH_EXECUTOR_MODE=list`; verify stable list counts while one upstream is offline. For Railway, allow an access token to cross its one-hour expiry and verify one refresh plus persisted rotation without user interaction. For Reclaim, verify a blank-body 401 causes one confidential refresh and retains `/mcp`. For ElevenLabs, verify non-JSON refresh failure logs only allowlisted diagnostics. Send two concurrent requests and verify one token POST; restart the container and verify the rotated token remains valid. Revoke one grant and verify only that credential becomes `REAUTHORIZATION_REQUIRED`. Then set `MCP_OAUTH_EXECUTOR_MODE=all` and repeat tool call, prompt, resource, OpenAPI, and Inspector notification checks.

Expected: ordinary expiry never asks for login; temporary failure does not mark authorization terminal; deliberate revocation alone requests reauthorization; logs contain no credential material.

## Execution handoff

Subagent-driven execution is preselected. Implement one task at a time with a fresh implementation subagent, run a fresh reviewer gate after every task, and perform one whole-branch review after Task 10. Do not start the persistent catalog implementation inside this plan.
