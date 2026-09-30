# Task 10 implementation report

## Result

- Message: `refactor(oauth): remove legacy message-based recovery`
- Push/deploy/SSH: not performed.
- PostgreSQL migration and advisory-lock integration verification: `BLOCKED_BY_ENVIRONMENT`; no disposable PostgreSQL URL was available locally. These checks remain mandatory before deployment.

## Implemented behavior

- Deleted `refresh-on-401.ts` and its legacy test suite, including the process-local `inFlightRefreshes` writer path.
- Deleted `isUpstreamUnauthorizedError` and its message/regex-based 401/403 tests.
- `connectMetaMcpClient` now performs one canonical, deadline-bounded handshake attempt. OAuth refresh/retry remains owned by `executeMcpOperation` / `executeWithOAuthRecovery`; direct standalone initialization does not start a second recovery cascade.
- The frontend manual refresh mutation loads the canonical credential and delegates to `OAuthRefreshCoordinator.refresh` with `reason: "manual"` and the observed generation.
- Preserved `McpServerPool.getLegacySession` only for the Task 9 rollout-disabled branch. Added source guards against direct upstream `getSession()` acquisition without matching legitimate local `SessionLifetimeManager.getSession()` calls.
- Added a recursive production TypeScript inventory guard excluding tests, generated output, `node_modules`, and executor internals. It rejects legacy refresh symbols, message-based auth classification, and direct `.client.request()` / `.client.ping()` bypasses.

## TDD evidence

### RED

- `oauth-executor-coverage.test.ts`: failed because production still contained `tryRefreshUpstreamTokens`.
- `oauth.impl.test.ts -t "delegates manual refresh"`: failed because `refreshCredentialWithCoordinator` did not exist.
- The normal pnpm Vitest command first failed at config startup with Windows/esbuild `spawn EPERM`; direct Node Vitest entrypoints were used afterward as required.

### GREEN

- Coverage plus manual refresh: 3/3 passed.
- Focused Task 10 suites: 7 files, 229/229 passed.
- Full backend suite (fresh final run): 32 files passed, 1 integration file skipped; 690 passed, 3 PostgreSQL-gated tests skipped.

## Verification commands and outcomes

- `node node_modules\\vitest\\vitest.mjs run`: PASS, 690 passed / 3 skipped.
- Changed-file ESLint through direct Node entrypoint: PASS, 0 errors and 0 warnings.
- Repository-wide backend ESLint: BLOCKED by the existing CRLF/Prettier baseline, 14,529 warnings under `--max-warnings 0`; no changed-file warning remains.
- `node node_modules\\tsup\\dist\\cli-default.js`: PASS, backend ESM build succeeded.
- `corepack pnpm check-types`: PASS, 2/2 configured Turbo tasks.
- Direct backend `node node_modules\\typescript\\bin\\tsc --noEmit`: PASS.
- `git diff --check`: PASS.
- Migration verifier and real-lock integration suite: `BLOCKED_BY_ENVIRONMENT` because no disposable PostgreSQL instance/URLs were available. They were not pointed at any non-disposable database.

## Rulings

- Ruling: retain `getLegacySession` and its pool mode fencing while rollout flags exist; remove only direct legacy acquisition and duplicated OAuth recovery. This follows the Task 9 rollback contract — cost if wrong: the temporary legacy API remains until rollout flags can be retired in a later migration.
- Ruling: scan the complete production TypeScript inventory for `.getSession()` and normalize only the exact `sessionManager.getSession()` calls in the two public SSE/Streamable HTTP routers. The pool implementation remains available, and `getLegacySession()` remains limited to the rollout fallback — cost if wrong: renaming the local session manager requires an explicit allowlist review rather than silently broadening the exception.
- Ruling: keep a deadline-only wrapper around standalone connection initialization after deleting its OAuth recovery cascade. This preserves bounded cancellation without allowing connection creation to classify or refresh authentication — cost if wrong: callers using raw pool acquisition receive the first structured 401 and must move under the executor rather than self-heal locally.
- Ruling: map manual coordinator `already_current` to success because another lock holder has already committed a newer canonical generation; terminal and temporary outcomes retain their typed local errors — cost if wrong: a concurrent manual refresh can report success without being the writer, while still reflecting the authoritative advanced credential.

## Deferred verification

- Parent/reviewer must run the migration verifier and `refresh-coordinator.integration.test.ts` against a disposable PostgreSQL instance before deployment.
- Parent owns the staged Mimir soak; this implementation phase performed no deploy, push, or SSH operation.

---

## Fix round 1 (complete inventory and public mutation matrix)

### Result

- Message: `test(oauth): enforce complete executor coverage`
- Push/deploy/SSH: not performed.
- The deferred Task 7 finding about an incomplete `getSession()` guard is closed.

### TDD RED / GREEN

- RED: after expanding the guard to the complete `productionTypeScriptFiles("src")` inventory, a temporary production mutation containing `pool.getSession()` failed with a diagnostic naming `src/lib/metamcp/oauth-executor-coverage-fixture.ts`.
- GREEN: after removing the mutation, the complete inventory passed. Only exact `sessionManager.getSession()` calls in `public-metamcp/sse.ts` and `public-metamcp/streamable-http.ts` are normalized; every other `.getSession()` call is reported by file.
- Public manual-refresh coverage now exercises `refreshed`, `already_current`, `terminal`, `not_oauth`, `temporary_failure` with safe HTTP status 503, and absent credential without coordinator invocation.

### Verification

- Focused coverage + complete OAuth tRPC suites: PASS, 2 files and 93/93 tests.
- Full backend suite: PASS, 32 files and 694/694 tests; 3 PostgreSQL-gated integration tests skipped.
- Changed-file ESLint: PASS, 0 warnings.
- Direct backend TypeScript check: PASS.
- Workspace `corepack pnpm check-types`: PASS, 2/2 configured tasks.
- `git diff --check`: PASS.
- PostgreSQL disposable checks remain `BLOCKED_BY_ENVIRONMENT` and were not run against any persistent database.

### Ruling

- Ruling: use a per-file violation list over the full recursive inventory and a two-file exact-call allowlist, rather than a hard-coded list of upstream entry points. This makes new production files fail closed while preserving demonstrated local session lookups — cost if wrong: a new legitimate `SessionLifetimeManager` consumer must be reviewed and explicitly allowlisted.
