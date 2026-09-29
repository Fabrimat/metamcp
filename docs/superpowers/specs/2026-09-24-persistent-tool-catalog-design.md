# Resilient OAuth Execution and Persistent MCP Tool Catalog

**Date:** 2026-09-24
**Updated:** 2026-09-29
**Status:** Draft ready for review

## Goal and scope

Keep authenticated MCP servers usable through normal access-token expiry and keep their tools visible during temporary upstream failures. A user should reauthorize only after a terminal authorization failure, such as a revoked or invalid refresh grant.

This design introduces two coordinated subsystems:

1. a credential-aware executor for every outbound MCP operation; and
2. a persistent last-known-good catalog containing the complete upstream `Tool[]` response.

It applies to tool discovery and calls, prompt and resource operations, connection pooling, OAuth refresh, and health reporting. Authorization and namespace permission checks remain authoritative. The first deployment targets Mimir, while all persisted state remains isolated by application user, namespace, and upstream server.

## Current behavior and problem

OAuth refresh is concentrated in connection creation. A pooled connection can outlive its access token and continue using stale credentials even after newer credentials are stored. Recovery then depends on matching provider-specific error text, covers only some MCP operations, and can miss a valid HTTP 401 with an empty body.

`tools/list` also depends on live enumeration from every active upstream. One failed server disappears from the client response, even when MetaMCP previously discovered its tools. The existing `tools` table stores a lossy administrative representation rather than a complete MCP `Tool`, so it cannot safely reconstruct the response or route calls.

## Architecture

### Credential-aware OAuth executor

All outbound MCP entry points pass through one executor: transport initialization; tool list and call; prompt list and get; resource list, template list, and read; completion; logging configuration; subscriptions and unsubscriptions; direct proxy transport requests; outbound notifications; and future protocol methods. Callers no longer perform provider-specific refresh or retry logic. An implementation inventory must identify every current entry point and prevent a new one from bypassing the executor.

Before each operation, the executor reads the canonical credential record and:

- refreshes proactively when the access token is expired or inside a configurable safety window;
- obtains or reuses a transport associated with the current credential generation;
- executes the request with a bounded deadline;
- on HTTP 401 or an SDK error carrying equivalent transport status, refreshes once, replaces the transport, and retries exactly once;
- never relies on provider error-message text to decide whether authentication failed.

Non-authentication failures are not retried as OAuth failures. A second 401, `invalid_grant`, explicit revocation, missing required client authentication, or another terminal refresh response transitions the credential to `reauthorization_required`. Network errors, rate limits, and provider 5xx responses remain retryable health failures and do not require user login.

The executor returns typed failures so callers can distinguish `reauthorization_required`, temporary upstream failure, timeout, invalid configuration, and protocol errors. Diagnostic logs use a strict allowlist: HTTP status; a syntactically validated media type without arbitrary parameters; an OAuth error code accepted only from a closed local enum, with every other value mapped to `unknown_oauth_error`; and a correlation or request ID matching a strict character set and length. User-facing and logged explanations come from fixed local messages keyed by the typed error. Provider `error_description`, non-JSON body text, raw response bodies, and raw error objects are never logged or persisted. Tokens, authorization codes, client secrets, static or forwarded authentication headers, tool arguments, and every other provider field are always excluded.

### Credential generation and transport invalidation

Each OAuth credential record has a monotonically increasing `token_generation`. It increments whenever the effective access token, refresh token, client registration, protected resource, or authorization state changes. A pooled transport records the generation used to create it.

Before reuse, the pool compares transport and canonical generations. A mismatch closes and replaces the transport. A successful refresh invalidates all older transports for that credential before requests may reuse them. This makes database state authoritative and prevents a long-lived connection from pinning an expired token.

Every refresh checks out a dedicated database connection and acquires a connection-scoped advisory lock keyed by credential ID before reading the refresh token. The same connection holds the lock continuously across canonical credential reload, the outbound token POST, and atomic persistence. The provider POST has a hard ten-second deadline. No timeout-based lock takeover or second refresh request is permitted while the lock-holding database session exists. This is mandatory even in a single-process deployment; an in-memory mutex may reduce contention but is never the correctness mechanism.

Contending callers block on the database lock within their operation deadline. After acquiring it, they reload canonical state and skip refresh when the previous holder already advanced `token_generation`. The holder persists through a transaction plus compare-and-swap on that generation. The compare-and-swap guards both successful refresh results and terminal failure transitions: only the holder of the observed generation may persist new tokens or set `reauthorization_required`. Access token, expiry, returned refresh token, authorization state, and incremented generation commit atomically before the advisory lock and dedicated connection are released. Callers never send the same observed rotating refresh token concurrently.

A process or database-connection crash releases the advisory lock. If it occurs after the provider accepted and rotated a refresh token but before the database commit, the provider result is irrecoverably unknown and the stored token may already be invalid. This is an unavoidable terminal recovery window: the next refresh may make one request with the stored token; if the provider returns `invalid_grant`, MetaMCP atomically sets `reauthorization_required` and does not attempt further refreshes until the user reauthorizes.

### Authorization surface revision

Each credential also has a non-secret, monotonically increasing `auth_surface_revision`, distinct from `token_generation`. It increments for every mutation that can change identity, authorization, or the exposed tool surface: bearer or other static authentication headers, secret-backed configuration, protected resource, scopes, authorization-server selection, client registration or client authentication method, provider subject, authorization epoch, credential deletion/revocation, and relevant server authentication settings. The revision value contains no secret and is safe to copy into catalog metadata.

When a provider supplies a verified stable subject, reauthorization may retain the same authorization epoch only after that subject and the complete auth surface are confirmed unchanged. If no verified provider subject is available, every successful reauthorization creates a new authorization epoch, increments `auth_surface_revision`, and invalidates the previous catalog. Routine access-token refresh changes `token_generation` but not `auth_surface_revision`.

### Provider profiles

Provider differences are configuration and discovery inputs to the common executor, not separate request paths.

- **Railway:** preserve Dynamic Client Registration support. Durable grants request `offline_access` and use `prompt=consent` when authorization is initiated so a refresh token is issued. Persist rotated refresh tokens atomically and preserve the protected-resource indicator on refresh where required.
- **Reclaim:** support confidential DCR registrations and persist the returned `client_secret` securely. Use the authorization server's advertised `client_secret_basic` or `client_secret_post` method. Treat a blank-body HTTP 401 as an authentication failure based on status, not message content. Protected-resource and endpoint path normalization must retain the `/mcp` resource boundary while allowing the configured transport URL accepted by the server.
- **ElevenLabs:** use Client ID Metadata Documents (CIMD); do not attempt DCR when discovery declares none. The HTTPS metadata URL remains the `client_id`. Preserve resource and PKCE requirements. A non-JSON refresh failure is classified only from HTTP status, validated content type, and other allowlisted structured fields; its body text is discarded.

OAuth discovery and manual client registration remain supported. Provider profiles may supply compatibility defaults only when metadata is absent or known to be incomplete; explicit valid configuration and discovered metadata take precedence.

### Persistent last-known-good tool catalog

A new table stores one complete upstream `Tool[]` catalog per application user, namespace, and server. Each row contains the full protocol JSON, successful refresh time, last attempt time, server configuration revision, `auth_surface_revision`, credential principal identifier or authorization epoch, credential generation used for discovery, and catalog state. No token, secret, forwarded header, connection object, or tool-call data is stored in the catalog.

Catalog state is one of:

- `fresh`: last success is within the five-minute freshness interval;
- `stale`: outside freshness but inside the hard horizon and still safe to serve;
- `expired`: older than the configurable hard horizon, initially 24 hours, and not served;
- `invalidated`: deliberately unusable after a security- or configuration-sensitive change;
- `missing`: no complete discovery has ever succeeded.

A successful empty `Tool[]` is a valid catalog and differs from `missing`. A refresh replaces the entire catalog atomically only after every page succeeds. Partial pagination and failures never replace the last-known-good value.

The server configuration revision is a one-way digest of non-secret effective transport and mapping settings. Catalog reuse requires exact matches for both it and `auth_surface_revision`. Routine access-token refresh and `token_generation` changes do not invalidate a catalog. Any server or authorization mutation that can change the visible surface increments the applicable revision and invalidates immediately. Explicit authorization revocation, `reauthorization_required`, credential deletion, user or server deletion, server deactivation, and security-sensitive access changes also invalidate immediately.

Every list and call reads canonical authorization state before considering a catalog row. A credential that is `reauthorization_required`, revoked, or deleted makes every associated catalog ineligible independent of its stored state or age. Successful reauthorization does not revive an old catalog: the catalog remains `invalidated` or `missing` until a complete discovery succeeds under the new authorization epoch and current `auth_surface_revision`.

Servers whose tool surface depends on forwarded request identity bypass persistent catalog reuse until a stable, privacy-safe principal key exists.

### Listing, refreshing, and routing

For `tools/list`, MetaMCP first resolves currently active and permitted server mappings and canonical authorization state. `error_status` is health information only and never determines eligibility. Every existing `error_status` eligibility gate across initialization, tools, prompts, resources, completion, proxy paths, and notifications must be removed or converted to health-only reporting. For each eligible server:

- return a `fresh` catalog immediately;
- return a `stale` catalog immediately and schedule a background refresh;
- perform bounded discovery for `missing`, `expired`, or `invalidated` state.

If at least one valid catalog exists, temporary failures do not remove its tools. If the namespace has no servable catalog and bounded discovery fails, return an explicit retryable error rather than a healthy empty result. Refresh runs every five minutes when demanded or scheduled, is single-flight per namespace/server, uses bounded backoff after failures, and emits `tools/list_changed` when supported and the complete effective list changes.

Prefixing, overrides, filters, activation, and permission checks are applied at read time. Name collisions are resolved deterministically: explicitly configured unique aliases win; otherwise colliding effective names are omitted and reported as configuration errors for every conflicting mapping. MetaMCP never routes a collision by database order or first response.

`tools/call` resolves the effective name against active permissions and the selected server's catalog, then invokes only that server through the credential-aware executor. It does not enumerate all upstreams. A stale catalog may expose a tool later removed upstream; a protocol-level unknown-tool response is returned clearly and schedules catalog refresh without retrying the call against another server.

The existing `tools` table remains an administrative projection. Successful complete discovery updates it asynchronously from the catalog. Its names-only hash must not suppress description, annotation, or input/output schema changes.

## Failure and state behavior

- Normal token expiry is repaired before the operation and does not affect catalog visibility.
- One authentication failure causes at most one coordinated refresh and one operation retry.
- Terminal OAuth failure sets `reauthorization_required`, closes affected transports, and makes all associated catalogs ineligible immediately.
- Temporary OAuth endpoint, MCP upstream, or network failure retains a servable last-known-good catalog until its hard horizon.
- Health state records degradation and recovery but never silently disables an authorized mapping.
- Deactivation, deletion, permission loss, credential revocation, or principal change removes catalog eligibility immediately.
- A cache row never grants access; current canonical authorization, revision, activation, and namespace checks run for every list and call.

## Rollout and rollback

1. Add schema and typed state without changing request behavior. Backfill no catalog data.
2. Introduce the credential-aware executor behind a feature flag, first for list operations, then all outbound MCP operations. Record comparative health metrics without exposing secrets.
3. Enable persistent catalog writes while reads still use live discovery. Verify full pagination and effective-list equivalence.
4. Enable catalog reads and direct call routing for selected namespaces on Mimir, then expand after Railway, Reclaim, and ElevenLabs soak tests.
5. Remove message-text OAuth recovery only after status-based recovery covers every operation and metrics show no regressions.

Rollback disables executor and catalog-read flags, closes new pooled transports, and returns to live discovery. The new tables contain derived non-secret data and may remain unused. Schema removal is a separate migration and is not required for application rollback.

## Verification

Unit and integration tests must cover:

- proactive refresh outside and inside the safety window;
- generation mismatch transport replacement;
- mandatory dedicated-connection advisory-lock acquisition before every refresh request, including single-process execution;
- lock retention across reload, the ten-second provider POST deadline, atomic commit, and release;
- concurrent and multi-process contention waiting, post-lock reload, and no takeover while the holder session exists;
- proof that no two callers reuse the same observed rotating refresh token concurrently;
- compare-and-swap protection for successful refresh and terminal failure;
- crash after provider success but before commit, followed by one `invalid_grant`, terminal reauthorization, and no repeated refresh;
- atomic rotating refresh-token persistence;
- status-based blank 401 recovery, exactly one retry, and no retry loop;
- `invalid_grant`, revocation, and missing confidential-client secret transitions;
- strict diagnostic allowlisting of status, normalized content type, closed-enum OAuth code, and strict-format correlation ID;
- fixed local diagnostic messages and `unknown_oauth_error` mapping for unrecognized provider codes;
- logger-sink assertions that provider descriptions, non-JSON text, tokens, secrets, authorization headers, raw bodies, raw errors, and unapproved provider fields are absent;
- Railway DCR with `offline_access` and `prompt=consent`;
- Reclaim confidential DCR, token auth methods, `/mcp` resource handling, and blank 401;
- ElevenLabs CIMD without DCR and refresh error classification;
- executor and canonical-auth coverage for initialization, tools, prompts, resource lists/templates/reads, completion, logging, subscriptions/unsubscriptions, direct proxy transport requests, and notifications;
- fresh, stale, expired, invalidated, missing, and successful-empty catalogs;
- cache hit without upstream I/O and stale-on-temporary-error behavior;
- complete paginated atomic replacement and rejection of partial pages;
- description, annotation, and schema changes with unchanged tool names;
- user, namespace, server, and forwarded-principal isolation;
- `auth_surface_revision` increments for every auth-affecting mutation, including static headers and secret-backed settings;
- new authorization epochs without verified subjects and no old-catalog reuse after successful reauthorization;
- immediate ineligibility on `reauthorization_required`, deactivation, deletion, revocation, permission loss, and principal change regardless of catalog row;
- removal or health-only conversion of every `error_status` eligibility gate across all outbound entry points;
- deterministic collision omission and diagnostics;
- direct call routing without global discovery and stale unknown-tool refresh scheduling;
- `tools/list_changed`, refresh backoff, deadlines, and restart persistence.

Run backend tests, database migration tests, typecheck, and existing MCP transport tests. On Mimir, verify that Claude reconnect returns a stable count while one upstream is offline, normal token expiry refreshes without interaction, rotated tokens survive concurrent requests and restart, and a deliberately revoked grant alone requests reauthorization.

## Out of scope

- Automatically re-enabling a mapping explicitly disabled by a user.
- Caching a caller-specific tool surface without a stable principal key.
- Hiding a terminal revoked authorization behind an indefinitely stale catalog.
- Retrying non-idempotent tool calls after an ambiguous network failure.
