# Persistent MCP Tool Catalog

**Date:** 2026-09-24
**Status:** Awaiting written-spec review

## Goal and scope

Make `tools/list` for a MetaMCP namespace fast and reliable after process restarts, even when an upstream is temporarily slow or unavailable. This is for the personal Mimir deployment, but cached catalogs must remain isolated across application users and namespaces. The catalog is not a substitute for repairing a broken upstream: stale tools may be listed while calls to that upstream still fail.

Only tool discovery and call routing change. Prompt and resource discovery, OAuth authorization, and upstream connection semantics remain otherwise unchanged. No upstream is automatically re-enabled by this work.

## Current behavior and problem

Every `tools/list` request waits for all active upstreams to connect and enumerate every page of tools. The current `ToolsSyncCache` only compares hashes of tool **names** to reduce writes to the separate `tools` table; it does not cache a protocol response. That table omits fields of the full MCP `Tool`, so it cannot faithfully serve cached discovery. A call to a tool without an in-memory mapping can itself scan all upstream catalogs. These two paths make a disconnected upstream delay client reconnects and can make a partial catalog appear successful.

## Recommended design

Persist the **full upstream `Tool[]` catalog** in a new database table, one row per namespace and upstream server. Namespace scoping prevents an OAuth user's catalog from being served to another user's namespace. Servers using request-forwarded identity headers bypass the persistent catalog unless there is a safe, stable principal key; for the first release they stay on live discovery. The row contains server UUID, namespace UUID, catalog JSON, last successful refresh time, last attempt time, and a non-secret configuration revision. The revision is a one-way digest of the effective connection settings and OAuth principal identity, computed in memory from current settings before each catalog read, so changing a credential or URL invalidates a row without persisting the credential itself. It contains no OAuth tokens, client secrets, forwarded headers, or connection objects. A successful empty `Tool[]` is distinct from never having discovered a catalog.

The namespace `tools/list` handler first loads the **currently active, permitted** server mappings, then reads their matching catalogs and applies the existing tool-name prefix, overrides, and filters at request time. It does not block on a refresh when a valid catalog exists. Inactive, deleted, or inaccessible servers contribute no tools even if rows remain. A server configuration or OAuth identity change invalidates its catalog before reuse. Catalog reads remain independent of `error_status`, so a transient connection error does not hide an otherwise valid active catalog.

For an uncached server, discovery is attempted with a bounded deadline. Existing cached servers are returned immediately while missing catalogs refresh in the background; if the namespace has **no** catalog at all, the handler waits for that bounded first discovery rather than silently reporting zero tools as a healthy result. If no upstream can be discovered by the deadline, it returns an explicit retryable error. A successful discovery atomically replaces the whole catalog only after all pagination completes; partial pages or failures never overwrite the last good version.

Refresh is single-flight per `(namespace, server)` and runs asynchronously after the configured freshness interval (initially five minutes), on server activation/configuration changes, and after OAuth authorization or reauthorization. Failed refreshes retain the last successful catalog, log a degraded state with server identity and error class, and use bounded backoff; they do not retry in a tight loop. A changed catalog triggers the MCP `tools/list_changed` notification where the connected client supports it. Service startup does not require all upstreams to be reachable because the catalog is persisted.

`tools/call` resolves the exact prefixed tool name against the current active mapping and that server's catalog, acquires a connection only to that server, and invokes the original upstream name. It does not enumerate all upstreams. If the catalog is stale but the upstream rejects or no longer exposes that tool, the call returns an explicit upstream error; the failed call schedules a refresh without inventing a successful result. Existing session-loss recovery remains bounded to one reconnect/retry.

The existing `tools` table and its sync path remain for UI/admin features; the new catalog does not depend on its lossy schema. Its synchronization should be driven by successful discovery, not the client-facing list latency. The old names-only hash must not suppress updates when a description or schema changes.

## Alternatives considered

- In-memory response cache: small change, but lost on restart and still requires slow cold-start discovery.
- Reconstruct responses from the existing `tools` table: avoids a new table, but loses MCP `Tool` fields and risks serving an incomplete schema.
- Persistent full catalog per namespace/server (selected): adds a migration and invalidation logic but preserves protocol fidelity and user isolation.

## Safety and failure behavior

- Activation/status/permission checks happen on every list and call; a cached row never grants access by itself.
- Forwarded-header servers use the existing live path for this release to avoid caching one caller's tool surface for another.
- A cache miss is not reported as a successful empty list. A proven empty catalog may be returned as empty.
- Refresh errors do not erase the previous good catalog. Catalog freshness and degraded state are observable in logs without logging tool arguments or credentials.
- Prefix collisions between active servers are detected and rejected or reported rather than routed to an arbitrary server.
- A database migration and deployment rollback must leave the old live-discovery path usable. Old catalog rows can be dropped after rollback; they are non-secret derived data.

## Verification

Add tests for cache hit without upstream I/O, first miss and deadline, successful empty catalog, paginated atomic replacement, stale-on-error behavior, changed description/schema with same tool names, user/namespace isolation, inactive/deleted server exclusion, forwarded-header bypass, activation and OAuth invalidation, concurrent single-flight refresh, correct call routing without a global `tools/list` scan, prefix collision, and tool-list change notification. Run backend unit/integration tests and typecheck. On Mimir, verify Claude reconnect time and tool count, then confirm an offline upstream does not delay `tools/list` while its stale tool calls fail clearly.

## Separate upstream incident findings

The catalog change will not repair these upstreams. Reclaim currently stores `https://mcp.reclaim.ai/mcp` as its protected resource but has `https://mcp.reclaim.ai` as the configured server URL. The installed SDK validates that the requested path is within the protected resource path and rejects this mismatch during refresh as `invalid_discovery_state`. Coolify's configured Tailscale peer `100.74.246.80` is offline from Mimir and connection attempts time out. Tailscale MCP's bearer configured in MetaMCP does not match the container's `MCP_HTTP_BEARER_TOKEN`; a request with the configured bearer receives `401`. These findings need separate repairs and verification, not a cache invalidation workaround.
