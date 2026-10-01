import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { isDeepStrictEqual } from "node:util";

import { auth } from "@modelcontextprotocol/sdk/client/auth.js";
import { OAuthError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { OAuthClientInformation } from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  ExchangeOAuthTokenRequestSchema,
  ExchangeOAuthTokenResponseSchema,
  GetOAuthSessionRequestSchema,
  GetOAuthSessionResponseSchema,
  RefreshOAuthTokenRequestSchema,
  RefreshOAuthTokenResponseSchema,
  RevokeOAuthCredentialRequestSchema,
  RevokeOAuthCredentialResponseSchema,
  StartOAuthAuthorizationRequestSchema,
  StartOAuthAuthorizationResponseSchema,
  UpsertOAuthSessionRequestSchema,
  UpsertOAuthSessionResponseSchema,
} from "@repo/zod-types";
import { z } from "zod";

import logger from "@/utils/logger";

import { db } from "../db";
import {
  mcpServersRepository,
  oauthSessionsRepository,
} from "../db/repositories";
import { namespaceMappingsRepository } from "../db/repositories/namespace-mappings.repo";
import type { OAuthCredentialSnapshot } from "../db/repositories/oauth-sessions.repo";
import { ToolCatalogRepository } from "../db/repositories/tool-catalogs.repo";
import { OAuthSessionsSerializer } from "../db/serializers";
import { catalogAuthorizationLifecycleFor } from "../lib/metamcp/tool-catalog/authorization-lifecycle";
import { toolCatalogEvents } from "../lib/metamcp/tool-catalog/events";
import { resolveOAuthClientMetadataUrl } from "../lib/oauth-upstream/client-metadata-url";
import {
  isQuarantinedOAuthClient,
  OAuthClientConfirmationRequiredError,
} from "../lib/oauth-upstream/client-registration";
import { OAuthExecutionError } from "../lib/oauth-upstream/oauth-errors";
import { OAuthUpstreamClientProvider } from "../lib/oauth-upstream/provider";
import {
  applyAuthorizationProfile,
  resolveOAuthProviderProfile,
} from "../lib/oauth-upstream/provider-profile";
import type {
  OAuthRefreshCoordinator,
  RefreshCredentialResult,
  TerminalAuthorizationResult,
} from "../lib/oauth-upstream/refresh-coordinator";
import { parseUpstreamState } from "../lib/oauth-upstream/state";
import {
  exchangeAuthorizationCode,
  OAuthTokens,
  resolveOAuthTokenContext,
  resolveTokenEndpointAuthMethod,
  UpstreamTokenError,
  withExpiresAt,
} from "../lib/oauth-upstream/token-exchange";

// Fallback used ONLY when the persisted client_information has no
// redirect_uris[0] (e.g. a session that predates this field). Whenever
// client_information.redirect_uris[0] IS present, the caller uses that
// value directly instead of this function — see the `redirectUri`
// resolution below — because it is byte-identical to whatever was actually
// sent at registration/authorize (including a per-server loopback
// override), which recomputing from APP_URL here cannot guarantee: the
// frontend derives its callback from NEXT_PUBLIC_APP_URL ||
// window.location.origin while this function reads APP_URL, and the two
// can diverge.
//
// The frontend computes its default callback as
// `getAppUrl() + "/fe-oauth/callback"` with no normalization
// (apps/frontend/lib/oauth-provider.ts), so we mirror that verbatim — no
// trailing-slash stripping. If APP_URL ends in a slash, both sides produce
// a double slash; the only requirement is that the two values match.
function resolveRedirectUri(): string {
  const clientMetadataUrl = resolveOAuthClientMetadataUrl();
  if (clientMetadataUrl) return clientMetadataUrl;
  const appUrl = process.env.APP_URL;
  if (!appUrl) {
    throw new Error(
      "APP_URL environment variable is required for OAuth callback resolution",
    );
  }
  return appUrl + "/fe-oauth/callback";
}

function clientInfoAsRecord(
  ci: OAuthClientInformation | null | undefined,
): Record<string, unknown> | null {
  if (!ci) return null;
  return ci as unknown as Record<string, unknown>;
}

function valueAsRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null
    ? (value as Record<string, unknown>)
    : null;
}

function upstreamErrorResponse(error: UpstreamTokenError) {
  return {
    success: false as const,
    error:
      error.failureCode === "temporary_upstream_failure" ||
      error.failureCode === "timeout"
        ? error.failureCode
        : (error.diagnostic.oauthCode ?? error.failureCode),
    error_description: error.message,
    upstream_status: error.diagnostic.httpStatus ?? 0,
  };
}

const MAX_REVOKE_CAS_CONFLICTS = 3;

export async function revokeCredentialWithCoordinator(
  initial: OAuthCredentialSnapshot,
  deadlineAt: number,
  coordinator: Pick<OAuthRefreshCoordinator, "markTerminal">,
  lifecycle: Pick<
    ReturnType<typeof catalogAuthorizationLifecycleFor>,
    "markTerminal"
  > = catalogAuthorizationLifecycleFor(coordinator),
): Promise<OAuthCredentialSnapshot> {
  let current = initial;
  for (let conflicts = 0; conflicts <= MAX_REVOKE_CAS_CONFLICTS; conflicts++) {
    if (Date.now() >= deadlineAt) throw new OAuthExecutionError("timeout");
    const result: TerminalAuthorizationResult = await lifecycle.markTerminal({
      key: {
        mcp_server_uuid: current.mcp_server_uuid,
        user_id: current.user_id,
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
    )
      return result.credential;
    current = result.credential;
  }
  throw new OAuthExecutionError("temporary_upstream_failure");
}

export async function refreshCredentialWithCoordinator(
  credential: OAuthCredentialSnapshot,
  deadlineAt: number,
  coordinator: Pick<OAuthRefreshCoordinator, "refresh">,
): Promise<RefreshCredentialResult> {
  return coordinator.refresh({
    key: {
      mcp_server_uuid: credential.mcp_server_uuid,
      user_id: credential.user_id,
    },
    expectedGeneration: credential.token_generation,
    deadlineAt,
    reason: "manual",
  });
}

// Authorize the caller against the referenced MCP server and resolve its
// upstream URL from the database.
//
// SECURITY: this function exists so the upstream URL is *never* taken
// from a caller-supplied input. Doing so would allow any authenticated
// user to direct MetaMCP's server-side fetch (and the OAuth code +
// client_secret it carries) at an attacker-controlled host.
//
// The function returns one of:
//   { ok: true, url } — owned/public server with a valid HTTP(S) URL
//   { ok: false, error } — typed error envelope safe to return to caller
type ResolveServerResult =
  | { ok: true; url: string }
  | { ok: false; error: { error: string; error_description: string } };

async function resolveOwnedServerUrl(
  mcpServerUuid: string,
  userId: string,
): Promise<ResolveServerResult> {
  const server = await mcpServersRepository.findByUuid(mcpServerUuid);
  if (!server) {
    return {
      ok: false,
      error: {
        error: "server_not_found",
        error_description: "MCP server not found",
      },
    };
  }
  // Match the access rules used elsewhere: a server with a `user_id` is
  // private to that user; a server with `user_id === null` is public.
  if (server.user_id && server.user_id !== userId) {
    return {
      ok: false,
      error: {
        error: "access_denied",
        error_description:
          "You can only run OAuth flows against servers you own",
      },
    };
  }
  if (
    !server.url ||
    server.type === "STDIO" ||
    !/^https?:\/\//i.test(server.url)
  ) {
    return {
      ok: false,
      error: {
        error: "server_not_oauth_capable",
        error_description:
          "This MCP server is not an HTTP-style server, so OAuth flows are not applicable.",
      },
    };
  }
  return { ok: true, url: server.url };
}

export const oauthImplementations = {
  get: async (
    input: z.infer<typeof GetOAuthSessionRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof GetOAuthSessionResponseSchema>> => {
    try {
      const serverResolution = await resolveOwnedServerUrl(
        input.mcp_server_uuid,
        userId,
      );
      if (!serverResolution.ok) {
        return {
          success: false as const,
          error: serverResolution.error.error,
          message: serverResolution.error.error_description,
        };
      }

      const session = await oauthSessionsRepository.findByMcpServerAndUser(
        input.mcp_server_uuid,
        userId,
      );

      if (!session) {
        return {
          success: false as const,
          error: "session_not_found",
          message: "OAuth session not found",
        };
      }

      return {
        success: true as const,
        data: OAuthSessionsSerializer.serializeOAuthSession(session),
        message: "OAuth session retrieved successfully",
      };
    } catch (error) {
      logger.error("Error fetching OAuth session:", error);
      return {
        success: false as const,
        error: "internal_error",
        message: "Failed to fetch OAuth session",
      };
    }
  },

  upsert: async (
    input: z.infer<typeof UpsertOAuthSessionRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof UpsertOAuthSessionResponseSchema>> => {
    try {
      const serverResolution = await resolveOwnedServerUrl(
        input.mcp_server_uuid,
        userId,
      );
      if (!serverResolution.ok) {
        return {
          success: false as const,
          error: serverResolution.error.error,
        };
      }

      const { session, changed } = await db.transaction(async (tx) => {
        const oauthRequiredChanged =
          await mcpServersRepository.markOAuthRequired(
            input.mcp_server_uuid,
            tx,
          );
        const before = input.client_information
          ? await oauthSessionsRepository.findByMcpServerAndUser(
              input.mcp_server_uuid,
              userId,
              tx,
            )
          : undefined;
        const session = await oauthSessionsRepository.upsert(
          {
            mcp_server_uuid: input.mcp_server_uuid,
            user_id: userId,
            ...(input.client_information && {
              client_information: input.client_information,
            }),
            ...(input.tokens && { tokens: input.tokens }),
            ...(input.code_verifier && { code_verifier: input.code_verifier }),
            // Legacy session-upsert callers still need the nonce persisted.
            // A missing nonce now makes exchangeToken fail closed.
            ...(input.expected_state && {
              expected_state: input.expected_state,
            }),
          },
          tx,
        );
        const changed =
          Boolean(oauthRequiredChanged) ||
          Boolean(
            input.client_information &&
            (!isDeepStrictEqual(
              before?.client_information,
              input.client_information,
            ) ||
              before?.auth_surface_revision !== session.auth_surface_revision),
          );
        if (oauthRequiredChanged)
          await new ToolCatalogRepository(tx).invalidateByServer(
            input.mcp_server_uuid,
          );
        else if (changed)
          await new ToolCatalogRepository(tx).invalidateByServerAndUser(
            input.mcp_server_uuid,
            userId,
          );
        return { session, changed };
      });

      if (!session) {
        return {
          success: false as const,
          error: "Failed to upsert OAuth session",
        };
      }
      if (changed)
        for (const namespaceUuid of new Set(
          await namespaceMappingsRepository.findNamespacesByServerUuid(
            input.mcp_server_uuid,
          ),
        ))
          toolCatalogEvents.emitChanged(namespaceUuid);

      return {
        success: true as const,
        data: OAuthSessionsSerializer.serializeOAuthSession(session),
        message: "OAuth session upserted successfully",
      };
    } catch {
      // Database errors may contain bound OAuth client material.
      logger.error("OAuth session upsert failed");
      return {
        success: false as const,
        error: "oauth_session_update_failed",
      };
    }
  },

  // Server-side authorization-code-to-token exchange.
  //
  // The frontend's /fe-oauth/callback page forwards the authorization code
  // here instead of running the SDK's `exchangeAuthorization` in the
  // browser, because most enterprise OAuth providers (Salesforce, Okta,
  // Auth0, Microsoft Entra, ServiceNow, ...) do not return CORS headers
  // on their token endpoints. The fetch succeeds on the wire but the
  // browser blocks the response body, leaving tokens unpersisted.
  exchangeToken: async (
    input: z.infer<typeof ExchangeOAuthTokenRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof ExchangeOAuthTokenResponseSchema>> => {
    const invalidState = {
      success: false as const,
      error: "invalid_state",
      error_description:
        "OAuth state mismatch or expired flow. Re-initiate authorization.",
    };
    const invalidIssuer = {
      success: false as const,
      error: "invalid_issuer",
      error_description: "OAuth authorization response issuer is invalid.",
    };
    const mcpServerUuid = parseUpstreamState(input.state);
    if (!mcpServerUuid) return invalidState;
    // Resolve the upstream URL from the DB (NOT from the request). This is
    // the SSRF guard: an attacker-supplied URL would otherwise steer the
    // discovery + token POST at an attacker-controlled host, leaking the
    // authorization code, PKCE verifier, client_id, and client_secret.
    const serverResolution = await resolveOwnedServerUrl(mcpServerUuid, userId);
    if (!serverResolution.ok) {
      return { success: false as const, ...serverResolution.error };
    }
    const serverUrl = serverResolution.url;

    const session = await oauthSessionsRepository.findByMcpServerAndUser(
      mcpServerUuid,
      userId,
    );
    if (!session) {
      return {
        success: false as const,
        error: "session_not_found",
        error_description:
          "No OAuth session found for this MCP server. The authorize flow may have been started against a different server.",
      };
    }
    // The UUID only routes the lookup; authorize this callback using the full
    // nonce belonging to the authenticated user's composite session.
    const expectedState = Buffer.from(session.expected_state ?? "", "utf8");
    const receivedState = Buffer.from(input.state, "utf8");
    if (
      !expectedState.length ||
      expectedState.length !== receivedState.length ||
      !timingSafeEqual(expectedState, receivedState)
    )
      return invalidState;

    const discoveryState = valueAsRecord(session.discovery_state);
    const authorizationServerMetadata = valueAsRecord(
      discoveryState?.authorizationServerMetadata,
    );
    const expectedIssuer =
      typeof authorizationServerMetadata?.issuer === "string"
        ? authorizationServerMetadata.issuer
        : undefined;
    const issuerRequired =
      authorizationServerMetadata?.authorization_response_iss_parameter_supported ===
      true;
    if (
      (issuerRequired && input.iss === undefined) ||
      (input.iss !== undefined && input.iss !== expectedIssuer)
    ) {
      return invalidIssuer;
    }

    if (!session.code_verifier) {
      return {
        success: false as const,
        error: "code_verifier_missing",
        error_description:
          "OAuth session has no code_verifier. The authorize flow must be re-initiated.",
      };
    }

    const clientInformation = clientInfoAsRecord(session.client_information);
    const clientId =
      clientInformation && typeof clientInformation.client_id === "string"
        ? (clientInformation.client_id as string)
        : null;
    if (!clientId) {
      return {
        success: false as const,
        error: "client_information_missing",
        error_description:
          "OAuth session has no client_id. Dynamic registration may have failed, or the pre-registered OAuth client form was not filled in.",
      };
    }

    const clientSecret =
      typeof clientInformation?.client_secret === "string"
        ? (clientInformation.client_secret as string)
        : undefined;

    // Use the redirect_uri that was actually registered/authorized rather
    // than recomputing it — this is the byte-identical guarantee RFC 6749
    // §4.1.3 requires between the /authorize and token-exchange requests,
    // and it automatically carries a per-server loopback override (see
    // pre-registered-oauth.ts) without this function needing to know about
    // it. Falls back to the APP_URL derivation for sessions whose
    // client_information predates this field.
    const registeredRedirectUris = clientInformation?.redirect_uris;
    const redirectUri =
      Array.isArray(registeredRedirectUris) &&
      typeof registeredRedirectUris[0] === "string" &&
      registeredRedirectUris[0].length > 0
        ? registeredRedirectUris[0]
        : resolveRedirectUri();

    // Claim atomically before any discovery/token request. The marker cannot
    // parse as a callback state, and only this claim can consume or restore it.
    const claimMarker = `upstream-claim.${randomBytes(32).toString("base64url")}`;
    const claimed = await oauthSessionsRepository.compareAndSetExpectedState(
      mcpServerUuid,
      userId,
      input.state,
      claimMarker,
    );
    if (!claimed) return invalidState;

    let tokens: OAuthTokens;
    try {
      const { tokenEndpoint, discovered, resource } =
        await resolveOAuthTokenContext({
          clientInformation,
          discoveryState: session.discovery_state,
          serverUrl,
          provider: new OAuthUpstreamClientProvider({
            mcpServerUuid,
            userId,
            serverUrl,
            redirectUriOverride: null,
          }),
        });
      const authMethod = resolveTokenEndpointAuthMethod({
        clientInformation,
        discovered,
        hasSecret: Boolean(clientSecret),
      });
      tokens = await exchangeAuthorizationCode({
        tokenEndpoint,
        code: input.code,
        codeVerifier: session.code_verifier,
        redirectUri,
        clientId,
        clientSecret,
        authMethod,
        resource,
      });
    } catch (error) {
      // Restore retryable attempts only while our claim is still current. A
      // newer authorize call may have replaced it while the request was pending.
      const terminal =
        error instanceof UpstreamTokenError &&
        (error.failureCode === "invalid_configuration" ||
          ((error.diagnostic.httpStatus ?? 0) >= 400 &&
            (error.diagnostic.httpStatus ?? 0) < 500 &&
            error.diagnostic.httpStatus !== 408 &&
            error.diagnostic.httpStatus !== 429 &&
            error.diagnostic.oauthCode &&
            !["temporarily_unavailable", "server_error"].includes(
              error.diagnostic.oauthCode,
            )));
      await oauthSessionsRepository.compareAndSetExpectedState(
        mcpServerUuid,
        userId,
        claimMarker,
        terminal ? null : input.state,
      );
      if (error instanceof UpstreamTokenError) {
        logger.warn(
          `[oauth] upstream token exchange failed — server=${mcpServerUuid} ` +
            `status=${error.diagnostic.httpStatus ?? 0} error=${error.failureCode}`,
        );
        return upstreamErrorResponse(error);
      }
      // Any other thrown value is a programmer bug, not an upstream issue.
      // Surface it via logger.error and re-throw so tRPC returns a 500 to
      // the caller instead of masking it as `internal_error`.
      logger.error(
        `[oauth] exchangeToken unexpected error for server ${mcpServerUuid}`,
      );
      throw error;
    }

    // Compute the absolute expiry NOW, at the moment the response was
    // received, so the proactive-refresh gate in client.ts has something
    // to act on. See withExpiresAt's doc comment for why.
    tokens = withExpiresAt(tokens);

    const committed = await db.transaction(async (tx) => {
      const row = await oauthSessionsRepository.commitAuthorizationGrant(
        {
          credentialUuid: session.uuid,
          observedGeneration: session.token_generation,
          tokens,
          authorizationEpoch: randomUUID(),
        },
        tx,
      );
      if (row)
        await new ToolCatalogRepository(tx).invalidateByServerAndUser(
          mcpServerUuid,
          userId,
        );
      return row;
    });
    if (!committed) throw new Error("OAuth authorization grant was superseded");
    for (const namespaceUuid of new Set(
      await namespaceMappingsRepository.findNamespacesByServerUuid(
        mcpServerUuid,
      ),
    ))
      toolCatalogEvents.emitChanged(namespaceUuid);

    // Database errors fail closed. A false CAS means a newer authorize attempt
    // has superseded this claim; preserve that newer state.
    await oauthSessionsRepository.compareAndSetExpectedState(
      mcpServerUuid,
      userId,
      claimMarker,
      null,
    );

    logger.info(`[oauth] token exchange succeeded — server=${mcpServerUuid}`);

    return {
      success: true as const,
      data: { mcp_server_uuid: mcpServerUuid },
      message: "OAuth tokens persisted",
    };
  },

  // Manual frontend refresh uses the same database-locked coordinator as
  // proactive and reactive executor refreshes.
  refreshToken: async (
    input: z.infer<typeof RefreshOAuthTokenRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof RefreshOAuthTokenResponseSchema>> => {
    const serverResolution = await resolveOwnedServerUrl(
      input.mcp_server_uuid,
      userId,
    );
    if (!serverResolution.ok) {
      return { success: false as const, ...serverResolution.error };
    }

    const credential = await oauthSessionsRepository.findCredential({
      mcp_server_uuid: input.mcp_server_uuid,
      user_id: userId,
    });
    if (!credential)
      return {
        success: false as const,
        error: "session_not_found",
        error_description: "No OAuth session for this MCP server.",
      };
    const serverUrl = serverResolution.url;
    const { OAuthRefreshCoordinator } =
      await import("../lib/oauth-upstream/refresh-coordinator");
    const coordinator = new OAuthRefreshCoordinator({
      resolveTokenContext: async (canonical) =>
        resolveOAuthTokenContext({
          serverUrl,
          clientInformation: canonical.client_information,
          discoveryState: canonical.discovery_state,
          provider: new OAuthUpstreamClientProvider({
            mcpServerUuid: canonical.mcp_server_uuid,
            userId: canonical.user_id,
            serverUrl,
            redirectUriOverride: null,
          }),
        }),
    });
    const result = await refreshCredentialWithCoordinator(
      credential,
      Date.now() + 10_000,
      coordinator,
    );
    if (result.kind === "terminal")
      await catalogAuthorizationLifecycleFor(coordinator).afterTerminalResult(
        { mcp_server_uuid: input.mcp_server_uuid, user_id: userId },
        result,
      );

    switch (result.kind) {
      case "refreshed":
      case "already_current":
        return { success: true as const, message: "OAuth tokens refreshed" };
      case "not_oauth":
        return {
          success: false as const,
          error: "session_not_found",
          error_description: "No OAuth session for this MCP server.",
        };
      case "terminal":
        return {
          success: false as const,
          error: result.error.failureCode,
          error_description: result.error.message,
        };
      case "temporary_failure":
        return {
          success: false as const,
          error: result.error.failureCode,
          error_description: result.error.message,
          upstream_status: result.error.diagnostic.httpStatus,
        };
    }
  },

  revokeCredential: async (
    input: z.infer<typeof RevokeOAuthCredentialRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof RevokeOAuthCredentialResponseSchema>> => {
    const serverResolution = await resolveOwnedServerUrl(
      input.mcp_server_uuid,
      userId,
    );
    if (!serverResolution.ok)
      return { success: false, ...serverResolution.error };
    const credential = await oauthSessionsRepository.findCredential({
      mcp_server_uuid: input.mcp_server_uuid,
      user_id: userId,
    });
    if (!credential) return { success: false, error: "session_not_found" };
    const serverUrl = serverResolution.url;
    const { OAuthRefreshCoordinator } =
      await import("../lib/oauth-upstream/refresh-coordinator");
    const coordinator = new OAuthRefreshCoordinator({
      resolveTokenContext: async (canonical) =>
        resolveOAuthTokenContext({
          serverUrl,
          clientInformation: canonical.client_information,
          discoveryState: canonical.discovery_state,
          provider: new OAuthUpstreamClientProvider({
            mcpServerUuid: canonical.mcp_server_uuid,
            userId: canonical.user_id,
            serverUrl,
            redirectUriOverride: null,
          }),
        }),
    });
    try {
      await revokeCredentialWithCoordinator(
        credential,
        Date.now() + 5_000,
        coordinator,
      );
      return { success: true, message: "OAuth credential revoked" };
    } catch (error) {
      const code =
        error instanceof OAuthExecutionError
          ? error.failureCode
          : "temporary_upstream_failure";
      return { success: false, error: code };
    }
  },

  // Server-side authorize-URL construction. Runs discovery, dynamic client
  // registration (or uses pre-registered endpoints — see
  // OAuthUpstreamClientProvider.discoveryState), PKCE, and `state`
  // generation entirely server-side via the MCP SDK's `auth()`
  // orchestrator, then returns the resulting authorize URL for the
  // frontend to navigate the browser to. Same CORS rationale as
  // exchangeToken/refreshToken above: some upstreams (verified against
  // Reclaim.ai) don't set CORS headers on discovery or DCR endpoints, so
  // the browser-side DbOAuthClientProvider
  // (apps/frontend/lib/oauth-provider.ts) can never complete those steps
  // for them.
  startAuthorization: async (
    input: z.infer<typeof StartOAuthAuthorizationRequestSchema>,
    userId: string,
  ): Promise<z.infer<typeof StartOAuthAuthorizationResponseSchema>> => {
    // Same SSRF guard as exchangeToken/refreshToken: the upstream URL is
    // resolved from the DB, never from the caller.
    const serverResolution = await resolveOwnedServerUrl(
      input.mcp_server_uuid,
      userId,
    );
    if (!serverResolution.ok) {
      return { success: false as const, ...serverResolution.error };
    }
    const serverUrl = serverResolution.url;

    // resolveOwnedServerUrl already confirmed this row exists and is
    // owned by `userId` — fetched again here only for the `redirect_uri`
    // column, which that helper doesn't expose.
    const server = await mcpServersRepository.findByUuid(input.mcp_server_uuid);

    // SEP-835 scope selection: pass the user's pre-registered scope (if
    // any) as `options.scope` so it takes precedence exactly as the SDK
    // intends — auth()'s precedence is options.scope > PRM
    // scopes_supported > clientMetadata.scope, and our clientMetadata
    // never carries a scope, so this is the only way a pre-registered
    // scope reaches DCR/authorize.
    const session = await oauthSessionsRepository.findByMcpServerAndUser(
      input.mcp_server_uuid,
      userId,
    );
    const clientInformation = clientInfoAsRecord(session?.client_information);
    if (isQuarantinedOAuthClient(clientInformation)) {
      return {
        success: false as const,
        error: "oauth_client_confirmation_required",
        error_description:
          "Confirm the saved OAuth client configuration before authorizing.",
      };
    }
    const persistedRedirectUris = clientInformation?.redirect_uris;
    const persistedRedirectUri =
      clientInformation?._metamcp_registration !== "url_based" &&
      Array.isArray(persistedRedirectUris) &&
      typeof persistedRedirectUris[0] === "string" &&
      persistedRedirectUris[0].length > 0
        ? persistedRedirectUris[0]
        : null;
    const provider = new OAuthUpstreamClientProvider({
      mcpServerUuid: input.mcp_server_uuid,
      userId,
      serverUrl,
      // Existing manual/DCR registrations remain bound to the redirect URI
      // they were registered with. URL-based registrations are regenerated
      // by the provider when their metadata URL is stale.
      redirectUriOverride: persistedRedirectUri ?? server?.redirect_uri ?? null,
    });
    const scope =
      typeof clientInformation?.scope === "string" &&
      clientInformation.scope.length > 0
        ? clientInformation.scope
        : undefined;

    try {
      const result = await auth(provider, { serverUrl, scope });
      if (result !== "REDIRECT" || !provider.authorizationUrl) {
        // auth() only resolves 'AUTHORIZED' when tokens() returns a value
        // or redirectUrl is falsy — neither is possible for this provider
        // (see provider.ts). Defensive: something changed upstream in the
        // SDK, or a future refactor broke that invariant.
        logger.error(
          `[oauth] startAuthorization: auth() returned '${result}' without ` +
            `an authorization URL for server=${input.mcp_server_uuid}`,
        );
        return {
          success: false as const,
          error: "unexpected_auth_result",
          error_description:
            "Could not build an authorize URL for this server.",
        };
      }
      // SECURITY: reject a non-http(s) authorize URL before ever returning
      // it. The frontend (mcp-servers/[uuid]/page.tsx) assigns
      // `authorization_url` directly to `window.location.href`, and this
      // URL is built by the MCP SDK from the upstream's discovered or
      // pre-registered authorization_endpoint — data controlled by
      // whoever configured this mcp_servers row, not by MetaMCP. zod's
      // `.url()` on the response schema accepts `javascript:` (it's a
      // syntactically valid URL), so nothing upstream of this check
      // constrains the scheme. `provider.authorizationUrl` is already a
      // `URL` (built via `new URL(...)` inside the SDK's
      // startAuthorization — see client/auth.js), so checking `.protocol`
      // here is equivalent to parsing the string ourselves, without
      // regexing it.
      if (
        provider.authorizationUrl.protocol !== "http:" &&
        provider.authorizationUrl.protocol !== "https:"
      ) {
        logger.error(
          `[oauth] startAuthorization: rejected non-http(s) authorization URL ` +
            `scheme '${provider.authorizationUrl.protocol}' for server=${input.mcp_server_uuid}`,
        );
        return {
          success: false as const,
          error: "unsafe_authorization_url",
          error_description:
            "The upstream's authorization endpoint uses a URL scheme MetaMCP does not allow.",
        };
      }

      applyAuthorizationProfile(
        provider.authorizationUrl,
        resolveOAuthProviderProfile({
          authorizationUrl: provider.authorizationUrl,
        }),
      );

      const oauthRequiredChanged = await db.transaction(async (tx) => {
        const changed = await mcpServersRepository.markOAuthRequired(
          input.mcp_server_uuid,
          tx,
        );
        if (changed)
          await new ToolCatalogRepository(tx).invalidateByServer(
            input.mcp_server_uuid,
          );
        return changed;
      });
      if (oauthRequiredChanged)
        for (const namespaceUuid of new Set(
          await namespaceMappingsRepository.findNamespacesByServerUuid(
            input.mcp_server_uuid,
          ),
        ))
          toolCatalogEvents.emitChanged(namespaceUuid);

      logger.info(
        `[oauth] startAuthorization succeeded — server=${input.mcp_server_uuid}`,
      );
      return {
        success: true as const,
        data: { authorization_url: provider.authorizationUrl.href },
        message: "Authorization URL created",
      };
    } catch (error) {
      if (
        provider.clientConfirmationRequired ||
        error instanceof OAuthClientConfirmationRequiredError ||
        (error instanceof Error &&
          "code" in error &&
          error.code === "oauth_client_confirmation_required")
      ) {
        return {
          success: false as const,
          error: "oauth_client_confirmation_required",
          error_description:
            "Confirm the saved OAuth client configuration before authorizing.",
        };
      }
      // SDK error messages can include raw response bodies and credentials.
      const allowedCodes = new Set([
        "invalid_client",
        "invalid_redirect_uri",
        "invalid_scope",
        "invalid_client_metadata",
        "unauthorized_client",
        "server_error",
        "temporarily_unavailable",
      ]);
      const registrationUnsupported =
        error instanceof Error &&
        error.message ===
          "Incompatible auth server: does not support dynamic client registration";
      const invalidConfiguration =
        error instanceof UpstreamTokenError &&
        error.failureCode === "invalid_configuration";
      const code = invalidConfiguration
        ? "invalid_configuration"
        : registrationUnsupported
          ? "client_registration_unsupported"
          : error instanceof OAuthError && allowedCodes.has(error.errorCode)
            ? error.errorCode
            : "upstream_error";
      logger.warn(
        `[oauth] startAuthorization failed — server=${input.mcp_server_uuid} error=${code}`,
      );
      return {
        success: false as const,
        error: code,
        error_description: invalidConfiguration
          ? error.message
          : registrationUnsupported
            ? "The upstream OAuth server supports neither URL-based client IDs nor dynamic client registration. Configure a manual OAuth client and retry."
            : "Upstream OAuth authorization failed. Check the configured client and provider endpoints, then retry.",
      };
    }
  },
};
