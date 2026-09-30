// Server-side OAuth 2.0 authorization-code & refresh-token exchange.
//
// MetaMCP cannot run the token POST from the browser: most enterprise OAuth
// providers (Salesforce, Okta, Auth0, Microsoft Entra, ServiceNow, ...) do
// not set `Access-Control-Allow-Origin: *` on their token endpoints, so the
// fetch succeeds upstream but the browser blocks the response body. This
// module is the server-to-server replacement.
//
// This is *not* a generic CORS proxy. It only knows how to do RFC 6749
// authorization-code and refresh-token grants against a token endpoint that
// is known ahead of time (either from pre-registered client_information or
// from discovery against the protected resource).

import {
  type OAuthClientProvider,
  selectResourceURL,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { OAuthProtectedResourceMetadataSchema } from "@modelcontextprotocol/sdk/shared/auth.js";
import { z } from "zod";

import logger from "../../utils/logger";
import { OAuthExecutionError, safeOAuthDiagnostic } from "./oauth-errors";

export type TokenEndpointAuthMethod =
  | "none"
  | "client_secret_basic"
  | "client_secret_post";

export interface OAuthTokens {
  access_token: string;
  token_type: string;
  expires_in?: number;
  scope?: string;
  refresh_token?: string;
  // Absolute expiry (ms since epoch), computed by `withExpiresAt` below.
  // Not part of any upstream response — MetaMCP's own bookkeeping field
  // so the proactive-refresh gate in client.ts can act on a known expiry
  // instead of the upstream's HTTP status code.
  expires_at?: number;
  // Some providers (Salesforce, Microsoft) include additional fields like
  // `id_token`, `instance_url`, `signature`, etc. We keep them via index
  // signature so the jsonb round-trip preserves them.
  [key: string]: unknown;
}

// Keep the old export for consumers while all new failures use the safe class.
export { OAuthExecutionError as UpstreamTokenError };

interface PostFormInput {
  tokenEndpoint: string;
  params: URLSearchParams;
  authMethod: TokenEndpointAuthMethod;
  clientId: string;
  clientSecret?: string;
  fetchImpl?: typeof fetch;
  deadlineAt?: number;
}

async function postFormToToken({
  tokenEndpoint,
  params,
  authMethod,
  clientId,
  clientSecret,
  fetchImpl,
  deadlineAt,
}: PostFormInput): Promise<OAuthTokens> {
  const headers = new Headers({
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  });

  if (authMethod === "client_secret_basic") {
    if (!clientSecret) {
      throw new OAuthExecutionError("invalid_configuration");
    }
    const basic = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");
    headers.set("Authorization", `Basic ${basic}`);
  } else if (authMethod === "client_secret_post") {
    if (!clientSecret) {
      throw new OAuthExecutionError("invalid_configuration");
    }
    params.set("client_id", clientId);
    params.set("client_secret", clientSecret);
  } else {
    // Public PKCE clients send client_id in the body and omit the secret.
    params.set("client_id", clientId);
  }

  const doFetch = fetchImpl ?? fetch;
  const timeoutMs = Math.max(
    1,
    Math.min(10_000, (deadlineAt ?? Date.now() + 10_000) - Date.now()),
  );
  const signal = AbortSignal.timeout(timeoutMs);
  let response: Response;
  try {
    response = await doFetch(tokenEndpoint, {
      method: "POST",
      headers,
      body: params,
      signal,
    });
  } catch (error) {
    // Never attach the fetch error: it may include the request and credentials.
    const isAbort =
      signal.aborted ||
      (error instanceof Error &&
        (error.name === "AbortError" || error.name === "TimeoutError"));
    throw new OAuthExecutionError(
      isAbort ? "timeout" : "temporary_upstream_failure",
    );
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const diagnostic = safeOAuthDiagnostic(response, payload);
    const failureCode =
      response.status === 408 || response.status === 504
        ? "timeout"
        : response.status === 429 ||
            response.status >= 500 ||
            diagnostic.oauthCode === "temporarily_unavailable" ||
            diagnostic.oauthCode === "server_error"
          ? "temporary_upstream_failure"
          : diagnostic.oauthCode === "invalid_grant" ||
              diagnostic.oauthCode === "invalid_token" ||
              diagnostic.oauthCode === "expired_token" ||
              response.status === 401
            ? "reauthorization_required"
            : diagnostic.oauthCode === "invalid_client" ||
                diagnostic.oauthCode === "unauthorized_client"
              ? "invalid_configuration"
              : "protocol_error";
    throw new OAuthExecutionError(failureCode, diagnostic);
  }

  if (!payload || typeof payload !== "object") {
    throw new OAuthExecutionError(
      "protocol_error",
      safeOAuthDiagnostic(response, null),
    );
  }
  const tokens = payload as OAuthTokens;
  if (
    typeof tokens.access_token !== "string" ||
    typeof tokens.token_type !== "string"
  ) {
    throw new OAuthExecutionError(
      "protocol_error",
      safeOAuthDiagnostic(response, null),
    );
  }

  return tokens;
}

export interface ExchangeAuthorizationCodeInput {
  tokenEndpoint: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId: string;
  clientSecret?: string;
  authMethod: TokenEndpointAuthMethod;
  resource?: string | URL;
  fetchImpl?: typeof fetch;
  deadlineAt?: number;
}

export async function exchangeAuthorizationCode(
  input: ExchangeAuthorizationCodeInput,
): Promise<OAuthTokens> {
  const params = new URLSearchParams({
    grant_type: "authorization_code",
    code: input.code,
    code_verifier: input.codeVerifier,
    redirect_uri: input.redirectUri,
  });
  if (input.resource) params.set("resource", String(input.resource));

  return postFormToToken({
    tokenEndpoint: input.tokenEndpoint,
    params,
    authMethod: input.authMethod,
    clientId: input.clientId,
    clientSecret: input.clientSecret,
    fetchImpl: input.fetchImpl,
    deadlineAt: input.deadlineAt,
  });
}

export interface RefreshAccessTokenInput {
  tokenEndpoint: string;
  refreshToken: string;
  clientId: string;
  clientSecret?: string;
  authMethod: TokenEndpointAuthMethod;
  scope?: string;
  resource?: string | URL;
  fetchImpl?: typeof fetch;
  deadlineAt?: number;
}

export async function refreshAccessToken(
  input: RefreshAccessTokenInput,
): Promise<OAuthTokens> {
  const params = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: input.refreshToken,
  });
  if (input.scope) {
    params.set("scope", input.scope);
  }
  if (input.resource) params.set("resource", String(input.resource));

  const tokens = await postFormToToken({
    tokenEndpoint: input.tokenEndpoint,
    params,
    authMethod: input.authMethod,
    clientId: input.clientId,
    clientSecret: input.clientSecret,
    fetchImpl: input.fetchImpl,
    deadlineAt: input.deadlineAt,
  });

  // RFC 6749 §6: refresh response MAY omit refresh_token, in which case the
  // original refresh_token remains valid. Preserve it so we don't lose the
  // ability to refresh again.
  if (!tokens.refresh_token) {
    tokens.refresh_token = input.refreshToken;
  }
  return tokens;
}

// Absolute expiry (ms since epoch), computed from `expires_in` at the
// moment the token response is received. Persisted alongside the tokens
// (`oauth_sessions.tokens.expires_at`) so a proactive refresh can run
// BEFORE the next connection attempt, independent of the upstream's HTTP
// status code on that attempt — see the doc comment on the
// proactive-refresh gate in apps/backend/src/lib/metamcp/client.ts for
// why status-code-based refresh is unreachable for some upstreams (e.g.
// Reclaim.ai's bare 403 with no WWW-Authenticate header and no OAuth
// error envelope, identical for an expired token and a real permission
// denial).
//
// RFC 6749 §4.2.2/§5.1: `expires_in` is OPTIONAL. When the upstream omits
// it, expiry is unknown — never guess a default TTL.
//
// Single source of truth: called from BOTH token-persisting call sites
// (oauth.impl.ts's exchangeToken and refresh-on-401.ts's doRefresh) so
// this arithmetic lives in exactly one place.
//
// Constraint includes `access_token` (not just `expires_in`) so it isn't
// a TS "weak type" (all-optional) — every real token object has one, and
// without it TS's weak-type check (TS2559/TS2353) rejects any argument
// that doesn't already carry `expires_in`, which is exactly the omitted-
// `expires_in` case this function needs to accept.
export function withExpiresAt<
  T extends { access_token: string; expires_in?: number },
>(tokens: T): T & { expires_at?: number } {
  if (typeof tokens.expires_in !== "number") {
    return tokens;
  }
  return { ...tokens, expires_at: Date.now() + tokens.expires_in * 1000 };
}

export interface OAuthAuthorizationServerMetadata {
  issuer?: string;
  authorization_endpoint?: string;
  token_endpoint?: string;
  registration_endpoint?: string;
  scopes_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  grant_types_supported?: string[];
}

const persistedDiscoverySchema = z.object({
  authorizationServerUrl: z.string().url(),
  authorizationServerMetadata: z
    .object({
      token_endpoint: z.string().url().optional(),
      token_endpoint_auth_methods_supported: z.array(z.string()).optional(),
    })
    .passthrough()
    .optional(),
  resourceMetadata: OAuthProtectedResourceMetadataSchema.optional(),
});

function requireHttpUrl(value: string): string {
  const url = new URL(value);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("OAuth endpoints must use HTTP or HTTPS");
  }
  return value;
}

// Exchange and refresh must use the authorization server and resource selected
// during authorize. Never rediscover from the resource origin when state exists.
export async function resolveOAuthTokenContext(args: {
  serverUrl: string;
  clientInformation: Record<string, unknown> | null;
  provider: OAuthClientProvider;
  discoveryState: unknown;
}) {
  try {
    const configuredEndpoint = args.clientInformation?.token_endpoint;
    if (typeof configuredEndpoint === "string" && configuredEndpoint) {
      requireHttpUrl(configuredEndpoint);
    }
    const saved = args.discoveryState;
    const state =
      saved == null ? undefined : persistedDiscoverySchema.parse(saved);
    if (state) requireHttpUrl(state.authorizationServerUrl);
    const discovered = state
      ? (state.authorizationServerMetadata ?? null)
      : await discoverAuthorizationServerMetadata(args.serverUrl);
    const tokenEndpoint = requireHttpUrl(
      resolveTokenEndpoint({
        clientInformation: args.clientInformation,
        discovered,
        serverUrl: state?.authorizationServerUrl ?? args.serverUrl,
      }),
    );
    const resource = await selectResourceURL(
      args.serverUrl,
      args.provider,
      state?.resourceMetadata,
    );
    return { tokenEndpoint, discovered, resource };
  } catch {
    throw new OAuthExecutionError("invalid_configuration");
  }
}

// Server-side discovery against `/.well-known/oauth-authorization-server`.
// Returns null on any *absence* condition (network error, 4xx/5xx, invalid
// URL) so callers can fall back to client_information or the `/token`
// path. **Throws** on malformed 2xx responses — silently dropping a
// misconfigured provider's metadata would mask real upstream bugs.
export async function discoverAuthorizationServerMetadata(
  serverUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<OAuthAuthorizationServerMetadata | null> {
  let wellKnownUrl: URL;
  try {
    wellKnownUrl = new URL(
      "/.well-known/oauth-authorization-server",
      serverUrl,
    );
  } catch {
    return null;
  }

  let response: Response;
  try {
    response = await fetchImpl(wellKnownUrl, {
      headers: { Accept: "application/json" },
    });
  } catch {
    logger.warn("OAuth discovery failed");
    return null;
  }
  if (!response.ok) return null;

  // 2xx but malformed: this is a real upstream bug. Throw so the caller's
  // error path (exchangeToken/refreshToken) surfaces it as
  // `discovery_malformed` rather than silently behaving as if discovery
  // wasn't supported.
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new OAuthExecutionError("protocol_error");
  }
  if (!data || typeof data !== "object") {
    throw new OAuthExecutionError("protocol_error");
  }
  return data as OAuthAuthorizationServerMetadata;
}

// Determine the token endpoint to POST against. Priority:
//   1. `client_information.token_endpoint` (set by the pre-registered-client
//      UI for providers like Salesforce that publish the endpoint OOB)
//   2. The `token_endpoint` returned by `.well-known` discovery
//   3. Fallback to `<server_url>/token` (matches the MCP SDK's behavior)
export function resolveTokenEndpoint(args: {
  clientInformation: Record<string, unknown> | null | undefined;
  discovered: OAuthAuthorizationServerMetadata | null;
  serverUrl: string;
}): string {
  const ci = args.clientInformation as
    | { token_endpoint?: unknown }
    | null
    | undefined;
  if (typeof ci?.token_endpoint === "string" && ci.token_endpoint.length > 0) {
    return ci.token_endpoint;
  }
  if (
    args.discovered?.token_endpoint &&
    typeof args.discovered.token_endpoint === "string"
  ) {
    return args.discovered.token_endpoint;
  }
  return new URL("/token", args.serverUrl).toString();
}

// Pick the token endpoint auth method, honoring explicit client registration
// first and then discovered methods. A confidential method requires a secret.
// OAuth error envelope codes that indicate an expired/invalid access
// token rather than a permanent permission denial. When the upstream
// returns HTTP 403 with one of these in the body, the access token is
// the problem (so refresh is worth trying), not the user's permissions.
const INVALID_TOKEN_OAUTH_ERROR_CODES = [
  "invalid_token",
  "expired_token",
  "insufficient_scope",
  "invalid_grant",
] as const;

// Best-effort: classify an error from `client.connect(transport)` as a
// case worth attempting a token refresh for.
//
// 401 / `UnauthorizedError` are always classified as auth errors.
//
// 403 is classified as an auth error ONLY when the response body matches
// an OAuth error envelope with one of the codes above, or when the SDK's
// error message surfaces a `WWW-Authenticate: Bearer` hint. A bare 403
// is treated as a legitimate permission denial — refreshing the token
// won't make it go away, and burning a rotating refresh_token on it
// would be worse than no-op.
export function isUpstreamUnauthorizedError(error: unknown): boolean {
  if (!error) return false;
  if (
    typeof error === "object" &&
    "name" in error &&
    (error as { name?: string }).name === "UnauthorizedError"
  ) {
    return true;
  }
  if (!(error instanceof Error)) return false;

  const message = error.message;

  if (/\b401\b|unauthorized/i.test(message)) return true;

  if (/\b403\b/.test(message)) {
    const codes = INVALID_TOKEN_OAUTH_ERROR_CODES.join("|");
    const oauthEnvelope = new RegExp(`"error"\\s*:\\s*"(?:${codes})"`);
    if (oauthEnvelope.test(message)) return true;
    // The SDK error message may serialize the response headers in any
    // shape (raw `WWW-Authenticate: Bearer ...`, JSON-encoded headers
    // object, etc.). Co-occurrence of both tokens is a sufficiently
    // narrow heuristic for "this 403 came back with a Bearer challenge".
    if (/WWW-Authenticate/i.test(message) && /\bBearer\b/.test(message)) {
      return true;
    }
  }

  return false;
}

export function resolveTokenEndpointAuthMethod(args: {
  clientInformation: Record<string, unknown> | null | undefined;
  discovered: OAuthAuthorizationServerMetadata | null;
  hasSecret: boolean;
}): TokenEndpointAuthMethod {
  const requireSecret = (
    method: TokenEndpointAuthMethod,
  ): TokenEndpointAuthMethod => {
    if (method !== "none" && !args.hasSecret) {
      throw new OAuthExecutionError("invalid_configuration");
    }
    return method;
  };
  const declared = (
    args.clientInformation as { token_endpoint_auth_method?: unknown } | null
  )?.token_endpoint_auth_method;
  if (
    declared === "none" ||
    declared === "client_secret_basic" ||
    declared === "client_secret_post"
  ) {
    return requireSecret(declared);
  }
  const supported =
    args.discovered?.token_endpoint_auth_methods_supported ?? [];
  if (args.hasSecret) {
    if (supported.includes("client_secret_basic")) return "client_secret_basic";
    if (supported.includes("client_secret_post")) return "client_secret_post";
    if (supported.includes("none")) return "none";
    if (supported.length > 0) {
      throw new OAuthExecutionError("invalid_configuration");
    }
    return "client_secret_basic";
  }
  if (supported.length > 0 && !supported.includes("none")) {
    throw new OAuthExecutionError("invalid_configuration");
  }
  return "none";
}
