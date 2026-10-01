// Server-side OAuthClientProvider used ONLY to build the upstream
// authorize URL (RFC 6749 §4.1.1) via the MCP SDK's `auth()` orchestrator.
//
// WHY THIS EXISTS: MetaMCP authenticates to upstream MCP servers as an
// OAuth client. Running discovery + dynamic client registration (DCR) +
// authorize-URL construction in the browser (the original
// DbOAuthClientProvider in apps/frontend/lib/oauth-provider.ts) is
// unfixably broken for upstreams that don't set CORS headers on their
// discovery/DCR endpoints — verified live against Reclaim.ai:
// `/.well-known/oauth-authorization-server` returns 200 with no
// Access-Control-Allow-Origin (the browser can't read the body), and
// `OPTIONS` on its DCR endpoint returns 403. Node's `fetch` (used inside
// the MCP SDK's `auth()` when called from here) is not subject to CORS.
//
// Token exchange and refresh already moved server-side for the same
// reason — see oauth.impl.ts's exchangeToken/refreshToken and
// token-exchange.ts. This provider finishes the migration for discovery +
// DCR + the authorize redirect itself.
//
// Constructed fresh per `startAuthorization` tRPC call
// (apps/backend/src/trpc/oauth.impl.ts). Exchange and refresh also pass this
// provider to the SDK resource selector, while persisting tokens directly.
import { isDeepStrictEqual } from "node:util";

import {
  OAuthClientProvider,
  OAuthDiscoveryState,
} from "@modelcontextprotocol/sdk/client/auth.js";
import {
  OAuthClientInformation,
  OAuthClientInformationMixed,
  OAuthClientMetadata,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { checkResourceAllowed } from "@modelcontextprotocol/sdk/shared/auth-utils.js";

import { db } from "../../db";
import { oauthSessionsRepository } from "../../db/repositories";
import { namespaceMappingsRepository } from "../../db/repositories/namespace-mappings.repo";
import { ToolCatalogRepository } from "../../db/repositories/tool-catalogs.repo";
import { resolveRedirectUri } from "../../trpc/pre-registered-oauth";
import logger from "../../utils/logger";
import { toolCatalogEvents } from "../metamcp/tool-catalog/events";
import { resolveOAuthClientMetadataUrl } from "./client-metadata-url";
import {
  isQuarantinedOAuthClient,
  OAuthClientConfirmationRequiredError,
} from "./client-registration";
import { OAuthExecutionError } from "./oauth-errors";
import { resolveOAuthProviderProfile } from "./provider-profile";
import { createUpstreamState } from "./state";

export interface OAuthUpstreamClientProviderOptions {
  mcpServerUuid: string;
  userId: string;
  serverUrl: string;
  // mcp_servers.redirect_uri — a per-server loopback override for
  // upstreams that only accept http://127.0.0.1 / http://localhost
  // redirect URIs (e.g. Reclaim.ai). Null means "use MetaMCP's own
  // APP_URL-derived callback".
  redirectUriOverride: string | null;
}

function clientInfoAsRecord(ci: unknown): Record<string, unknown> | null {
  if (!ci || typeof ci !== "object") return null;
  return ci as Record<string, unknown>;
}

export class OAuthUpstreamClientProvider implements OAuthClientProvider {
  private readonly mcpServerUuid: string;
  private readonly userId: string;
  private readonly serverUrl: string;
  private readonly redirectUriOverride: string | null;
  readonly clientMetadataUrl: string | undefined;
  private pendingState: string | undefined;
  private currentDiscovery: OAuthDiscoveryState | undefined;

  // Populated by redirectToAuthorization() instead of navigating — see
  // that method. The tRPC handler (oauth.impl.ts) reads this after
  // `auth()` resolves with 'REDIRECT'.
  authorizationUrl: URL | undefined;
  clientConfirmationRequired = false;

  constructor(options: OAuthUpstreamClientProviderOptions) {
    this.mcpServerUuid = options.mcpServerUuid;
    this.userId = options.userId;
    this.serverUrl = options.serverUrl;
    this.redirectUriOverride = options.redirectUriOverride;
    this.clientMetadataUrl = this.redirectUriOverride
      ? undefined
      : resolveOAuthClientMetadataUrl();
  }

  private async loadSession() {
    return oauthSessionsRepository.findByMcpServerAndUser(
      this.mcpServerUuid,
      this.userId,
    );
  }

  get redirectUrl(): string {
    return (
      this.redirectUriOverride ?? this.clientMetadataUrl ?? resolveRedirectUri()
    );
  }

  get clientMetadata(): OAuthClientMetadata {
    // Mirrors the browser-side DbOAuthClientProvider
    // (apps/frontend/lib/oauth-provider.ts) so a client registered via
    // either path looks identical to the upstream.
    const discovered = this.currentDiscovery?.authorizationServerMetadata;
    const profile = resolveOAuthProviderProfile({
      serverUrl: this.serverUrl,
      discovered,
    });
    const methods = discovered?.token_endpoint_auth_methods_supported ?? [];
    if (
      profile.kind === "reclaim" &&
      methods.length > 0 &&
      !methods.some((method) =>
        ["client_secret_basic", "client_secret_post", "none"].includes(method),
      )
    ) {
      throw new OAuthExecutionError("invalid_configuration");
    }
    const authMethod =
      profile.kind === "reclaim"
        ? methods.includes("client_secret_basic")
          ? "client_secret_basic"
          : methods.includes("client_secret_post")
            ? "client_secret_post"
            : methods.includes("none")
              ? "none"
              : "client_secret_basic"
        : "none";
    return {
      redirect_uris: [this.redirectUrl],
      token_endpoint_auth_method: authMethod,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      client_name: "MetaMCP",
      client_uri: "https://github.com/metatool-ai/metamcp",
    };
  }

  async validateResourceURL(
    serverUrl: string | URL,
    resource?: string,
  ): Promise<URL | undefined> {
    if (!resource) return undefined;
    const requested = new URL(String(serverUrl));
    const configured = new URL(resource);
    if (
      checkResourceAllowed({
        requestedResource: requested,
        configuredResource: configured,
      }) ||
      // Some MCP servers advertise the origin as the transport URL but a
      // narrower path as their OAuth resource. Never allow a different origin
      // or an unrelated path when the configured transport has its own path.
      (requested.pathname === "/" && requested.origin === configured.origin)
    ) {
      return configured;
    }
    throw new Error(
      `Protected resource ${resource} does not match expected ${requested.href} (or origin)`,
    );
  }

  async clientInformation(): Promise<OAuthClientInformationMixed | undefined> {
    const session = await this.loadSession();
    const ci = clientInfoAsRecord(session?.client_information);
    if (isQuarantinedOAuthClient(ci)) return undefined;
    const discovery =
      this.currentDiscovery ??
      (session?.discovery_state as OAuthDiscoveryState | undefined);
    if (
      ci?._metamcp_registration === "url_based" &&
      discovery?.authorizationServerMetadata
        ?.client_id_metadata_document_supported === false
    ) {
      return undefined;
    }
    if (!ci || typeof ci.client_id !== "string") {
      const profile = resolveOAuthProviderProfile({
        serverUrl: this.serverUrl,
        discovered: this.currentDiscovery?.authorizationServerMetadata,
      });
      if (profile.requireCimdWithoutDcr && this.clientMetadataUrl) {
        const client = { client_id: this.clientMetadataUrl };
        await this.saveClientInformation(client);
        return client;
      }
      return undefined;
    }
    if (
      ci._metamcp_registration === "url_based" &&
      (!this.clientMetadataUrl || ci.client_id !== this.clientMetadataUrl)
    ) {
      const profile = resolveOAuthProviderProfile({
        serverUrl: this.serverUrl,
        discovered: this.currentDiscovery?.authorizationServerMetadata,
      });
      if (profile.requireCimdWithoutDcr && this.clientMetadataUrl) {
        const client = { client_id: this.clientMetadataUrl };
        await this.saveClientInformation(client);
        return client;
      }
      return undefined;
    }
    return ci as unknown as OAuthClientInformationMixed;
  }

  // CRITICAL: force redirect_uris[0] to the exact redirectUrl used for
  // *this* flow before persisting, regardless of what the upstream's DCR
  // response echoed back. Without this, an upstream that returns a
  // different (or absent) redirect_uris would cause token-exchange's
  // `client_information.redirect_uris[0] ?? resolveRedirectUri()`
  // (oauth.impl.ts exchangeToken) to send a mismatched `redirect_uri` at
  // the token endpoint. RFC 6749 §4.1.3 requires it to be byte-identical
  // to the value used in the /authorize request, so a mismatch here is a
  // guaranteed `invalid_grant` at exchange time.
  async saveClientInformation(
    clientInformation: OAuthClientInformationMixed,
  ): Promise<void> {
    const urlBased =
      this.clientMetadataUrl !== undefined &&
      clientInformation.client_id === this.clientMetadataUrl;
    const patched: Record<string, unknown> = {
      ...clientInformation,
      _metamcp_registration: urlBased ? "url_based" : "dynamic",
      redirect_uris: [this.redirectUrl],
      ...(urlBased && { token_endpoint_auth_method: "none" }),
    };
    const { saved, changed } = await db.transaction(async (tx) => {
      const before = await oauthSessionsRepository.findCredential(
        {
          mcp_server_uuid: this.mcpServerUuid,
          user_id: this.userId,
        },
        tx,
      );
      const saved = await oauthSessionsRepository.saveDynamicClientInformation(
        this.mcpServerUuid,
        this.userId,
        patched as unknown as OAuthClientInformation,
        tx,
      );
      const after = saved
        ? await oauthSessionsRepository.findCredential(
            {
              mcp_server_uuid: this.mcpServerUuid,
              user_id: this.userId,
            },
            tx,
          )
        : undefined;
      const changed =
        saved &&
        (!isDeepStrictEqual(before?.client_information, patched) ||
          before?.auth_surface_revision !== after?.auth_surface_revision);
      if (changed)
        await new ToolCatalogRepository(tx).invalidateByServerAndUser(
          this.mcpServerUuid,
          this.userId,
        );
      return { saved, changed };
    });
    if (!saved) {
      this.clientConfirmationRequired = true;
      throw new OAuthClientConfirmationRequiredError();
    }
    if (changed)
      for (const namespaceUuid of new Set(
        await namespaceMappingsRepository.findNamespacesByServerUuid(
          this.mcpServerUuid,
        ),
      ))
        toolCatalogEvents.emitChanged(namespaceUuid);
    logger.info(
      `[oauth] ${urlBased ? "URL-based" : "DCR"} client saved — server=${this.mcpServerUuid} ` +
        `client_id_present=${Boolean(clientInformation.client_id)}`,
    );
  }

  // Deliberately always undefined: this provider exists only to build the
  // authorize URL. Returning a real token here would let `auth()` treat
  // the flow as already-authorized (or attempt a refresh) and skip the
  // redirect branch entirely — see `authInternal` in the SDK's
  // client/auth.js — AND it would bypass the refresh mutex in
  // refresh-on-401.ts, a separate code path that owns token refresh.
  // Token persistence after the callback happens in oauth.impl.ts's
  // exchangeToken, not here.
  async tokens(): Promise<OAuthTokens | undefined> {
    return undefined;
  }

  // Never actually invoked: `tokens()` above always returns undefined and
  // `redirectUrl` is always defined, so `auth()` always takes the
  // redirect-authorization branch, never the direct-token-fetch or
  // refresh branches that would call this. Throw loudly instead of
  // silently no-op'ing so a future SDK behaviour change can't quietly
  // drop tokens on the floor.
  async saveTokens(): Promise<void> {
    throw new Error(
      "OAuthUpstreamClientProvider.saveTokens should never be invoked — " +
        "token persistence happens in oauth.impl.ts's exchangeToken after " +
        "the upstream redirects back with an authorization code.",
    );
  }

  // Capture instead of navigate — this runs on the backend, so there is no
  // browser to redirect. The tRPC handler reads `this.authorizationUrl`
  // after `auth()` resolves with 'REDIRECT'.
  redirectToAuthorization(authorizationUrl: URL): void {
    this.authorizationUrl = authorizationUrl;
  }

  // RFC 6749 §10.12 CSRF defence — server-side twin of
  // DbOAuthClientProvider.state() in apps/frontend/lib/oauth-provider.ts.
  // Persisted so exchangeToken (oauth.impl.ts) can validate the round
  // trip when the upstream redirects back.
  async state(): Promise<string> {
    // The SDK does not re-save complete cached (including synthesized
    // pre-registered) discovery. Persist the context used for this redirect.
    const discovery = await this.discoveryState();
    if (discovery) await this.saveDiscoveryState(discovery);
    this.pendingState = createUpstreamState(this.mcpServerUuid);
    return this.pendingState;
  }

  async saveCodeVerifier(codeVerifier: string): Promise<void> {
    if (!this.pendingState) throw new Error("Authorization state missing");
    await oauthSessionsRepository.saveAuthorizationArtifacts({
      mcp_server_uuid: this.mcpServerUuid,
      user_id: this.userId,
      codeVerifier,
      expectedState: this.pendingState,
    });
  }

  async codeVerifier(): Promise<string> {
    const session = await this.loadSession();
    if (!session?.code_verifier) {
      throw new Error("No code verifier saved for session");
    }
    return session.code_verifier;
  }

  // Bootstraps `auth()` from the pre-registered authorization_endpoint /
  // token_endpoint fields (see pre-registered-oauth.ts /
  // buildPreRegisteredClientInformation) instead of running RFC 9728 +
  // RFC 8414 discovery. This is what makes the pre-registered
  // authorization_endpoint field actually take effect on the authorize
  // side: the SDK's startAuthorization() reads metadata.authorization_endpoint,
  // never clientInformation.authorization_endpoint, so without this the
  // field only ever affected the (already server-side) token-exchange path.
  //
  // Resource metadata is retained only when actually discovered. Without it,
  // the SDK can discover PRM; no artificial resource indicator is introduced.
  //
  // Complete pre-registered endpoints take precedence, followed by persisted
  // discovery. With neither available, the SDK performs normal discovery.
  async discoveryState(): Promise<OAuthDiscoveryState | undefined> {
    const session = await this.loadSession();
    const ci = clientInfoAsRecord(session?.client_information);
    if (isQuarantinedOAuthClient(ci)) return undefined;
    let discovery = (session?.discovery_state ?? undefined) as unknown as
      | OAuthDiscoveryState
      | undefined;
    const savedResource = discovery?.resourceMetadata?.resource;
    if (typeof savedResource === "string") {
      try {
        if (
          new URL(this.serverUrl).origin === new URL(savedResource).origin &&
          !checkResourceAllowed({
            requestedResource: this.serverUrl,
            configuredResource: savedResource,
          }) &&
          new URL(this.serverUrl).pathname !== "/"
        ) {
          // Preserve root-transport/narrower-resource metadata, but discard
          // stale discovery when a non-root transport path has changed.
          discovery = undefined;
        }
      } catch {
        // Leave malformed state for the SDK to reject explicitly.
      }
    }
    const authorizationEndpoint =
      typeof ci?.authorization_endpoint === "string"
        ? ci.authorization_endpoint
        : undefined;
    const tokenEndpoint =
      typeof ci?.token_endpoint === "string" ? ci.token_endpoint : undefined;
    if (!authorizationEndpoint || !tokenEndpoint) {
      this.currentDiscovery = discovery;
      return discovery;
    }

    let authorizationServerUrl: string;
    try {
      authorizationServerUrl = new URL(authorizationEndpoint).origin;
    } catch {
      // Malformed pre-registered URL — fall back to normal discovery
      // rather than feeding startAuthorization() an unparsable base.
      return undefined;
    }

    this.currentDiscovery = {
      ...discovery,
      authorizationServerUrl,
      authorizationServerMetadata: {
        issuer: authorizationServerUrl,
        authorization_endpoint: authorizationEndpoint,
        token_endpoint: tokenEndpoint,
        response_types_supported: ["code"],
      },
    };
    return this.currentDiscovery;
  }

  async saveDiscoveryState(state: OAuthDiscoveryState): Promise<void> {
    this.currentDiscovery = state;
    await oauthSessionsRepository.saveAuthorizationArtifacts({
      mcp_server_uuid: this.mcpServerUuid,
      user_id: this.userId,
      discoveryState: state as unknown as Record<string, unknown>,
    });
  }
}
