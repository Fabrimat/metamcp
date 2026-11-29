import type {
  OAuthAuthorizationState,
  ServerParameters,
} from "@repo/zod-types";

import {
  type OAuthCredentialSnapshot,
  type OAuthSessionsRepository,
  oauthSessionsRepository,
} from "../../db/repositories/oauth-sessions.repo";
import { OAuthExecutionError } from "./oauth-errors";
import { OAuthUpstreamClientProvider } from "./provider";
import { OAuthRefreshCoordinator } from "./refresh-coordinator";
import { resolveOAuthTokenContext } from "./token-exchange";

export type CanonicalAuthorizationState = OAuthAuthorizationState;

export interface CanonicalAuthorizationSnapshot {
  credentialUuid: string;
  state: CanonicalAuthorizationState;
  authSurfaceRevision: number;
  authorizationEpoch: string | null;
  tokenGeneration: number;
  providerSubject: string | null;
}

/** Deliberately uncached and secret-free: shared contract for catalog eligibility. */
export async function getCanonicalAuthorization(input: {
  mcpServerUuid: string;
  userId: string;
}): Promise<CanonicalAuthorizationSnapshot | undefined> {
  const credential = await oauthSessionsRepository.findCredential({
    mcp_server_uuid: input.mcpServerUuid,
    user_id: input.userId,
  });
  if (!credential) return undefined;
  return {
    credentialUuid: credential.uuid,
    state: credential.authorization_state,
    authSurfaceRevision: credential.auth_surface_revision,
    authorizationEpoch: credential.authorization_epoch,
    tokenGeneration: credential.token_generation,
    providerSubject: credential.provider_subject,
  };
}

export interface PreparedCredential {
  params: ServerParameters;
  credentialUuid?: string;
  tokenGeneration?: number;
  authorizationState?: CanonicalAuthorizationState;
}

export class CredentialManager {
  private readonly repository: Pick<OAuthSessionsRepository, "findCredential">;

  constructor(
    private readonly options: {
      repository?: Pick<OAuthSessionsRepository, "findCredential">;
      refreshCoordinator?: Pick<OAuthRefreshCoordinator, "refresh">;
    } = {},
  ) {
    this.repository = options.repository ?? oauthSessionsRepository;
  }

  async prepare(input: {
    params: ServerParameters;
    deadlineAt: number;
    refreshWindowMs: number;
    /** A reactive retry canonicalizes and validates without rotating again. */
    allowProactiveRefresh?: boolean;
  }): Promise<PreparedCredential> {
    const { params, deadlineAt, refreshWindowMs } = input;
    const oauthRequired =
      params.oauth_required === true ||
      (params.oauth_required !== false &&
        Boolean(params.oauth_credential_uuid));
    if (params.type === "STDIO") return { params: { ...params } };
    if (!params.oauth_user_id) {
      if (oauthRequired)
        throw new OAuthExecutionError("reauthorization_required");
      return { params: { ...params } };
    }

    const key = { mcp_server_uuid: params.uuid, user_id: params.oauth_user_id };
    let credential = await this.repository.findCredential(key);
    if (!credential) {
      if (oauthRequired)
        throw new OAuthExecutionError("reauthorization_required");
      return { params: { ...params } };
    }
    // An authorization attempt that never produced a token (for example one
    // that stopped at dynamic client registration) is not a credential. On a
    // server not marked as requiring OAuth it must not shadow the server's
    // static auth (bearer token / headers).
    if (!oauthRequired && !credential.tokens?.access_token)
      return { params: { ...params } };
    this.requireAuthorized(credential);

    // expires_at is MetaMCP's persisted epoch-millisecond field (withExpiresAt).
    const expiry = credential.tokens?.expires_at;
    if (
      input.allowProactiveRefresh !== false &&
      typeof expiry === "number" &&
      expiry <= Date.now() + refreshWindowMs
    ) {
      const coordinator =
        this.options.refreshCoordinator ??
        new OAuthRefreshCoordinator({
          resolveTokenContext: async (canonical) => {
            if (!params.url)
              throw new OAuthExecutionError("invalid_configuration");
            return resolveOAuthTokenContext({
              serverUrl: params.url,
              clientInformation: canonical.client_information,
              discoveryState: canonical.discovery_state,
              provider: new OAuthUpstreamClientProvider({
                mcpServerUuid: canonical.mcp_server_uuid,
                userId: canonical.user_id,
                serverUrl: params.url,
                redirectUriOverride: null,
              }),
            });
          },
        });
      const refreshed = await coordinator.refresh({
        key,
        expectedGeneration: credential.token_generation,
        deadlineAt,
        reason: "proactive",
      });
      if (refreshed.kind === "terminal") {
        const { catalogAuthorizationLifecycleFor } =
          await import("../metamcp/tool-catalog/authorization-lifecycle");
        await catalogAuthorizationLifecycleFor(
          coordinator as OAuthRefreshCoordinator,
        ).afterTerminalResult(key, refreshed);
      }
      switch (refreshed.kind) {
        case "refreshed":
        case "already_current":
          credential = refreshed.credential;
          break;
        case "terminal":
          throw refreshed.error;
        case "not_oauth":
          throw new OAuthExecutionError("reauthorization_required");
        case "temporary_failure": {
          // A concurrent revocation/rotation or time spent refreshing must not
          // permit use of the previously observed token after it became invalid.
          const current = await this.repository.findCredential(key);
          if (!current)
            throw new OAuthExecutionError("reauthorization_required");
          this.requireAuthorized(current);
          if (
            typeof current.tokens?.expires_at === "number" &&
            current.tokens.expires_at <= Date.now()
          )
            throw refreshed.error;
          credential = current;
        }
      }
    }
    this.requireAuthorized(credential);
    if (
      typeof credential.tokens?.expires_at === "number" &&
      credential.tokens.expires_at <= Date.now()
    )
      throw new OAuthExecutionError("temporary_upstream_failure");
    return {
      params: {
        ...params,
        oauth_tokens: { ...credential.tokens },
        oauth_credential_uuid: credential.uuid,
        oauth_token_generation: credential.token_generation,
        oauth_authorization_state: credential.authorization_state,
      },
      credentialUuid: credential.uuid,
      tokenGeneration: credential.token_generation,
      authorizationState: credential.authorization_state,
    };
  }

  private requireAuthorized(
    credential: OAuthCredentialSnapshot,
  ): asserts credential is OAuthCredentialSnapshot & {
    tokens: NonNullable<OAuthCredentialSnapshot["tokens"]>;
  } {
    if (
      credential.authorization_state !== "AUTHORIZED" ||
      !credential.tokens?.access_token
    )
      throw new OAuthExecutionError("reauthorization_required");
  }
}

export const credentialManager = new CredentialManager();
