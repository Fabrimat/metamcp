import { isDeepStrictEqual } from "node:util";

import { OAuthClientInformation } from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  DatabaseOAuthSession,
  OAuthAuthorizationState,
  OAuthSessionCreateInput,
  OAuthSessionKey,
  OAuthSessionUpdateInput,
  UpstreamTokenResponse,
} from "@repo/zod-types";
import { and, eq, sql } from "drizzle-orm";

import { classifyOAuthClientRegistration } from "../../lib/oauth-upstream/client-registration";
import { db } from "../index";
import { oauthSessionsTable } from "../schema";

export type OAuthCredentialKey = OAuthSessionKey;
export type OAuthCredentialSnapshot = DatabaseOAuthSession;
export type OAuthDbExecutor = Pick<
  typeof db,
  "select" | "update" | "insert" | "delete"
>;

export type AuthorizationArtifactsInput = OAuthCredentialKey & {
  codeVerifier?: string | null;
  expectedState?: string | null;
  discoveryState?: DatabaseOAuthSession["discovery_state"];
};
export type ClientRegistrationInput = OAuthCredentialKey & {
  clientInformation: OAuthClientInformation;
};
export type AuthorizationGrantInput = {
  credentialUuid: string;
  observedGeneration: number;
  tokens: UpstreamTokenResponse;
  authorizationEpoch: string;
  providerSubject?: string | null;
};
export type RefreshedTokensInput = {
  credentialUuid: string;
  observedGeneration: number;
  tokens: UpstreamTokenResponse;
};
export type TerminalAuthorizationInput = {
  credentialUuid: string;
  observedGeneration: number;
  state: Extract<
    OAuthAuthorizationState,
    "REAUTHORIZATION_REQUIRED" | "REVOKED"
  >;
};

export class OAuthSessionsRepository {
  async findCredential(
    key: OAuthCredentialKey,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot | undefined> {
    const [row] = await executor
      .select()
      .from(oauthSessionsTable)
      .where(
        and(
          eq(oauthSessionsTable.mcp_server_uuid, key.mcp_server_uuid),
          eq(oauthSessionsTable.user_id, key.user_id),
        ),
      )
      .limit(1);
    return row;
  }

  async findCredentialByUuid(
    uuid: string,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot | undefined> {
    const [row] = await executor
      .select()
      .from(oauthSessionsTable)
      .where(eq(oauthSessionsTable.uuid, uuid))
      .limit(1);
    return row;
  }

  async saveAuthorizationArtifacts(
    input: AuthorizationArtifactsInput,
  ): Promise<OAuthCredentialSnapshot> {
    const existing = await this.findCredential(input);
    const changesAuthSurface =
      input.discoveryState !== undefined &&
      !isDeepStrictEqual(existing?.discovery_state, input.discoveryState);
    const artifacts = {
      ...(input.codeVerifier !== undefined && {
        code_verifier: input.codeVerifier,
      }),
      ...(input.expectedState !== undefined && {
        expected_state: input.expectedState,
      }),
      ...(input.discoveryState !== undefined && {
        discovery_state: input.discoveryState,
      }),
    };
    const [row] = await db
      .insert(oauthSessionsTable)
      .values({
        mcp_server_uuid: input.mcp_server_uuid,
        user_id: input.user_id,
        ...artifacts,
        ...(changesAuthSurface && {
          token_generation: 1,
          auth_surface_revision: 1,
        }),
      })
      .onConflictDoUpdate({
        target: [
          oauthSessionsTable.mcp_server_uuid,
          oauthSessionsTable.user_id,
        ],
        set: {
          ...artifacts,
          ...(changesAuthSurface && {
            token_generation: sql`${oauthSessionsTable.token_generation} + 1`,
            auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
          }),
          updated_at: sql`NOW()`,
        },
      })
      .returning();
    return row;
  }

  async saveClientRegistration(
    input: ClientRegistrationInput,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot> {
    const existing = await this.findCredential(input, executor);
    if (
      existing &&
      isDeepStrictEqual(existing.client_information, input.clientInformation)
    )
      return existing;
    const [row] = await executor
      .insert(oauthSessionsTable)
      .values({
        mcp_server_uuid: input.mcp_server_uuid,
        user_id: input.user_id,
        client_information: input.clientInformation,
        token_generation: 1,
        auth_surface_revision: 1,
      })
      .onConflictDoUpdate({
        target: [
          oauthSessionsTable.mcp_server_uuid,
          oauthSessionsTable.user_id,
        ],
        set: {
          client_information: input.clientInformation,
          token_generation: sql`${oauthSessionsTable.token_generation} + 1`,
          auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
          updated_at: sql`NOW()`,
        },
      })
      .returning();
    return row;
  }

  async commitAuthorizationGrant(
    input: AuthorizationGrantInput,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot | undefined> {
    const [row] = await executor
      .update(oauthSessionsTable)
      .set({
        tokens: input.tokens,
        authorization_state: "AUTHORIZED",
        authorization_epoch: input.authorizationEpoch,
        provider_subject: input.providerSubject ?? null,
        tokens_issued_at: sql`NOW()`,
        token_generation: sql`${oauthSessionsTable.token_generation} + 1`,
        auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
        updated_at: sql`NOW()`,
      })
      .where(
        and(
          eq(oauthSessionsTable.uuid, input.credentialUuid),
          eq(oauthSessionsTable.token_generation, input.observedGeneration),
        ),
      )
      .returning();
    return row;
  }

  async compareAndSetRefreshedTokens(
    input: RefreshedTokensInput,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot | undefined> {
    const [row] = await executor
      .update(oauthSessionsTable)
      .set({
        tokens: input.tokens,
        tokens_issued_at: sql`NOW()`,
        token_generation: sql`${oauthSessionsTable.token_generation} + 1`,
        updated_at: sql`NOW()`,
      })
      .where(
        and(
          eq(oauthSessionsTable.uuid, input.credentialUuid),
          eq(oauthSessionsTable.token_generation, input.observedGeneration),
          eq(oauthSessionsTable.authorization_state, "AUTHORIZED"),
        ),
      )
      .returning();
    return row;
  }

  async compareAndSetTerminalAuthorization(
    input: TerminalAuthorizationInput,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot | undefined> {
    const [row] = await executor
      .update(oauthSessionsTable)
      .set({
        tokens: null,
        authorization_state: input.state,
        token_generation: sql`${oauthSessionsTable.token_generation} + 1`,
        auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
        updated_at: sql`NOW()`,
      })
      .where(
        and(
          eq(oauthSessionsTable.uuid, input.credentialUuid),
          eq(oauthSessionsTable.token_generation, input.observedGeneration),
        ),
      )
      .returning();
    return row;
  }

  async bumpAuthSurfaceForServer(
    mcpServerUuid: string,
    executor: OAuthDbExecutor = db,
  ): Promise<OAuthCredentialSnapshot[]> {
    return executor
      .update(oauthSessionsTable)
      .set({
        auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
        updated_at: sql`NOW()`,
      })
      .where(eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid))
      .returning();
  }

  async saveDynamicClientInformation(
    mcpServerUuid: string,
    userId: string,
    clientInformation: OAuthClientInformation,
    executor: OAuthDbExecutor = db,
  ): Promise<boolean> {
    const existing = await this.findCredential(
      {
        mcp_server_uuid: mcpServerUuid,
        user_id: userId,
      },
      executor,
    );
    if (
      existing &&
      isDeepStrictEqual(existing.client_information, clientInformation)
    )
      return true;
    const [row] = await executor
      .insert(oauthSessionsTable)
      .values({
        mcp_server_uuid: mcpServerUuid,
        user_id: userId,
        client_information: clientInformation,
      })
      .onConflictDoUpdate({
        target: [
          oauthSessionsTable.mcp_server_uuid,
          oauthSessionsTable.user_id,
        ],
        set: {
          client_information: clientInformation,
          token_generation: sql`${oauthSessionsTable.token_generation} + 1`,
          auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
          updated_at: sql`NOW()`,
        },
        setWhere: sql`${oauthSessionsTable.client_information}->>'_metamcp_registration' IS DISTINCT FROM 'legacy_unconfirmed'`,
      })
      .returning();

    return Boolean(row);
  }

  async invalidateRedirectDependentSessions(
    mcpServerUuid: string,
    redirectUri: string,
    executor: OAuthDbExecutor = db,
  ): Promise<void> {
    const sessions = await executor
      .select()
      .from(oauthSessionsTable)
      .where(eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid));
    for (const session of sessions) {
      const client = session.client_information as Record<
        string,
        unknown
      > | null;
      const registrationKind = classifyOAuthClientRegistration(client);
      const invalidatedClient =
        registrationKind === "manual"
          ? { ...client, redirect_uris: [redirectUri] }
          : registrationKind === "legacy_unconfirmed"
            ? { ...client, _metamcp_registration: "legacy_unconfirmed" }
            : {};
      await executor
        .update(oauthSessionsTable)
        .set({
          client_information:
            invalidatedClient as typeof session.client_information,
          tokens: null,
          code_verifier: null,
          expected_state: null,
          discovery_state: null,
          auth_surface_revision: sql`${oauthSessionsTable.auth_surface_revision} + 1`,
          updated_at: sql`NOW()`,
        })
        .where(
          and(
            eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid),
            eq(oauthSessionsTable.user_id, session.user_id),
          ),
        )
        .returning();
    }
  }

  async findByMcpServerAndUser(
    mcpServerUuid: string,
    userId: string,
    executor: OAuthDbExecutor = db,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [session] = await executor
      .select()
      .from(oauthSessionsTable)
      .where(
        and(
          eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid),
          eq(oauthSessionsTable.user_id, userId),
        ),
      )
      .limit(1);

    return session;
  }

  async create(input: OAuthSessionCreateInput): Promise<DatabaseOAuthSession> {
    const [createdSession] = await db
      .insert(oauthSessionsTable)
      .values({
        mcp_server_uuid: input.mcp_server_uuid,
        user_id: input.user_id,
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
        ...(input.expected_state && {
          expected_state: input.expected_state,
        }),
        ...(input.discovery_state && {
          discovery_state: input.discovery_state,
        }),
      })
      .returning();

    return createdSession;
  }

  async update(
    input: OAuthSessionUpdateInput,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [updatedSession] = await db
      .update(oauthSessionsTable)
      .set({
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
        ...(input.expected_state && {
          expected_state: input.expected_state,
        }),
        ...(input.discovery_state && {
          discovery_state: input.discovery_state,
        }),
        updated_at: sql`NOW()`,
      })
      .where(
        and(
          eq(oauthSessionsTable.mcp_server_uuid, input.mcp_server_uuid),
          eq(oauthSessionsTable.user_id, input.user_id),
        ),
      )
      .returning();

    return updatedSession;
  }

  // Explicit unconditional reset for session maintenance. Callback exchange
  // must use compareAndSetExpectedState so it cannot clear a newer attempt.
  async clearExpectedState(
    mcpServerUuid: string,
    userId: string,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [updatedSession] = await db
      .update(oauthSessionsTable)
      .set({
        expected_state: null,
        updated_at: sql`NOW()`,
      })
      .where(
        and(
          eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid),
          eq(oauthSessionsTable.user_id, userId),
        ),
      )
      .returning();

    return updatedSession;
  }

  // Atomic claim/consume/restore for one authorization attempt. Matching the
  // previous value prevents competing callbacks or a newer authorize flow
  // from being overwritten by a stale request.
  async compareAndSetExpectedState(
    mcpServerUuid: string,
    userId: string,
    expectedState: string,
    nextState: string | null,
  ): Promise<boolean> {
    const [updatedSession] = await db
      .update(oauthSessionsTable)
      .set({ expected_state: nextState, updated_at: sql`NOW()` })
      .where(
        and(
          eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid),
          eq(oauthSessionsTable.user_id, userId),
          eq(oauthSessionsTable.expected_state, expectedState),
        ),
      )
      .returning();
    return Boolean(updatedSession);
  }

  async upsert(
    input: OAuthSessionUpdateInput,
    executor: OAuthDbExecutor = db,
  ): Promise<DatabaseOAuthSession> {
    // Single-statement atomic upsert. Concurrent callers for the same
    // mcp_server_uuid resolve via ON CONFLICT instead of racing a
    // SELECT-then-INSERT, which previously crashed the loser with a
    // unique-constraint violation. Only fields present on `input` are written
    // so a partial update (e.g. tokens only) does not clear unrelated columns
    // such as code_verifier.
    const [row] = await executor
      .insert(oauthSessionsTable)
      .values({
        mcp_server_uuid: input.mcp_server_uuid,
        user_id: input.user_id,
        ...(input.client_information && {
          client_information: input.client_information,
        }),
        ...(input.tokens && { tokens: input.tokens }),
        ...(input.code_verifier && { code_verifier: input.code_verifier }),
        ...(input.expected_state && {
          expected_state: input.expected_state,
        }),
        ...(input.discovery_state && {
          discovery_state: input.discovery_state,
        }),
      })
      .onConflictDoUpdate({
        target: [
          oauthSessionsTable.mcp_server_uuid,
          oauthSessionsTable.user_id,
        ],
        set: {
          ...(input.client_information && {
            client_information: input.client_information,
            auth_surface_revision: sql`CASE WHEN ${oauthSessionsTable.client_information} IS DISTINCT FROM ${JSON.stringify(input.client_information)}::jsonb THEN ${oauthSessionsTable.auth_surface_revision} + 1 ELSE ${oauthSessionsTable.auth_surface_revision} END`,
          }),
          ...(input.tokens && { tokens: input.tokens }),
          ...(input.code_verifier && { code_verifier: input.code_verifier }),
          ...(input.expected_state && {
            expected_state: input.expected_state,
          }),
          ...(input.discovery_state && {
            discovery_state: input.discovery_state,
          }),
          updated_at: sql`NOW()`,
        },
      })
      .returning();

    if (!row) {
      throw new Error("Failed to upsert OAuth session");
    }

    return row;
  }

  async deleteByMcpServerAndUser(
    mcpServerUuid: string,
    userId: string,
    executor: OAuthDbExecutor = db,
  ): Promise<DatabaseOAuthSession | undefined> {
    const [deletedSession] = await executor
      .delete(oauthSessionsTable)
      .where(
        and(
          eq(oauthSessionsTable.mcp_server_uuid, mcpServerUuid),
          eq(oauthSessionsTable.user_id, userId),
        ),
      )
      .returning();

    return deletedSession;
  }
}

export const oauthSessionsRepository = new OAuthSessionsRepository();
