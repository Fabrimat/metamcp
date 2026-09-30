import type {
  OAuthClientInformation,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { OAuthCredentialSnapshot } from "../oauth-sessions.repo";

type Predicate =
  | { type: "eq"; field: string; value: unknown }
  | { type: "and"; predicates: Predicate[] }
  | { type: "sql"; text: string };

const valuesCalls: any[] = [];
const onConflictSetCalls: any[] = [];
const onConflictTargetCalls: any[] = [];
const store = new Map<string, any>();

const keyFor = (mcpServerUuid: string, userId: string) =>
  `${mcpServerUuid}:${userId}`;

const matches = (
  row: Record<string, unknown>,
  predicate: Predicate,
): boolean => {
  if (predicate.type === "eq") return row[predicate.field] === predicate.value;
  if (predicate.type === "and")
    return predicate.predicates.every((part) => matches(row, part));
  if (predicate.text.includes("_metamcp_registration")) {
    const client = row.client_information as Record<string, unknown> | null;
    return client?._metamcp_registration !== "legacy_unconfirmed";
  }
  return true;
};

vi.mock("drizzle-orm", () => ({
  and: (...predicates: Predicate[]): Predicate => ({ type: "and", predicates }),
  eq: (column: { name: string }, value: unknown): Predicate => ({
    type: "eq",
    field: column.name,
    value,
  }),
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({
    type: "sql",
    text: strings.join(""),
    values,
  }),
}));

const applySet = (row: Record<string, any>, set: Record<string, any>) => {
  const next = { ...row };
  for (const [field, value] of Object.entries(set)) {
    if (field === "updated_at") continue;
    if (value?.type === "sql" && value.text.includes("+ 1")) {
      const source = value.values[0] as { name: string };
      next[field] = row[source.name] + 1;
    } else if (value?.type === "sql" && value.text.includes("NOW()")) {
      next[field] = new Date();
    } else {
      next[field] = value;
    }
  }
  return { ...next, updated_at: new Date() };
};

vi.mock("../../index", () => ({
  db: {
    select: () => ({
      from: () => ({
        where: (predicate: Predicate) => ({
          then: (resolve: (rows: unknown[]) => unknown) =>
            Promise.resolve(
              [...store.values()].filter((row) => matches(row, predicate)),
            ).then(resolve),
          limit: async (limit: number) =>
            [...store.values()]
              .filter((row) => matches(row, predicate))
              .slice(0, limit),
        }),
      }),
    }),
    insert: () => ({
      values: (values: any) => {
        valuesCalls.push(values);
        return {
          onConflictDoUpdate: ({
            target,
            set,
            setWhere,
          }: {
            target: unknown;
            set: any;
            setWhere?: Predicate;
          }) => {
            onConflictTargetCalls.push(target);
            onConflictSetCalls.push(set);
            return {
              returning: async () => {
                const key = keyFor(values.mcp_server_uuid, values.user_id);
                const now = new Date();
                const existing = store.get(key);
                if (existing) {
                  if (setWhere && !matches(existing, setWhere)) return [];
                  const updated = applySet(existing, set);
                  store.set(key, updated);
                  return [updated];
                }
                const row = {
                  uuid: `uuid-${store.size}`,
                  mcp_server_uuid: values.mcp_server_uuid,
                  user_id: values.user_id,
                  client_information: values.client_information ?? {},
                  tokens: values.tokens ?? null,
                  code_verifier: values.code_verifier ?? null,
                  expected_state: values.expected_state ?? null,
                  discovery_state: values.discovery_state ?? null,
                  authorization_state: values.authorization_state ?? "PENDING",
                  token_generation: values.token_generation ?? 0,
                  auth_surface_revision: values.auth_surface_revision ?? 0,
                  authorization_epoch: values.authorization_epoch ?? null,
                  provider_subject: values.provider_subject ?? null,
                  tokens_issued_at: values.tokens_issued_at ?? null,
                  created_at: now,
                  updated_at: now,
                };
                store.set(key, row);
                return [row];
              },
            };
          },
          returning: async () => {
            const key = keyFor(values.mcp_server_uuid, values.user_id);
            const now = new Date();
            const row = {
              uuid: `uuid-${store.size}`,
              mcp_server_uuid: values.mcp_server_uuid,
              user_id: values.user_id,
              client_information: values.client_information ?? {},
              tokens: values.tokens ?? null,
              code_verifier: values.code_verifier ?? null,
              expected_state: values.expected_state ?? null,
              discovery_state: values.discovery_state ?? null,
              authorization_state: values.authorization_state ?? "PENDING",
              token_generation: values.token_generation ?? 0,
              auth_surface_revision: values.auth_surface_revision ?? 0,
              authorization_epoch: values.authorization_epoch ?? null,
              provider_subject: values.provider_subject ?? null,
              tokens_issued_at: values.tokens_issued_at ?? null,
              created_at: now,
              updated_at: now,
            };
            store.set(key, row);
            return [row];
          },
        };
      },
    }),
    update: () => ({
      set: (set: any) => ({
        where: (predicate: Predicate) => ({
          returning: async () => {
            const updated: any[] = [];
            for (const [key, row] of store) {
              if (!matches(row, predicate)) continue;
              const next = applySet(row, set);
              store.set(key, next);
              updated.push(next);
            }
            return updated;
          },
        }),
      }),
    }),
    delete: () => ({
      where: (predicate: Predicate) => ({
        returning: async () => {
          const deleted: any[] = [];
          for (const [key, row] of store) {
            if (!matches(row, predicate)) continue;
            store.delete(key);
            deleted.push(row);
          }
          return deleted;
        },
      }),
    }),
  },
}));

const { OAuthSessionsRepository } = await import("../oauth-sessions.repo");
const { oauthSessionsTable } = await import("../../schema");

describe("OAuthSessionsRepository", () => {
  it("invalidates redirect material for both users of a public server preserving manual registration", async () => {
    const manual = {
      client_id: "manual",
      client_secret: "secret",
      _metamcp_registration: "manual",
      authorization_endpoint: "https://as.example/authorize",
      token_endpoint: "https://as.example/token",
    };
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: manual,
      tokens: tokensA,
      code_verifier: "A",
      expected_state: "state-A",
      discovery_state: { stale: true },
    });
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      client_information: {
        client_id: "dynamic",
        _metamcp_registration: "dynamic",
      },
      tokens: tokensB,
      code_verifier: "B",
      expected_state: "state-B",
      discovery_state: { stale: true },
    });
    await repo.upsert({
      mcp_server_uuid: "other-server",
      user_id: userA,
      tokens: tokensA,
    });
    await repo.invalidateRedirectDependentSessions(
      serverId,
      "http://localhost:4001/callback",
    );
    expect(await repo.findByMcpServerAndUser(serverId, userA)).toMatchObject({
      client_information: {
        ...manual,
        redirect_uris: ["http://localhost:4001/callback"],
      },
      tokens: null,
      code_verifier: null,
      expected_state: null,
      discovery_state: null,
    });
    expect(await repo.findByMcpServerAndUser(serverId, userB)).toMatchObject({
      client_information: {},
      tokens: null,
      code_verifier: null,
      expected_state: null,
      discovery_state: null,
    });
    expect(
      (await repo.findByMcpServerAndUser("other-server", userA))?.tokens,
    ).toEqual(tokensA);
  });

  it("quarantines ambiguous legacy client credentials instead of deleting them", async () => {
    const legacy = {
      client_id: "legacy-client",
      client_secret: "legacy-secret",
      token_endpoint_auth_method: "client_secret_post",
      redirect_uris: ["https://old.example/callback"],
    };
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: legacy,
      tokens: tokensA,
      code_verifier: "verifier",
      expected_state: "state",
      discovery_state: { authorizationServerUrl: "https://stale.example" },
    });
    const otherUsersLegacyClient = {
      client_id: "legacy-client-id-only",
      redirect_uris: ["https://old.example/callback"],
    };
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      client_information: otherUsersLegacyClient,
      tokens: tokensB,
      code_verifier: "other-verifier",
      expected_state: "other-state",
      discovery_state: {
        authorizationServerUrl: "https://other-stale.example",
      },
    });

    await repo.invalidateRedirectDependentSessions(
      serverId,
      "https://new.example/callback",
    );

    expect(await repo.findByMcpServerAndUser(serverId, userA)).toMatchObject({
      client_information: {
        ...legacy,
        _metamcp_registration: "legacy_unconfirmed",
      },
      tokens: null,
      code_verifier: null,
      expected_state: null,
      discovery_state: null,
    });
    expect(await repo.findByMcpServerAndUser(serverId, userB)).toMatchObject({
      client_information: {
        ...otherUsersLegacyClient,
        _metamcp_registration: "legacy_unconfirmed",
      },
      tokens: null,
      code_verifier: null,
      expected_state: null,
      discovery_state: null,
    });
  });

  it("deletes explicitly dynamic registration during redirect invalidation", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: {
        client_id: "dynamic-client",
        client_secret: "dynamic-secret",
        _metamcp_registration: "dynamic",
      },
    });

    await repo.invalidateRedirectDependentSessions(
      serverId,
      "https://new.example/callback",
    );

    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.client_information,
    ).toEqual({});
  });

  it("preserves an unmarked legacy client with explicit endpoints", async () => {
    const legacyManual = {
      client_id: "legacy-manual",
      client_secret: "secret",
      authorization_endpoint: "https://as.example/authorize",
      token_endpoint: "https://as.example/token",
      redirect_uris: ["https://old.example/callback"],
    };
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: legacyManual,
    });

    await repo.invalidateRedirectDependentSessions(
      serverId,
      "https://new.example/callback",
    );

    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.client_information,
    ).toEqual({
      ...legacyManual,
      redirect_uris: ["https://new.example/callback"],
    });
  });
  const repo = new OAuthSessionsRepository();
  const serverId = "00000000-0000-0000-0000-000000000001";
  const userA = "user-a";
  const userB = "user-b";
  const tokensA = {
    access_token: "token-a",
    token_type: "Bearer",
  } as OAuthTokens;
  const tokensB = {
    access_token: "token-b",
    token_type: "Bearer",
  } as OAuthTokens;

  beforeEach(() => {
    store.clear();
    valuesCalls.length = 0;
    onConflictSetCalls.length = 0;
    onConflictTargetCalls.length = 0;
  });

  async function seedForUser(
    userId: string,
    overrides: Partial<OAuthCredentialSnapshot> = {},
  ): Promise<OAuthCredentialSnapshot> {
    const row = await repo.create({
      mcp_server_uuid: serverId,
      user_id: userId,
      tokens: { access_token: "original", token_type: "Bearer" },
    });
    store.set(keyFor(serverId, userId), { ...row, ...overrides });
    const stored = await repo.findCredential({
      mcp_server_uuid: serverId,
      user_id: userId,
    });
    if (!stored) throw new Error("Failed to seed OAuth credential");
    return stored;
  }

  async function seedAuthorized(
    overrides: Partial<OAuthCredentialSnapshot> = {},
  ): Promise<OAuthCredentialSnapshot> {
    return seedForUser(userA, {
      authorization_state: "AUTHORIZED",
      token_generation: 1,
      auth_surface_revision: 1,
      authorization_epoch: "00000000-0000-0000-0000-000000000100",
      ...overrides,
    });
  }

  it("initializes a credential with pending authorization and zero generations", async () => {
    const row = await repo.create({
      mcp_server_uuid: serverId,
      user_id: userA,
    });
    expect(row).toMatchObject({
      authorization_state: "PENDING",
      token_generation: 0,
      auth_surface_revision: 0,
      authorization_epoch: null,
      provider_subject: null,
      tokens_issued_at: null,
    });
  });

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
      tokens: { access_token: "new", refresh_token: "rotated" },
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
    expect(
      (await repo.findCredentialByUuid(before.uuid))?.tokens?.access_token,
    ).toBe("original");
  });

  it("clears tokens and advances both counters on a terminal authorization change", async () => {
    const before = await seedAuthorized({
      token_generation: 4,
      auth_surface_revision: 6,
    });
    const after = await repo.compareAndSetTerminalAuthorization({
      credentialUuid: before.uuid,
      observedGeneration: 4,
      state: "REAUTHORIZATION_REQUIRED",
    });
    expect(after).toMatchObject({
      authorization_state: "REAUTHORIZATION_REQUIRED",
      token_generation: 5,
      auth_surface_revision: 7,
      tokens: null,
    });
  });

  it("commits a grant with a new authorization epoch and both counters advanced", async () => {
    const before = await seedAuthorized({
      token_generation: 4,
      auth_surface_revision: 6,
    });
    const epoch = "00000000-0000-0000-0000-000000000101";
    const after = await repo.commitAuthorizationGrant({
      credentialUuid: before.uuid,
      observedGeneration: 4,
      authorizationEpoch: epoch,
      providerSubject: "subject-1",
      tokens: { access_token: "grant", token_type: "Bearer" },
    });
    expect(after).toMatchObject({
      authorization_state: "AUTHORIZED",
      token_generation: 5,
      auth_surface_revision: 7,
      authorization_epoch: epoch,
      provider_subject: "subject-1",
      tokens: { access_token: "grant" },
    });
    expect(after?.tokens_issued_at).toBeInstanceOf(Date);
  });

  it("advances both counters when authorization discovery artifacts change", async () => {
    await seedAuthorized({ token_generation: 4, auth_surface_revision: 6 });
    const after = await repo.saveAuthorizationArtifacts({
      mcp_server_uuid: serverId,
      user_id: userA,
      discoveryState: { resource: "https://new-resource.example/mcp" },
    });
    expect(after).toMatchObject({
      token_generation: 5,
      auth_surface_revision: 7,
      discovery_state: { resource: "https://new-resource.example/mcp" },
    });
  });

  it("does not advance counters for semantically equivalent discovery", async () => {
    const discovery = {
      authorizationServerMetadata: {
        issuer: "https://issuer.example",
        token_endpoint: "https://issuer.example/token",
        scopes_supported: ["openid"],
        token_endpoint_auth_methods_supported: ["client_secret_basic"],
      },
    };
    await seedAuthorized({
      token_generation: 4,
      auth_surface_revision: 6,
      discovery_state: discovery,
    });
    const after = await repo.saveAuthorizationArtifacts({
      mcp_server_uuid: serverId,
      user_id: userA,
      discoveryState: structuredClone(discovery),
    });
    expect(after).toMatchObject({
      token_generation: 4,
      auth_surface_revision: 6,
    });
  });

  it.each([
    ["scopes", { scopes_supported: ["openid", "offline_access"] }],
    ["endpoint", { token_endpoint: "https://issuer.example/token-v2" }],
    ["auth method", { token_endpoint_auth_methods_supported: ["none"] }],
  ])("advances revisions for changed discovery %s", async (_name, metadata) => {
    await seedAuthorized({
      token_generation: 4,
      auth_surface_revision: 6,
      discovery_state: { authorizationServerMetadata: {} },
    });
    const after = await repo.saveAuthorizationArtifacts({
      mcp_server_uuid: serverId,
      user_id: userA,
      discoveryState: { authorizationServerMetadata: metadata },
    });
    expect(after).toMatchObject({
      token_generation: 5,
      auth_surface_revision: 7,
    });
  });

  it("advances revisions once for changed DCR and not for an equivalent replay", async () => {
    await seedAuthorized({ token_generation: 4, auth_surface_revision: 6 });
    const client = {
      client_id: "dynamic-client",
      _metamcp_registration: "dynamic",
    } as unknown as OAuthClientInformation;
    expect(
      await repo.saveDynamicClientInformation(serverId, userA, client),
    ).toBe(true);
    expect(
      await repo.saveDynamicClientInformation(
        serverId,
        userA,
        structuredClone(client),
      ),
    ).toBe(true);
    expect(
      await repo.findCredential({ mcp_server_uuid: serverId, user_id: userA }),
    ).toMatchObject({
      token_generation: 5,
      auth_surface_revision: 7,
    });
  });

  it("bumps every principal after a public server auth-surface edit", async () => {
    await seedForUser("user-a", { auth_surface_revision: 2 });
    await seedForUser("user-b", { auth_surface_revision: 8 });
    const rows = await repo.bumpAuthSurfaceForServer(serverId);
    expect(rows.map((row) => [row.user_id, row.auth_surface_revision])).toEqual(
      [
        ["user-a", 3],
        ["user-b", 9],
      ],
    );
  });

  it("isolates sessions for two users of the same MCP server", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      tokens: tokensA,
    });
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      tokens: tokensB,
    });

    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.tokens,
    ).toEqual(tokensA);
    expect(
      (await repo.findByMcpServerAndUser(serverId, userB))?.tokens,
    ).toEqual(tokensB);
  });

  it("updates only the selected server and user pair", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      tokens: tokensA,
    });
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      tokens: tokensB,
    });

    await repo.update({
      mcp_server_uuid: serverId,
      user_id: userA,
      code_verifier: "verifier-a",
    });

    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.code_verifier,
    ).toBe("verifier-a");
    expect(
      (await repo.findByMcpServerAndUser(serverId, userB))?.code_verifier,
    ).toBeNull();
  });

  it("clears expected state only for the selected server and user pair", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      expected_state: "state-a",
    });
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      expected_state: "state-b",
    });

    await repo.clearExpectedState(serverId, userA);

    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.expected_state,
    ).toBeNull();
    expect(
      (await repo.findByMcpServerAndUser(serverId, userB))?.expected_state,
    ).toBe("state-b");
  });

  it("atomically claims an exact state once without touching another principal", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      expected_state: "original",
    });
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      expected_state: "original",
    });
    const claims = await Promise.all([
      repo.compareAndSetExpectedState(serverId, userA, "original", "claim-a"),
      repo.compareAndSetExpectedState(serverId, userA, "original", "claim-b"),
    ]);
    expect(claims).toEqual([true, false]);
    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.expected_state,
    ).toBe("claim-a");
    expect(
      (await repo.findByMcpServerAndUser(serverId, userB))?.expected_state,
    ).toBe("original");
  });

  it.each([null, "original"])(
    "only the current claim may transition to %s",
    async (nextState) => {
      await repo.upsert({
        mcp_server_uuid: serverId,
        user_id: userA,
        expected_state: "claim-a",
      });
      expect(
        await repo.compareAndSetExpectedState(
          serverId,
          userA,
          "claim-a",
          nextState,
        ),
      ).toBe(true);
      expect(
        (await repo.findByMcpServerAndUser(serverId, userA))?.expected_state,
      ).toBe(nextState);
      await repo.upsert({
        mcp_server_uuid: serverId,
        user_id: userA,
        expected_state: "new-attempt",
      });
      expect(
        await repo.compareAndSetExpectedState(
          serverId,
          userA,
          "claim-a",
          nextState,
        ),
      ).toBe(false);
      expect(
        (await repo.findByMcpServerAndUser(serverId, userA))?.expected_state,
      ).toBe("new-attempt");
    },
  );

  it("deletes only the selected server and user pair", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      tokens: tokensA,
    });
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userB,
      tokens: tokensB,
    });

    await repo.deleteByMcpServerAndUser(serverId, userA);

    expect(await repo.findByMcpServerAndUser(serverId, userA)).toBeUndefined();
    expect(
      (await repo.findByMcpServerAndUser(serverId, userB))?.tokens,
    ).toEqual(tokensB);
  });

  it("uses one atomic upsert with the composite conflict target", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: { client_id: "client-A" } as OAuthClientInformation,
    });
    const second = await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: { client_id: "client-B" } as OAuthClientInformation,
    });

    expect(store.size).toBe(1);
    expect(valuesCalls).toHaveLength(2);
    expect(onConflictTargetCalls[0]).toEqual([
      oauthSessionsTable.mcp_server_uuid,
      oauthSessionsTable.user_id,
    ]);
    expect(second.client_information).toEqual({ client_id: "client-B" });
  });

  it("partial upsert writes only supplied fields and preserves the rest", async () => {
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      tokens: tokensA,
      expected_state: "state-A",
    });
    const second = await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      code_verifier: "the-verifier",
    });

    expect(onConflictSetCalls[1]).not.toHaveProperty("tokens");
    expect(onConflictSetCalls[1]).not.toHaveProperty("expected_state");
    expect(second.tokens).toEqual(tokensA);
    expect(second.expected_state).toBe("state-A");
    expect(second.code_verifier).toBe("the-verifier");
  });

  it("atomically refuses to overwrite quarantine with a late DCR result", async () => {
    const quarantined = {
      client_id: "legacy-client",
      client_secret: "legacy-secret",
      _metamcp_registration: "legacy_unconfirmed",
    };
    await repo.upsert({
      mcp_server_uuid: serverId,
      user_id: userA,
      client_information: quarantined,
    });

    const saved = await repo.saveDynamicClientInformation(serverId, userA, {
      client_id: "late-dcr-client",
      _metamcp_registration: "dynamic",
    } as unknown as OAuthClientInformation);

    expect(saved).toBe(false);
    expect(
      (await repo.findByMcpServerAndUser(serverId, userA))?.client_information,
    ).toEqual(quarantined);
  });
});
