import { randomUUID } from "node:crypto";

import { Pool, type PoolClient } from "pg";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import { OAuthSessionsRepository } from "../../db/repositories/oauth-sessions.repo";
import { CredentialTransportRegistry } from "./credential-transport-registry";
import { OAuthRefreshCoordinator } from "./refresh-coordinator";

// No default DATABASE_URL and no imported global pool may reach these tests.
vi.mock("../../db/index", () => ({ db: {}, pool: {} }));

// Direct Vitest opt-in; this destructive test is never run through Turbo.
// eslint-disable-next-line turbo/no-undeclared-env-vars
const databaseUrl = process.env.OAUTH_LOCK_TEST_DATABASE_URL;
const schema = `oauth_lock_test_${randomUUID().replaceAll("-", "")}`;
const testTimeout = 30_000;
type Fixture = {
  credentialUuid: string;
  key: { mcp_server_uuid: string; user_id: string };
};
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}
const tokenResponse = (accessToken: string) =>
  Response.json({
    access_token: accessToken,
    token_type: "Bearer",
    refresh_token: "rotated",
  });
const refreshInput = (
  fixture: Fixture,
  generation: number,
  timeout = 20_000,
) => ({
  key: fixture.key,
  expectedGeneration: generation,
  deadlineAt: Date.now() + timeout,
  reason: "unauthorized" as const,
});

/** Preserve actual pg clients, while observing just SQL (never parameters). */
function recordQueries(pool: Pool) {
  const sql: string[] = [];
  return {
    sql,
    pool: {
      connect: async () => {
        const client = await pool.connect();
        const original = client.query;
        client.query = function (...args: Parameters<PoolClient["query"]>) {
          const text = args[0] as unknown as string | { text: string };
          sql.push(
            (typeof text === "string" ? text : text.text)
              .replace(/\s+/g, " ")
              .toLowerCase(),
          );
          return original.apply(client, args);
        } as PoolClient["query"];
        return client;
      },
    } as Pick<Pool, "connect">,
  };
}
async function isCredentialLockHeld(
  probePool: Pool,
  credentialUuid: string,
): Promise<boolean> {
  const probe = await probePool.connect();
  try {
    const result = await probe.query(
      "SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS acquired",
      [credentialUuid],
    );
    if (!result.rows[0].acquired) return true;
    await probe.query("SELECT pg_advisory_unlock(hashtextextended($1, 0))", [
      credentialUuid,
    ]);
    return false;
  } finally {
    probe.release();
  }
}

// Explicit opt-in only: controller must provide a disposable PostgreSQL URL.
describe.skipIf(!databaseUrl)(
  "OAuthRefreshCoordinator real PostgreSQL locks",
  () => {
    let adminPool: Pool;
    let holderPool: Pool;
    let waiterPool: Pool;
    let probePool: Pool;
    let fixture: Fixture;
    let schemaCreated = false;
    beforeAll(async () => {
      adminPool = new Pool({ connectionString: databaseUrl, max: 1 });
      await adminPool.query(`CREATE SCHEMA "${schema}"`);
      schemaCreated = true;
      const options = {
        connectionString: databaseUrl,
        options: `-c search_path=${schema}`,
        max: 2,
      };
      holderPool = new Pool(options);
      waiterPool = new Pool(options);
      probePool = new Pool(options);
      // Minimal isolated table matching the repository; no migrations or DDL
      // are applied to existing application schemas, tables, users, or data.
      await holderPool.query(`CREATE TABLE oauth_sessions (
      uuid uuid PRIMARY KEY, mcp_server_uuid uuid NOT NULL, user_id text NOT NULL,
      client_information jsonb NOT NULL, tokens jsonb, code_verifier text, expected_state text,
      discovery_state jsonb, authorization_state text NOT NULL, token_generation integer NOT NULL,
      auth_surface_revision integer NOT NULL, authorization_epoch uuid, provider_subject text,
      tokens_issued_at timestamptz, created_at timestamptz DEFAULT now() NOT NULL,
      updated_at timestamptz DEFAULT now() NOT NULL,
      UNIQUE(mcp_server_uuid, user_id)
    )`);
      await holderPool.query(
        "CREATE TABLE terminal_transitions (credential_uuid uuid NOT NULL)",
      );
      await holderPool.query(`CREATE FUNCTION record_terminal_transition() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF OLD.authorization_state = 'AUTHORIZED' AND NEW.authorization_state = 'REAUTHORIZATION_REQUIRED' THEN
          INSERT INTO terminal_transitions VALUES (NEW.uuid);
        END IF;
        RETURN NEW;
      END $$`);
      await holderPool.query(
        "CREATE TRIGGER terminal_transition AFTER UPDATE ON oauth_sessions FOR EACH ROW EXECUTE FUNCTION record_terminal_transition()",
      );
    });
    beforeEach(async () => {
      fixture = {
        credentialUuid: randomUUID(),
        key: { mcp_server_uuid: randomUUID(), user_id: "integration-user" },
      };
      await holderPool.query("TRUNCATE oauth_sessions, terminal_transitions");
      await holderPool.query(
        `INSERT INTO oauth_sessions (uuid, mcp_server_uuid, user_id, client_information, tokens, authorization_state, token_generation, auth_surface_revision)
      VALUES ($1, $2, $3, $4, $5, 'AUTHORIZED', 4, 1)`,
        [
          fixture.credentialUuid,
          fixture.key.mcp_server_uuid,
          fixture.key.user_id,
          { client_id: "integration-client" },
          {
            access_token: "old",
            refresh_token: "refresh",
            token_type: "Bearer",
          },
        ],
      );
    });
    afterAll(async () => {
      await Promise.all([
        holderPool?.end(),
        waiterPool?.end(),
        probePool?.end(),
      ]);
      try {
        if (schemaCreated)
          await adminPool.query(`DROP SCHEMA "${schema}" CASCADE`);
      } finally {
        await adminPool?.end();
      }
    });
    const makeCoordinator = (
      pool: Pick<Pool, "connect">,
      fetchImpl: typeof fetch,
      afterProviderResponse?: () => void,
    ) =>
      new OAuthRefreshCoordinator({
        pool,
        repository: new OAuthSessionsRepository(),
        transportRegistry: new CredentialTransportRegistry(),
        fetchImpl,
        afterProviderResponse,
        resolveTokenContext: async () => ({
          tokenEndpoint: "https://provider.test/token",
          discovered: { token_endpoint_auth_methods_supported: ["none"] },
        }),
      });

    it(
      "expires a waiter without unlock, provider call, or takeover",
      async () => {
        const current = fixture;
        const entered = deferred();
        const releaseProvider = deferred();
        const holderFetch = vi.fn(async () => {
          entered.resolve();
          await releaseProvider.promise;
          return tokenResponse("next");
        });
        const waiterFetch = vi.fn<typeof fetch>();
        const recorded = recordQueries(waiterPool);
        const holding = makeCoordinator(holderPool, holderFetch).refresh(
          refreshInput(current, 4),
        );
        try {
          await Promise.race([
            entered.promise,
            holding.then(() => {
              throw new Error("holder completed before provider response");
            }),
          ]);
          await expect(
            makeCoordinator(recorded.pool, waiterFetch).refresh(
              refreshInput(current, 4, 75),
            ),
          ).resolves.toMatchObject({
            kind: "temporary_failure",
            error: { failureCode: "timeout" },
          });
          expect(waiterFetch).not.toHaveBeenCalled();
          expect(
            recorded.sql.some((sql) => sql.includes("pg_advisory_unlock")),
          ).toBe(false);
          await expect(
            isCredentialLockHeld(probePool, current.credentialUuid),
          ).resolves.toBe(true);
        } finally {
          releaseProvider.resolve();
          await holding;
        }
        await expect(holding).resolves.toMatchObject({ kind: "refreshed" });
        await expect(
          isCredentialLockHeld(probePool, current.credentialUuid),
        ).resolves.toBe(false);
      },
      testTimeout,
    );

    it(
      "serializes refresh and makes the waiter reuse the committed generation",
      async () => {
        const current = fixture;
        const entered = deferred();
        const releaseProvider = deferred();
        const post = vi.fn(async () => {
          entered.resolve();
          await releaseProvider.promise;
          return tokenResponse("next");
        });
        const first = makeCoordinator(holderPool, post).refresh(
          refreshInput(current, 4),
        );
        await Promise.race([
          entered.promise,
          first.then(() => {
            throw new Error("holder completed before provider response");
          }),
        ]);
        const recorded = recordQueries(waiterPool);
        const second = makeCoordinator(recorded.pool, post).refresh(
          refreshInput(current, 4),
        );
        try {
          await vi.waitFor(
            () =>
              expect(
                recorded.sql.some((sql) => sql.includes("pg_advisory_lock")),
              ).toBe(true),
            { timeout: 10_000 },
          );
        } finally {
          releaseProvider.resolve();
          await Promise.allSettled([first, second]);
        }
        const results = await Promise.all([first, second]);
        expect(post).toHaveBeenCalledOnce();
        expect(results.map((result) => result.kind).sort()).toEqual([
          "already_current",
          "refreshed",
        ]);
        const result = await holderPool.query(
          "SELECT token_generation, tokens FROM oauth_sessions WHERE uuid = $1",
          [current.credentialUuid],
        );
        expect(result.rows[0]).toMatchObject({
          token_generation: 5,
          tokens: { refresh_token: "rotated" },
        });
      },
      testTimeout,
    );

    it(
      "turns the crash window into one terminal CAS and no refresh loop",
      async () => {
        const current = fixture;
        const post = vi
          .fn<typeof fetch>()
          .mockResolvedValueOnce(tokenResponse("lost"))
          .mockResolvedValueOnce(
            Response.json({ error: "invalid_grant" }, { status: 400 }),
          );
        const crashing = makeCoordinator(holderPool, post, () => {
          throw new Error("simulated process loss before commit");
        });
        await expect(
          crashing.refresh(refreshInput(current, 4)),
        ).rejects.toThrow("simulated process loss");
        const recovered = makeCoordinator(waiterPool, post);
        await expect(
          recovered.refresh(refreshInput(current, 4)),
        ).resolves.toMatchObject({ kind: "terminal" });
        await expect(
          recovered.refresh(refreshInput(current, 4)),
        ).resolves.toMatchObject({ kind: "terminal" });
        expect(post).toHaveBeenCalledTimes(2);
        const count = await probePool.query(
          "SELECT count(*)::int AS count FROM terminal_transitions WHERE credential_uuid = $1",
          [current.credentialUuid],
        );
        expect(count.rows[0].count).toBe(1);
      },
      testTimeout,
    );
  },
);
