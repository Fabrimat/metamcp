import { PGlite } from "@electric-sql/pglite";
import { drizzle } from "drizzle-orm/pglite";
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

vi.mock("../../index", () => ({
  get db() {
    return store;
  },
}));

import * as schema from "../../schema";
const database = new PGlite();
const store = drizzle(database, { schema });
// Production uses node-postgres; PGlite has the same Drizzle query API but a
// different result HKT, so only the test needs this adapter.
const asNodeExecutor = (tx: unknown) => tx as typeof import("../../index").db;
const { McpServersRepository } = await import("../mcp-servers.repo");
const { NamespaceMappingsRepository } =
  await import("../namespace-mappings.repo");
const { NamespacesRepository } = await import("../namespaces.repo");
const { ToolCatalogRepository } = await import("../tool-catalogs.repo");
const { OAuthSessionsRepository } = await import("../oauth-sessions.repo");
const serverUuid = "00000000-0000-4000-8000-000000000020";
const namespaceUuid = "00000000-0000-4000-8000-000000000010";
const serverRepo = new McpServersRepository();
const mappingRepo = new NamespaceMappingsRepository();
const namespaceRepo = new NamespacesRepository();
const catalogRepo = new ToolCatalogRepository(
  store as unknown as typeof import("../../index").db,
);
const oauthRepo = new OAuthSessionsRepository();

beforeAll(async () => {
  await database.exec(`
    CREATE TYPE mcp_server_type AS ENUM ('STDIO','SSE','STREAMABLE_HTTP');
    CREATE TYPE mcp_server_error_status AS ENUM ('NONE','ERROR');
    CREATE TYPE mcp_server_status AS ENUM ('ACTIVE','INACTIVE');
    CREATE TYPE tool_catalog_state AS ENUM ('fresh','stale','expired','invalidated','missing');
    CREATE TYPE oauth_authorization_state AS ENUM ('PENDING','AUTHORIZED','REAUTHORIZATION_REQUIRED','REVOKED');
    CREATE TABLE mcp_servers (
      uuid uuid PRIMARY KEY, name text NOT NULL, description text,
      type mcp_server_type NOT NULL DEFAULT 'STDIO', command text,
      args text[] NOT NULL DEFAULT '{}', env jsonb NOT NULL DEFAULT '{}', url text,
      error_status mcp_server_error_status NOT NULL DEFAULT 'NONE',
      created_at timestamptz NOT NULL DEFAULT now(), bearer_token text,
      headers jsonb NOT NULL DEFAULT '{}', forward_headers jsonb NOT NULL DEFAULT '{}',
      redirect_uri text, oauth_required boolean NOT NULL DEFAULT false,
      user_id text, config_revision integer NOT NULL DEFAULT 0
    );
    CREATE TABLE namespace_server_mappings (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(), namespace_uuid uuid NOT NULL,
      mcp_server_uuid uuid NOT NULL, status mcp_server_status NOT NULL DEFAULT 'ACTIVE',
      config_revision integer NOT NULL DEFAULT 0,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE namespaces (
      uuid uuid PRIMARY KEY, name text NOT NULL, description text,
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
      user_id text
    );
    CREATE TABLE tools (
      uuid uuid PRIMARY KEY, name text NOT NULL, description text, title text,
      output_schema jsonb, annotations jsonb, tool_schema jsonb NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
      mcp_server_uuid uuid NOT NULL
    );
    CREATE TABLE namespace_tool_mappings (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(), namespace_uuid uuid NOT NULL,
      tool_uuid uuid NOT NULL, mcp_server_uuid uuid NOT NULL,
      status mcp_server_status NOT NULL DEFAULT 'ACTIVE', override_name text,
      override_title text, override_description text, override_annotations jsonb,
      created_at timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE tool_catalogs (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id text,
      principal_key text NOT NULL, namespace_uuid uuid NOT NULL,
      mcp_server_uuid uuid NOT NULL, tools jsonb,
      state tool_catalog_state NOT NULL DEFAULT 'missing', catalog_hash text,
      last_success_at timestamptz, last_attempt_at timestamptz,
      server_config_revision text NOT NULL, auth_surface_revision bigint NOT NULL,
      authorization_epoch text NOT NULL, credential_generation bigint NOT NULL,
      failure_count integer NOT NULL DEFAULT 0, next_refresh_at timestamptz,
      row_version bigint NOT NULL DEFAULT 0,
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (namespace_uuid, mcp_server_uuid, principal_key)
    );
    CREATE TABLE oauth_sessions (
      uuid uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      mcp_server_uuid uuid NOT NULL, user_id text NOT NULL,
      client_information jsonb NOT NULL DEFAULT '{}'::jsonb,
      tokens jsonb, code_verifier text, expected_state text, discovery_state jsonb,
      authorization_state oauth_authorization_state NOT NULL DEFAULT 'PENDING',
      token_generation integer NOT NULL DEFAULT 0,
      auth_surface_revision integer NOT NULL DEFAULT 0,
      authorization_epoch uuid, provider_subject text, tokens_issued_at timestamptz,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (mcp_server_uuid, user_id)
    );
  `);
}, 30_000);

beforeEach(async () => {
  await database.exec(
    `DELETE FROM oauth_sessions; DELETE FROM tool_catalogs; DELETE FROM namespace_tool_mappings; DELETE FROM tools; DELETE FROM namespace_server_mappings; DELETE FROM namespaces; DELETE FROM mcp_servers;`,
  );
  await database.exec(`
    INSERT INTO namespaces (uuid, name) VALUES ('${namespaceUuid}', 'personal');
    INSERT INTO mcp_servers (uuid, name, command, bearer_token)
      VALUES ('${serverUuid}', 'railway', 'node', '0');
    INSERT INTO namespace_server_mappings (namespace_uuid, mcp_server_uuid)
      VALUES ('${namespaceUuid}', '${serverUuid}');
    INSERT INTO tool_catalogs
      (namespace_uuid, mcp_server_uuid, principal_key, tools, state,
       server_config_revision, auth_surface_revision, authorization_epoch,
       credential_generation, last_success_at)
      VALUES ('${namespaceUuid}', '${serverUuid}', 'static:owner', '[]', 'fresh',
              'revision-0', 0, 'static', 0, now());
  `);
});

afterAll(async () => database.close());

describe("catalog mutation transactions", () => {
  it("bumps auth surface only when client information changes", async () => {
    const first = await oauthRepo.upsert({
      mcp_server_uuid: serverUuid,
      user_id: "user-a",
      client_information: { client_id: "0" },
    });
    const same = await oauthRepo.upsert({
      mcp_server_uuid: serverUuid,
      user_id: "user-a",
      client_information: { client_id: "0" },
    });
    const changed = await oauthRepo.upsert({
      mcp_server_uuid: serverUuid,
      user_id: "user-a",
      client_information: { client_id: "1" },
    });
    expect(same.auth_surface_revision).toBe(first.auth_surface_revision);
    expect(changed.auth_surface_revision).toBe(first.auth_surface_revision + 1);
  });

  it("changes OAuth-required status once and rolls it back with failed catalog invalidation", async () => {
    await expect(
      store.transaction(async (tx) => {
        expect(
          await serverRepo.markOAuthRequired(serverUuid, asNodeExecutor(tx)),
        ).toBe(true);
        await new ToolCatalogRepository(asNodeExecutor(tx)).invalidateByServer(
          serverUuid,
        );
        throw new Error("catalog invalidation failed");
      }),
    ).rejects.toThrow("catalog invalidation failed");
    expect(await serverRepo.findByUuid(serverUuid)).toMatchObject({
      oauth_required: false,
      config_revision: 0,
    });
    expect(
      await catalogRepo.findByKey({
        namespaceUuid,
        mcpServerUuid: serverUuid,
        principalKey: "static:owner",
      }),
    ).toMatchObject({ state: "fresh" });

    await store.transaction(async (tx) => {
      expect(
        await serverRepo.markOAuthRequired(serverUuid, asNodeExecutor(tx)),
      ).toBe(true);
      await new ToolCatalogRepository(asNodeExecutor(tx)).invalidateByServer(
        serverUuid,
      );
    });
    expect(
      await serverRepo.markOAuthRequired(serverUuid, asNodeExecutor(store)),
    ).toBe(false);
    expect(await serverRepo.findByUuid(serverUuid)).toMatchObject({
      oauth_required: true,
      config_revision: 1,
    });
    expect(
      await catalogRepo.findByKey({
        namespaceUuid,
        mcpServerUuid: serverUuid,
        principalKey: "static:owner",
      }),
    ).toMatchObject({ state: "invalidated" });
  });

  it("rolls back the server revision and low-entropy secret if invalidation fails", async () => {
    await expect(
      store.transaction(async (tx) => {
        await serverRepo.update(
          { uuid: serverUuid, bearerToken: "1" },
          asNodeExecutor(tx),
        );
        await new ToolCatalogRepository(asNodeExecutor(tx)).invalidateByServer(
          serverUuid,
        );
        throw new Error("catalog invalidation failed");
      }),
    ).rejects.toThrow("catalog invalidation failed");

    expect(await serverRepo.findByUuid(serverUuid)).toMatchObject({
      bearerToken: "0",
      config_revision: 0,
    });
    expect(
      (
        await catalogRepo.findByKey({
          namespaceUuid,
          mcpServerUuid: serverUuid,
          principalKey: "static:owner",
        })
      )?.state,
    ).toBe("fresh");
  });

  it("commits server revision and invalidates every catalog in one transaction", async () => {
    await store.transaction(async (tx) => {
      await serverRepo.update(
        { uuid: serverUuid, bearerToken: "1" },
        asNodeExecutor(tx),
      );
      await new ToolCatalogRepository(asNodeExecutor(tx)).invalidateByServer(
        serverUuid,
      );
    });
    expect(await serverRepo.findByUuid(serverUuid)).toMatchObject({
      bearerToken: "1",
      config_revision: 1,
    });
    expect(
      (
        await catalogRepo.findByKey({
          namespaceUuid,
          mcpServerUuid: serverUuid,
          principalKey: "static:owner",
        })
      )?.state,
    ).toBe("invalidated");
  });

  it("increments mapping revision on both status transitions without reviving JSON", async () => {
    for (const status of ["INACTIVE", "ACTIVE"] as const) {
      await store.transaction(async (tx) => {
        await mappingRepo.updateServerStatus(
          { namespaceUuid, serverUuid, status },
          asNodeExecutor(tx),
        );
        await new ToolCatalogRepository(
          asNodeExecutor(tx),
        ).invalidateByNamespaceAndServer(namespaceUuid, serverUuid);
      });
    }
    expect(
      await mappingRepo.findServerMapping(namespaceUuid, serverUuid),
    ).toMatchObject({
      status: "ACTIVE",
      config_revision: 2,
    });
    expect(
      await catalogRepo.findByKey({
        namespaceUuid,
        mcpServerUuid: serverUuid,
        principalKey: "static:owner",
      }),
    ).toMatchObject({ state: "invalidated", tools: [] });
  });

  it("invalidates removed membership and keeps it invalid after re-addition", async () => {
    await namespaceRepo.update({
      uuid: namespaceUuid,
      name: "personal",
      mcpServerUuids: [],
    });
    expect(
      await mappingRepo.findServerMapping(namespaceUuid, serverUuid),
    ).toBeUndefined();
    expect(
      (
        await catalogRepo.findByKey({
          namespaceUuid,
          mcpServerUuid: serverUuid,
          principalKey: "static:owner",
        })
      )?.state,
    ).toBe("invalidated");

    await namespaceRepo.update({
      uuid: namespaceUuid,
      name: "personal",
      mcpServerUuids: [serverUuid],
    });
    expect(
      await mappingRepo.findServerMapping(namespaceUuid, serverUuid),
    ).toMatchObject({
      status: "ACTIVE",
      config_revision: 0,
    });
    expect(
      (
        await catalogRepo.findByKey({
          namespaceUuid,
          mcpServerUuid: serverUuid,
          principalKey: "static:owner",
        })
      )?.state,
    ).toBe("invalidated");
  });
});
