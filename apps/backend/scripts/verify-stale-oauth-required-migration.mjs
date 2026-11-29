import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";

import { PGlite } from "@electric-sql/pglite";

const migrationDir = new URL("../drizzle/", import.meta.url);
const database = new PGlite();

async function applyMigration(name) {
  const source = await readFile(new URL(name, migrationDir), "utf8");
  for (const statement of source.split("--> statement-breakpoint")) {
    if (statement.trim()) await database.exec(statement);
  }
}

// Each server gets one oauth_sessions row before 0023, so 0023 marks all of
// them OAuth-required. 0024 must clear only the static-auth servers whose
// session never completed OAuth.
const servers = {
  bearerAbandoned: "00000000-0000-4000-8000-000000000001",
  headerAbandoned: "00000000-0000-4000-8000-000000000002",
  bearerAuthorized: "00000000-0000-4000-8000-000000000003",
  bearerRegistered: "00000000-0000-4000-8000-000000000004",
  oauthOnlyAbandoned: "00000000-0000-4000-8000-000000000005",
  bearerRedirect: "00000000-0000-4000-8000-000000000006",
};

try {
  const migrations = (await readdir(migrationDir))
    .filter((name) => /^\d{4}_.+\.sql$/.test(name))
    .sort();
  for (const name of migrations.filter((name) => name < "0023_")) {
    await applyMigration(name);
  }

  await database.query(
    "INSERT INTO users (id, name, email) VALUES ('owner', 'Owner', 'owner@example.test')",
  );
  const insertServer = (uuid, name, bearer, headers, redirect) =>
    database.query(
      "INSERT INTO mcp_servers (uuid, name, type, url, bearer_token, headers, redirect_uri, user_id) VALUES ($1, $2, 'STREAMABLE_HTTP', 'https://upstream.test/mcp', $3, $4::jsonb, $5, 'owner')",
      [uuid, name, bearer, JSON.stringify(headers), redirect],
    );
  await insertServer(
    servers.bearerAbandoned,
    "bearer-abandoned",
    "static",
    {},
    null,
  );
  await insertServer(
    servers.headerAbandoned,
    "header-abandoned",
    null,
    { authorization: "Bearer static" },
    null,
  );
  await insertServer(
    servers.bearerAuthorized,
    "bearer-authorized",
    "static",
    {},
    null,
  );
  await insertServer(
    servers.bearerRegistered,
    "bearer-registered",
    "static",
    {},
    null,
  );
  await insertServer(
    servers.oauthOnlyAbandoned,
    "oauth-only-abandoned",
    null,
    {},
    null,
  );
  await insertServer(
    servers.bearerRedirect,
    "bearer-redirect",
    "static",
    {},
    "https://metamcp.test/cb",
  );

  const insertSession = (uuid, tokens, clientInformation) =>
    database.query(
      "INSERT INTO oauth_sessions (mcp_server_uuid, user_id, tokens, client_information, discovery_state) VALUES ($1, 'owner', $2::jsonb, $3::jsonb, '{\"authorizationServerUrl\":\"https://upstream.test\"}'::jsonb)",
      [
        uuid,
        tokens && JSON.stringify(tokens),
        JSON.stringify(clientInformation ?? {}),
      ],
    );
  await insertSession(servers.bearerAbandoned, null, null);
  await insertSession(servers.headerAbandoned, null, null);
  await insertSession(
    servers.bearerAuthorized,
    { access_token: "a", token_type: "Bearer" },
    { client_id: "c" },
  );
  await insertSession(servers.bearerRegistered, null, { client_id: "c" });
  await insertSession(servers.oauthOnlyAbandoned, null, null);
  await insertSession(servers.bearerRedirect, null, null);

  await applyMigration("0023_oauth_required.sql");
  const marked = (
    await database.query(
      "SELECT bool_and(oauth_required) AS all_marked FROM mcp_servers",
    )
  ).rows[0];
  assert.equal(marked.all_marked, true, "0023 backfill precondition");

  await applyMigration("0024_clear_stale_oauth_required.sql");
  const rows = Object.fromEntries(
    (
      await database.query("SELECT name, oauth_required FROM mcp_servers")
    ).rows.map((row) => [row.name, row.oauth_required]),
  );
  assert.deepEqual(rows, {
    "bearer-abandoned": false,
    "header-abandoned": false,
    "bearer-authorized": true,
    "bearer-registered": true,
    "oauth-only-abandoned": true,
    "bearer-redirect": true,
  });
  console.log(
    "PASS: stale OAuth marker cleared only for static-auth servers without completed OAuth",
  );
} finally {
  await database.close();
}
