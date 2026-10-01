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

const oauthServer = "00000000-0000-4000-8000-000000000001";
const staticServer = "00000000-0000-4000-8000-000000000002";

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
  await database.query(
    "INSERT INTO mcp_servers (uuid, name, command, user_id) VALUES ($1, 'oauth', 'node', 'owner'), ($2, 'static', 'node', 'owner')",
    [oauthServer, staticServer],
  );
  await database.query(
    "INSERT INTO oauth_sessions (mcp_server_uuid, user_id) VALUES ($1, 'owner')",
    [oauthServer],
  );

  await applyMigration("0023_oauth_required.sql");
  let rows = (
    await database.query(
      "SELECT uuid, oauth_required FROM mcp_servers ORDER BY uuid",
    )
  ).rows;
  assert.deepEqual(rows, [
    { uuid: oauthServer, oauth_required: true },
    { uuid: staticServer, oauth_required: false },
  ]);

  await database.query("DELETE FROM oauth_sessions WHERE mcp_server_uuid = $1", [
    oauthServer,
  ]);
  rows = (
    await database.query(
      "SELECT uuid, oauth_required FROM mcp_servers ORDER BY uuid",
    )
  ).rows;
  assert.deepEqual(rows, [
    { uuid: oauthServer, oauth_required: true },
    { uuid: staticServer, oauth_required: false },
  ]);

  await database.query(
    "INSERT INTO mcp_servers (name, command, user_id) VALUES ('new-static', 'node', 'owner')",
  );
  const newServer = (
    await database.query(
      "SELECT oauth_required FROM mcp_servers WHERE name = 'new-static'",
    )
  ).rows[0];
  assert.equal(newServer.oauth_required, false);
  console.log("PASS: OAuth marker backfill, default, and deletion preservation");
} finally {
  await database.close();
}
