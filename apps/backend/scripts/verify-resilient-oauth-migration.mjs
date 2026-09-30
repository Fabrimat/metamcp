import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import pg from "pg";

// This standalone verifier is run directly, outside Turbo task execution.
// eslint-disable-next-line turbo/no-undeclared-env-vars
const databaseUrl = process.env.OAUTH_MIGRATION_TEST_DATABASE_URL;
if (!databaseUrl)
  throw new Error("OAUTH_MIGRATION_TEST_DATABASE_URL is required");
const parsed = new URL(databaseUrl);
if (!["localhost", "127.0.0.1"].includes(parsed.hostname)) {
  throw new Error(
    `Refusing non-local migration database host: ${parsed.hostname}`,
  );
}

const migrationDir = join(
  dirname(fileURLToPath(import.meta.url)),
  "../drizzle",
);
const files = (await readdir(migrationDir))
  .filter((name) => /^\d{4}_.+\.sql$/.test(name))
  .sort();
assert(files.some((name) => name.startsWith("0021_")));
const client = new pg.Client({ connectionString: databaseUrl });
await client.connect();

async function apply(name) {
  const sql = await readFile(join(migrationDir, name), "utf8");
  for (const statement of sql.split("--> statement-breakpoint")) {
    if (statement.trim()) await client.query(statement);
  }
}

try {
  await client.query('DROP SCHEMA IF EXISTS "public" CASCADE');
  await client.query('CREATE SCHEMA "public"');
  for (const name of files.filter((name) => name < "0021_")) await apply(name);

  await client.query(`
    INSERT INTO users (id, name, email, email_verified)
    VALUES ('migration-user', 'Migration User', 'migration@example.test', true)
  `);
  const { rows: servers } = await client.query(`
    INSERT INTO mcp_servers (name, type, url, user_id)
    VALUES
      ('migration-token', 'STREAMABLE_HTTP', 'https://token.example.test/mcp', 'migration-user'),
      ('migration-empty', 'STREAMABLE_HTTP', 'https://empty.example.test/mcp', 'migration-user')
    RETURNING uuid, name
  `);
  const byName = Object.fromEntries(servers.map((row) => [row.name, row.uuid]));
  await client.query(
    `INSERT INTO oauth_sessions
       (mcp_server_uuid, user_id, client_information, tokens, updated_at)
     VALUES ($1, 'migration-user', '{"client_id":"client"}',
       '{"access_token":"secret","token_type":"Bearer"}',
       '2026-09-01T12:00:00Z'),
       ($2, 'migration-user', '{}'::jsonb, NULL, '2026-09-02T12:00:00Z')`,
    [byName["migration-token"], byName["migration-empty"]],
  );

  await apply(files.find((name) => name.startsWith("0021_")));
  const { rows } = await client.query(`
    SELECT ms.name, os.authorization_state, os.token_generation,
           os.auth_surface_revision, os.authorization_epoch,
           os.tokens_issued_at
    FROM oauth_sessions os
    JOIN mcp_servers ms ON ms.uuid = os.mcp_server_uuid
    ORDER BY ms.name
  `);
  const indexed = Object.fromEntries(rows.map((row) => [row.name, row]));
  assert.deepEqual(
    {
      state: indexed["migration-token"].authorization_state,
      generation: indexed["migration-token"].token_generation,
      revision: indexed["migration-token"].auth_surface_revision,
      hasEpoch: indexed["migration-token"].authorization_epoch !== null,
      issuedAt: indexed["migration-token"].tokens_issued_at.toISOString(),
    },
    {
      state: "AUTHORIZED",
      generation: 1,
      revision: 1,
      hasEpoch: true,
      issuedAt: "2026-09-01T12:00:00.000Z",
    },
  );
  assert.deepEqual(
    {
      state: indexed["migration-empty"].authorization_state,
      generation: indexed["migration-empty"].token_generation,
      revision: indexed["migration-empty"].auth_surface_revision,
      epoch: indexed["migration-empty"].authorization_epoch,
      issuedAt: indexed["migration-empty"].tokens_issued_at,
    },
    {
      state: "PENDING",
      generation: 0,
      revision: 0,
      epoch: null,
      issuedAt: null,
    },
  );
  console.log("PASS: resilient OAuth credential migration and backfill.");
} finally {
  await client.end();
}
