import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";

import { PGlite } from "@electric-sql/pglite";

const migrationDir = new URL("../drizzle/", import.meta.url);
const database = new PGlite();

async function applyMigrations() {
  const names = (await readdir(migrationDir))
    .filter((name) => /^\d{4}_.+\.sql$/.test(name))
    .sort();
  for (const name of names) {
    const source = await readFile(new URL(name, migrationDir), "utf8");
    for (const statement of source.split("--> statement-breakpoint")) {
      if (statement.trim()) await database.exec(statement);
    }
  }
}

async function countCatalogs() {
  return (await database.query("SELECT count(*)::int AS n FROM tool_catalogs"))
    .rows[0].n;
}

const userId = "catalog-owner";
const namespaceId = "00000000-0000-4000-8000-000000000010";
const serverId = "00000000-0000-4000-8000-000000000020";
const payload = [
  {
    name: "deploy",
    title: "Deploy",
    inputSchema: { type: "object", unevaluatedProperties: false },
    outputSchema: { type: "object" },
    annotations: { readOnlyHint: false },
    execution: { taskSupport: "optional" },
    _meta: { "x-test": true },
  },
];

try {
  await applyMigrations();
  await database.query(
    "INSERT INTO users (id, name, email) VALUES ($1, 'Owner', 'owner@example.test')",
    [userId],
  );
  await database.query(
    "INSERT INTO namespaces (uuid, name, user_id) VALUES ($1, 'personal', $2)",
    [namespaceId, userId],
  );
  await database.query(
    "INSERT INTO mcp_servers (uuid, name, command, user_id) VALUES ($1, 'railway', 'node', $2)",
    [serverId, userId],
  );

  const insert = `INSERT INTO tool_catalogs
    (user_id, principal_key, namespace_uuid, mcp_server_uuid, tools, state,
     catalog_hash, last_success_at, last_attempt_at, server_config_revision,
     auth_surface_revision, authorization_epoch, credential_generation)
    VALUES ($1, $2, $3, $4, $5, $6, $7, now(), now(), $8, 3, 'epoch-1', 7)`;
  const base = [userId, `user:${userId}`, namespaceId, serverId];
  await database.query(insert, [
    ...base,
    JSON.stringify(payload),
    "fresh",
    "a".repeat(64),
    "b".repeat(64),
  ]);
  const row = (await database.query("SELECT tools FROM tool_catalogs")).rows[0];
  assert.deepEqual(row.tools, payload);
  await assert.rejects(
    database.query(insert, [
      ...base,
      JSON.stringify(payload),
      "fresh",
      "c".repeat(64),
      "b".repeat(64),
    ]),
  );
  await assert.rejects(
    database.query(insert, [
      userId,
      "user:other",
      namespaceId,
      serverId,
      null,
      "fresh",
      null,
      "b".repeat(64),
    ]),
  );
  await database.query(insert, [
    userId,
    "user:other",
    namespaceId,
    serverId,
    JSON.stringify([]),
    "fresh",
    "d".repeat(64),
    "b".repeat(64),
  ]);
  const empty = (
    await database.query(
      "SELECT tools, state FROM tool_catalogs WHERE principal_key = 'user:other'",
    )
  ).rows[0];
  assert.deepEqual(empty, { tools: [], state: "fresh" });
  await database.query(
    `INSERT INTO tool_catalogs
    (user_id, principal_key, namespace_uuid, mcp_server_uuid, tools, state,
     server_config_revision, auth_surface_revision, authorization_epoch,
     credential_generation)
    VALUES ($1, 'user:missing', $2, $3, NULL, 'missing', $4, 3, 'epoch-1', 7)`,
    [userId, namespaceId, serverId, "b".repeat(64)],
  );
  const missing = (
    await database.query(
      "SELECT tools, state, last_success_at FROM tool_catalogs WHERE principal_key = 'user:missing'",
    )
  ).rows[0];
  assert.deepEqual(missing, {
    tools: null,
    state: "missing",
    last_success_at: null,
  });

  const projection =
    await database.query(`SELECT column_name FROM information_schema.columns
    WHERE table_name = 'tools' AND column_name IN ('title', 'output_schema', 'annotations')
    ORDER BY column_name`);
  assert.deepEqual(
    projection.rows.map((row) => row.column_name),
    ["annotations", "output_schema", "title"],
  );

  // A separate row for each foreign key proves each deletion independently.
  for (const target of ["namespace", "server", "user"]) {
    const suffix = { namespace: "11", server: "21", user: "31" }[target];
    const id = `00000000-0000-4000-8000-0000000000${suffix}`;
    if (target === "namespace") {
      await database.query(
        "INSERT INTO namespaces (uuid, name, user_id) VALUES ($1, 'other-namespace', $2)",
        [id, userId],
      );
    } else if (target === "server") {
      await database.query(
        "INSERT INTO mcp_servers (uuid, name, command, user_id) VALUES ($1, 'other-server', 'node', $2)",
        [id, userId],
      );
    } else {
      await database.query(
        "INSERT INTO users (id, name, email) VALUES ($1, 'Other', 'other@example.test')",
        [id],
      );
    }
    const values = [
      target === "user" ? id : userId,
      `cascade:${target}`,
      target === "namespace" ? id : namespaceId,
      target === "server" ? id : serverId,
      JSON.stringify([]),
      "fresh",
      "e".repeat(64),
      "b".repeat(64),
    ];
    await database.query(insert, values);
    await database.query(
      `DELETE FROM ${target === "namespace" ? "namespaces" : target === "server" ? "mcp_servers" : "users"} WHERE ${target === "user" ? "id" : "uuid"} = $1`,
      [id],
    );
    const count = (
      await database.query(
        "SELECT count(*)::int AS n FROM tool_catalogs WHERE principal_key = $1",
        [`cascade:${target}`],
      )
    ).rows[0].n;
    assert.equal(count, 0, `${target} deletion must cascade`);
  }
  assert.equal(await countCatalogs(), 3);
  console.log(
    "PASS: tool catalog migration, constraints, JSON round-trip, and cascades",
  );
} finally {
  await database.close();
}
