import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { and, eq, inArray, type SQL, sql } from "drizzle-orm";

import { db } from "../index";
import { toolCatalogsTable } from "../schema";

export type ToolCatalogKey = {
  namespaceUuid: string;
  mcpServerUuid: string;
  principalKey: string;
};

export type CatalogRevisionMetadata = {
  userId: string | null;
  serverConfigRevision: string;
  authSurfaceRevision: number;
  authorizationEpoch: string;
  credentialGeneration: number;
};

export type DatabaseToolCatalog = typeof toolCatalogsTable.$inferSelect;

function identity(key: ToolCatalogKey) {
  return and(
    eq(toolCatalogsTable.namespace_uuid, key.namespaceUuid),
    eq(toolCatalogsTable.mcp_server_uuid, key.mcpServerUuid),
    eq(toolCatalogsTable.principal_key, key.principalKey),
  );
}

function revision(metadata: CatalogRevisionMetadata) {
  return {
    user_id: metadata.userId,
    server_config_revision: metadata.serverConfigRevision,
    auth_surface_revision: metadata.authSurfaceRevision,
    authorization_epoch: metadata.authorizationEpoch,
    credential_generation: metadata.credentialGeneration,
  };
}

/** Pass a Drizzle transaction in place of db to join a caller's mutation atomically. */
export class ToolCatalogRepository {
  constructor(
    private readonly database: Pick<
      typeof db,
      "select" | "update" | "insert"
    > = db,
  ) {}

  async findByKey(
    key: ToolCatalogKey,
  ): Promise<DatabaseToolCatalog | undefined> {
    const [row] = await this.database
      .select()
      .from(toolCatalogsTable)
      .where(identity(key))
      .limit(1);
    return row;
  }

  async recordAttempt(
    key: ToolCatalogKey,
    metadata: CatalogRevisionMetadata,
    attemptedAt: Date,
  ): Promise<DatabaseToolCatalog> {
    const [row] = await this.database
      .insert(toolCatalogsTable)
      .values({
        namespace_uuid: key.namespaceUuid,
        mcp_server_uuid: key.mcpServerUuid,
        principal_key: key.principalKey,
        ...revision(metadata),
        last_attempt_at: attemptedAt,
        updated_at: attemptedAt,
      })
      .onConflictDoUpdate({
        target: [
          toolCatalogsTable.namespace_uuid,
          toolCatalogsTable.mcp_server_uuid,
          toolCatalogsTable.principal_key,
        ],
        set: {
          last_attempt_at: attemptedAt,
          updated_at: attemptedAt,
          row_version: sql`${toolCatalogsTable.row_version} + 1`,
        },
      })
      .returning();
    return row;
  }

  /**
   * expectedRowVersion is the row_version read before discovery; null means the
   * catalog was absent. A CAS miss returns undefined and never revives a row
   * invalidated or replaced while tools/list was in flight.
   */
  async replaceCompleteCatalog(
    key: ToolCatalogKey,
    tools: Tool[],
    catalogHash: string,
    metadata: CatalogRevisionMetadata,
    completedAt: Date,
    expectedRowVersion?: number | null,
  ): Promise<DatabaseToolCatalog | undefined> {
    const [row] = await this.database
      .insert(toolCatalogsTable)
      .values({
        namespace_uuid: key.namespaceUuid,
        mcp_server_uuid: key.mcpServerUuid,
        principal_key: key.principalKey,
        ...revision(metadata),
        tools,
        state: "fresh",
        catalog_hash: catalogHash,
        last_success_at: completedAt,
        last_attempt_at: completedAt,
        updated_at: completedAt,
      })
      .onConflictDoUpdate({
        target: [
          toolCatalogsTable.namespace_uuid,
          toolCatalogsTable.mcp_server_uuid,
          toolCatalogsTable.principal_key,
        ],
        set: {
          ...revision(metadata),
          tools,
          state: "fresh",
          catalog_hash: catalogHash,
          last_success_at: completedAt,
          last_attempt_at: completedAt,
          failure_count: 0,
          next_refresh_at: null,
          updated_at: completedAt,
          row_version: sql`${toolCatalogsTable.row_version} + 1`,
        },
        setWhere:
          expectedRowVersion === undefined
            ? undefined
            : expectedRowVersion === null
              ? sql`false`
              : eq(toolCatalogsTable.row_version, expectedRowVersion),
      })
      .returning();
    return row;
  }

  async recordFailure(
    key: ToolCatalogKey,
    attemptedAt: Date,
    nextRefreshAt: Date,
    expectedRowVersion: number,
  ): Promise<boolean> {
    const rows = await this.database
      .update(toolCatalogsTable)
      .set({
        last_attempt_at: attemptedAt,
        failure_count: sql`${toolCatalogsTable.failure_count} + 1`,
        next_refresh_at: nextRefreshAt,
        updated_at: attemptedAt,
        row_version: sql`${toolCatalogsTable.row_version} + 1`,
      })
      .where(
        and(
          identity(key),
          eq(toolCatalogsTable.row_version, expectedRowVersion),
        ),
      )
      .returning({ uuid: toolCatalogsTable.uuid });
    return rows.length > 0;
  }

  async updateDerivedState(
    key: ToolCatalogKey,
    expectedCatalogHash: string,
    state: "stale" | "expired",
    expectedRowVersion: number,
  ): Promise<boolean> {
    const rows = await this.database
      .update(toolCatalogsTable)
      .set({ state })
      .where(
        and(
          identity(key),
          eq(toolCatalogsTable.catalog_hash, expectedCatalogHash),
          eq(toolCatalogsTable.row_version, expectedRowVersion),
          state === "stale"
            ? eq(toolCatalogsTable.state, "fresh")
            : inArray(toolCatalogsTable.state, ["fresh", "stale"]),
        ),
      )
      .returning({ uuid: toolCatalogsTable.uuid });
    return rows.length > 0;
  }

  private async invalidate(where: SQL | undefined): Promise<void> {
    await this.database
      .update(toolCatalogsTable)
      .set({
        state: "invalidated",
        updated_at: new Date(),
        row_version: sql`${toolCatalogsTable.row_version} + 1`,
      })
      .where(where);
  }

  async invalidateByKey(key: ToolCatalogKey): Promise<void> {
    await this.invalidate(identity(key));
  }

  async invalidateByNamespace(namespaceUuid: string): Promise<void> {
    await this.invalidate(eq(toolCatalogsTable.namespace_uuid, namespaceUuid));
  }

  async invalidateByNamespaceAndServer(
    namespaceUuid: string,
    mcpServerUuid: string,
  ): Promise<void> {
    await this.invalidate(
      and(
        eq(toolCatalogsTable.namespace_uuid, namespaceUuid),
        eq(toolCatalogsTable.mcp_server_uuid, mcpServerUuid),
      ),
    );
  }

  async invalidateByServer(mcpServerUuid: string): Promise<void> {
    await this.invalidate(eq(toolCatalogsTable.mcp_server_uuid, mcpServerUuid));
  }

  async invalidateByUser(userId: string): Promise<void> {
    await this.invalidate(eq(toolCatalogsTable.user_id, userId));
  }

  async invalidateByServerAndUser(
    mcpServerUuid: string,
    userId: string,
  ): Promise<void> {
    await this.invalidate(
      and(
        eq(toolCatalogsTable.mcp_server_uuid, mcpServerUuid),
        eq(toolCatalogsTable.user_id, userId),
      ),
    );
  }
}

export const toolCatalogsRepository = new ToolCatalogRepository();
