import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../db", () => ({ pool: {} }));
vi.mock("../../../db/repositories/tool-catalogs.repo", () => ({
  toolCatalogsRepository: {},
}));
vi.mock("../operation-executor", () => ({ executeMcpOperation: vi.fn() }));
vi.mock("./legacy-projection", () => ({
  legacyToolProjection: {
    enqueue: vi.fn(async () => undefined),
    flush: vi.fn(),
  },
}));
vi.mock("@/utils/logger", () => ({ default: { error: vi.fn() } }));

import type { DatabaseToolCatalog } from "../../../db/repositories/tool-catalogs.repo";
import { executeMcpOperation } from "../operation-executor";
import {
  type CatalogSnapshot,
  type CatalogSource,
  CatalogUnavailableError,
  ToolCatalogCoordinator,
} from "./coordinator";
import { toolCatalogEvents } from "./events";
import { legacyToolProjection } from "./legacy-projection";
import { hashCompleteTools } from "./revision";

const tools: Tool[] = [{ name: "a", inputSchema: { type: "object" } }];
const config = {
  writesEnabled: true,
  readsEnabled: true,
  directRoutingEnabled: true,
  listChangedEnabled: true,
  freshMs: 300_000,
  hardHorizonMs: 86_400_000,
  discoveryTimeoutMs: 1000,
};
function setup(age?: number) {
  const metadata = {
    userId: "u",
    serverConfigRevision: "config",
    authSurfaceRevision: 0,
    authorizationEpoch: "static:config:0",
    credentialGeneration: 0,
  };
  const snapshot: CatalogSnapshot = {
    metadata,
    authMode: "static",
    canonical: undefined,
    serverRevision: 1,
    mappingRevision: 1,
    eligible: true,
    requiresForwardedHeaders: false,
  };
  const source: CatalogSource = {
    key: { namespaceUuid: "n", mcpServerUuid: "s", principalKey: "static:u:s" },
    params: {
      uuid: "s",
      name: "server",
      description: "",
      type: "STDIO",
      stderr: "pipe",
      created_at: "2026-01-01",
      status: "ACTIVE",
    },
    sessionId: "session",
    ...snapshot,
    revalidate: vi.fn(async () => snapshot),
  };
  let row =
    age === undefined
      ? undefined
      : ({
          ...metadata,
          uuid: "row",
          namespace_uuid: "n",
          mcp_server_uuid: "s",
          principal_key: "static:u:s",
          user_id: "u",
          server_config_revision: "config",
          auth_surface_revision: 0,
          authorization_epoch: "static:config:0",
          credential_generation: 0,
          state: "fresh",
          tools,
          catalog_hash: hashCompleteTools(tools),
          last_success_at: new Date(Date.now() - age),
          last_attempt_at: new Date(),
          next_refresh_at: null,
          failure_count: 0,
          row_version: 4,
          created_at: new Date(),
          updated_at: new Date(),
        } as DatabaseToolCatalog);
  const repository = {
    findByKey: vi.fn(async () => row),
    recordAttempt: vi.fn(async () => {
      row = {
        ...row,
        row_version: (row?.row_version ?? 0) + 1,
        failure_count: row?.failure_count ?? 0,
      } as DatabaseToolCatalog;
      return row;
    }),
    replaceCompleteCatalog: vi.fn(
      async (_key, discovered, hash, _metadata, now, version) => {
        if (row?.row_version !== version) return undefined;
        row = {
          ...row,
          tools: discovered,
          catalog_hash: hash,
          last_success_at: now,
          server_config_revision: "config",
          auth_surface_revision: 0,
          authorization_epoch: "static:config:0",
          state: "fresh",
          row_version: version + 1,
        } as DatabaseToolCatalog;
        return row;
      },
    ),
    recordFailure: vi.fn(async () => true),
    updateDerivedState: vi.fn(async () => true),
  };
  const lock = {
    query: vi.fn(async () => ({ rows: [{ acquired: true }] })),
    release: vi.fn(),
  };
  const pool = { connect: vi.fn(async () => lock) };
  const request = vi.fn().mockResolvedValue({ tools });
  vi.mocked(executeMcpOperation).mockImplementation(async (input) =>
    input.attempt({ client: { request } } as never),
  );
  const coordinator = new ToolCatalogCoordinator({
    repository,
    pool,
    config: () => config,
  });
  return {
    coordinator,
    repository,
    source,
    snapshot,
    lock,
    pool,
    request,
    setRow: (next: DatabaseToolCatalog | undefined) => {
      row = next;
    },
    getRow: () => row,
  };
}
function existingRow(fixture: ReturnType<typeof setup>): DatabaseToolCatalog {
  const row = fixture.getRow();
  if (!row) throw new Error("Expected catalog test row");
  return row;
}
afterEach(() => {
  vi.useRealTimers();
  vi.clearAllMocks();
});

describe("catalog coordinator", () => {
  it("emits only after a changed complete refresh commits", async () => {
    const emit = vi.spyOn(toolCatalogEvents, "emitChanged");
    const f = setup();
    await f.coordinator.forceRefresh(f.source);
    expect(emit).toHaveBeenCalledExactlyOnceWith("n");
    expect(
      f.repository.replaceCompleteCatalog.mock.invocationCallOrder[0],
    ).toBeLessThan(emit.mock.invocationCallOrder[0]);
    expect(
      vi.mocked(legacyToolProjection.enqueue).mock.invocationCallOrder[0],
    ).toBeGreaterThan(emit.mock.invocationCallOrder[0]);
  });
  it("does not emit for identical content or a failed replacement", async () => {
    const emit = vi.spyOn(toolCatalogEvents, "emitChanged");
    const identical = setup(0);
    await identical.coordinator.forceRefresh(identical.source);
    expect(emit).not.toHaveBeenCalled();
    const failed = setup();
    failed.repository.replaceCompleteCatalog.mockResolvedValueOnce(undefined);
    await expect(
      failed.coordinator.forceRefresh(failed.source),
    ).rejects.toBeInstanceOf(CatalogUnavailableError);
    expect(emit).not.toHaveBeenCalled();
  });
  it("projects one successful complete discovery after commit", async () => {
    const f = setup();
    await f.coordinator.forceRefresh(f.source);
    expect(f.repository.replaceCompleteCatalog).toHaveBeenCalledOnce();
    expect(legacyToolProjection.enqueue).toHaveBeenCalledExactlyOnceWith(
      "s",
      tools,
    );
  });
  it("does not project a failed commit", async () => {
    const f = setup();
    f.repository.replaceCompleteCatalog.mockResolvedValueOnce(undefined);
    await expect(f.coordinator.forceRefresh(f.source)).rejects.toBeInstanceOf(
      CatalogUnavailableError,
    );
    expect(legacyToolProjection.enqueue).not.toHaveBeenCalled();
  });
  it("keeps a committed catalog valid when projection fails", async () => {
    const f = setup();
    vi.mocked(legacyToolProjection.enqueue).mockRejectedValueOnce(
      new Error("projection failed"),
    );
    await expect(f.coordinator.forceRefresh(f.source)).resolves.toMatchObject({
      tools,
    });
    await Promise.resolve();
    expect(f.repository.recordFailure).not.toHaveBeenCalled();
  });
  it("serves fresh and successful empty without upstream I/O", async () => {
    const f = setup(0);
    f.setRow({ ...existingRow(f), tools: [] });
    await expect(
      f.coordinator.getCatalog(f.source, { mode: "serve" }),
    ).resolves.toEqual({ tools: [], state: "fresh" });
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });
  it("serves stale immediately and shares its refresh", async () => {
    const f = setup(300001);
    let finish!: (value: { tools: Tool[] }) => void;
    f.request.mockImplementation(
      () =>
        new Promise((resolve) => {
          finish = resolve;
        }),
    );
    await expect(
      f.coordinator.getCatalog(f.source, { mode: "serve" }),
    ).resolves.toEqual({ tools, state: "stale" });
    await f.coordinator.getCatalog(f.source, { mode: "serve" });
    await vi.waitFor(() => expect(f.request).toHaveBeenCalledOnce());
    finish({ tools });
    await f.coordinator.flushRefresh(f.source.key);
    expect(f.repository.updateDerivedState).toHaveBeenCalledWith(
      f.source.key,
      hashCompleteTools(tools),
      "stale",
      4,
    );
  });
  it.each([undefined, 86_400_001])(
    "blocks unavailable catalogs (%s) until commit",
    async (age) => {
      const f = setup(age);
      await expect(
        f.coordinator.getCatalog(f.source, { mode: "serve" }),
      ).resolves.toEqual({ tools, state: "fresh" });
      expect(f.repository.replaceCompleteCatalog).toHaveBeenCalledOnce();
      expect(f.lock.release).toHaveBeenCalledOnce();
    },
  );
  it.each([undefined, 86_400_001])(
    "no-refresh fails explicitly for unavailable (%s)",
    async (age) => {
      const f = setup(age);
      await expect(
        f.coordinator.getCatalog(f.source, { mode: "no-refresh" }),
      ).rejects.toBeInstanceOf(CatalogUnavailableError);
      expect(executeMcpOperation).not.toHaveBeenCalled();
    },
  );
  it("single-flights concurrent force refreshes", async () => {
    const f = setup();
    await Promise.all([
      f.coordinator.forceRefresh(f.source),
      f.coordinator.forceRefresh(f.source),
      f.coordinator.forceRefresh(f.source),
    ]);
    expect(executeMcpOperation).toHaveBeenCalledOnce();
  });
  it("does not replace on partial failure; persists post-increment backoff", async () => {
    const f = setup(300001);
    f.setRow({ ...existingRow(f), failure_count: 2 });
    f.request
      .mockResolvedValueOnce({ tools, nextCursor: "two" })
      .mockRejectedValueOnce(new Error("offline"));
    await expect(f.coordinator.forceRefresh(f.source)).rejects.toThrow(
      "offline",
    );
    expect(f.repository.replaceCompleteCatalog).not.toHaveBeenCalled();
    const args = f.repository.recordFailure.mock.calls[0] as unknown as [
      unknown,
      Date,
      Date,
      number,
    ];
    expect(args[2].getTime() - args[1].getTime()).toBe(20000);
    expect(args[3]).toBe(5);
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("honors persistent backoff including forced refresh", async () => {
    const f = setup(300001);
    f.setRow({
      ...existingRow(f),
      next_refresh_at: new Date(Date.now() + 5000),
    });
    await f.coordinator.getCatalog(f.source, { mode: "serve" });
    await f.coordinator.flushRefresh(f.source.key);
    await expect(f.coordinator.forceRefresh(f.source)).rejects.toBeInstanceOf(
      CatalogUnavailableError,
    );
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });
  it.each(["mapping", "authorization", "permission"])(
    "rejects %s drift during discovery",
    async (drift) => {
      const f = setup();
      f.request.mockImplementation(async () => {
        if (drift === "mapping") f.snapshot.mappingRevision++;
        else if (drift === "permission") f.snapshot.eligible = false;
        else
          f.snapshot.metadata = {
            ...f.snapshot.metadata,
            authSurfaceRevision: 1,
          };
        return { tools };
      });
      await expect(f.coordinator.forceRefresh(f.source)).rejects.toBeInstanceOf(
        CatalogUnavailableError,
      );
      expect(f.repository.replaceCompleteCatalog).not.toHaveBeenCalled();
    },
  );
  it("rejects a CAS miss without returning uncommitted tools", async () => {
    const f = setup();
    f.repository.replaceCompleteCatalog.mockResolvedValueOnce(undefined);
    await expect(f.coordinator.forceRefresh(f.source)).rejects.toBeInstanceOf(
      CatalogUnavailableError,
    );
  });
  it("does not discover when current OAuth authorization is terminal", async () => {
    const f = setup();
    f.source.authMode = "oauth";
    f.snapshot.authMode = "oauth";
    f.source.canonical = {
      credentialUuid: "credential",
      state: "REAUTHORIZATION_REQUIRED",
      authSurfaceRevision: 0,
      authorizationEpoch: "epoch",
      tokenGeneration: 0,
      providerSubject: null,
    };
    f.snapshot.canonical = f.source.canonical;
    await expect(f.coordinator.forceRefresh(f.source)).rejects.toBeInstanceOf(
      CatalogUnavailableError,
    );
    expect(executeMcpOperation).not.toHaveBeenCalled();
  });
  it("awaits the other process commit without discovering", async () => {
    const f = setup();
    f.lock.query.mockResolvedValue({ rows: [{ acquired: false }] });
    setTimeout(() => f.setRow(setup(0).getRow()), 10);
    await expect(f.coordinator.forceRefresh(f.source)).resolves.toMatchObject({
      tools,
      changed: true,
    });
    expect(f.repository.recordAttempt).not.toHaveBeenCalled();
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("does not mistake an existing fresh row or an attempt bump for the lock owner's commit", async () => {
    vi.useFakeTimers();
    const f = setup(0);
    const before = existingRow(f);
    const lastSuccess = before.last_success_at;
    if (!lastSuccess) throw new Error("Expected successful catalog test row");
    f.lock.query.mockResolvedValue({ rows: [{ acquired: false }] });
    let settled = false;
    const pending = f.coordinator.forceRefresh(f.source).then((result) => {
      settled = true;
      return result;
    });
    await vi.advanceTimersByTimeAsync(101);
    expect(settled).toBe(false);
    expect(f.lock.release).toHaveBeenCalledOnce();
    f.setRow({ ...before, row_version: before.row_version + 1 });
    await vi.advanceTimersByTimeAsync(101);
    expect(settled).toBe(false);
    f.setRow({
      ...before,
      row_version: before.row_version + 2,
      last_success_at: new Date(lastSuccess.getTime() + 1),
    });
    await vi.advanceTimersByTimeAsync(101);
    await expect(pending).resolves.toMatchObject({ tools, changed: false });
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("reuses a completed generation that appeared while acquiring the lock", async () => {
    const f = setup(0);
    const before = existingRow(f);
    const lastSuccess = before.last_success_at;
    if (!lastSuccess) throw new Error("Expected successful catalog test row");
    f.pool.connect.mockImplementation(async () => {
      f.setRow({
        ...before,
        row_version: before.row_version + 2,
        last_success_at: new Date(lastSuccess.getTime() + 1),
      });
      return f.lock;
    });
    await expect(f.coordinator.forceRefresh(f.source)).resolves.toMatchObject({
      tools,
      changed: false,
    });
    expect(f.repository.recordAttempt).not.toHaveBeenCalled();
    expect(executeMcpOperation).not.toHaveBeenCalled();
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("times out pool acquisition and releases a client acquired after the deadline", async () => {
    vi.useFakeTimers();
    const f = setup();
    let provide!: (client: typeof f.lock) => void;
    f.pool.connect.mockImplementation(
      () =>
        new Promise((resolve) => {
          provide = resolve;
        }),
    );
    const pending = f.coordinator.forceRefresh(f.source);
    const rejection = expect(pending).rejects.toBeInstanceOf(
      CatalogUnavailableError,
    );
    await vi.advanceTimersByTimeAsync(1001);
    await rejection;
    provide(f.lock);
    await vi.advanceTimersByTimeAsync(0);
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("stale background lock loser skips immediately", async () => {
    const f = setup(300001);
    f.lock.query.mockResolvedValue({ rows: [{ acquired: false }] });
    await f.coordinator.getCatalog(f.source, { mode: "serve" });
    await f.coordinator.flushRefresh(f.source.key);
    expect(executeMcpOperation).not.toHaveBeenCalled();
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("ingests already complete live tools without enumerating upstream", async () => {
    const emit = vi.spyOn(toolCatalogEvents, "emitChanged");
    const f = setup();
    await f.coordinator.ingestCompleteCatalog(f.source, tools);
    expect(emit).toHaveBeenCalledExactlyOnceWith("n");
    expect(executeMcpOperation).not.toHaveBeenCalled();
    expect(f.repository.replaceCompleteCatalog).toHaveBeenCalledWith(
      f.source.key,
      tools,
      hashCompleteTools(tools),
      f.source.metadata,
      expect.any(Date),
      expect.any(Number),
    );
    expect(f.lock.query).toHaveBeenCalledWith(
      "SELECT pg_try_advisory_lock($1::bigint) AS acquired",
      [expect.any(String)],
    );
    expect(f.lock.release).toHaveBeenCalledOnce();
  });
  it("rejects shadow ingest after its source changes", async () => {
    const f = setup();
    vi.mocked(f.source.revalidate).mockResolvedValueOnce({
      ...f.source,
      mappingRevision: f.source.mappingRevision + 1,
    });
    await expect(
      f.coordinator.ingestCompleteCatalog(f.source, tools),
    ).rejects.toBeInstanceOf(CatalogUnavailableError);
    expect(f.repository.replaceCompleteCatalog).not.toHaveBeenCalled();
    expect(f.lock.release).not.toHaveBeenCalled();
  });
});
