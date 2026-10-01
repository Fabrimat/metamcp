import { beforeEach, describe, expect, it, vi } from "vitest";

const mocks = vi.hoisted(() => ({
  findByUuid: vi.fn(),
  updateServerStatus: vi.fn(),
  updateToolStatus: vi.fn(),
  updateToolOverrides: vi.fn(),
  invalidateByNamespaceAndServer: vi.fn(),
  emitChanged: vi.fn(),
  transaction: vi.fn(),
}));

vi.mock("../db", () => ({ db: { transaction: mocks.transaction } }));
vi.mock("../db/repositories", () => ({
  namespacesRepository: { findByUuid: mocks.findByUuid },
  namespaceMappingsRepository: {
    updateServerStatus: mocks.updateServerStatus,
    updateToolStatus: mocks.updateToolStatus,
    updateToolOverrides: mocks.updateToolOverrides,
  },
  mcpServersRepository: {},
  toolsRepository: {},
}));
vi.mock("../db/repositories/tool-catalogs.repo", () => ({
  ToolCatalogRepository: class {
    invalidateByNamespaceAndServer = mocks.invalidateByNamespaceAndServer;
  },
}));
vi.mock("../db/serializers", () => ({ NamespacesSerializer: {} }));
vi.mock("../lib/metamcp/tool-catalog/events", () => ({
  toolCatalogEvents: { emitChanged: mocks.emitChanged },
}));
vi.mock("../lib/metamcp/metamcp-server-pool", () => ({
  metaMcpServerPool: {
    invalidateIdleServer: vi.fn(async () => undefined),
    invalidateOpenApiSessions: vi.fn(async () => undefined),
  },
}));
vi.mock("../lib/metamcp/metamcp-middleware/tool-overrides.functional", () => ({
  clearOverrideCache: vi.fn(),
  mapOverrideNameToOriginal: vi.fn(),
}));
vi.mock("@/utils/logger", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

import { namespacesImplementations } from "./namespaces.impl";

const namespaceUuid = "00000000-0000-4000-8000-000000000010";
const serverUuid = "00000000-0000-4000-8000-000000000020";
const toolUuid = "00000000-0000-4000-8000-000000000030";
const tx = { marker: "transaction" };

beforeEach(() => {
  vi.clearAllMocks();
  mocks.findByUuid.mockResolvedValue({ uuid: namespaceUuid, user_id: "owner" });
  mocks.updateServerStatus.mockResolvedValue({ status: "INACTIVE" });
  mocks.updateToolStatus.mockResolvedValue({ status: "INACTIVE" });
  mocks.updateToolOverrides.mockResolvedValue({ override_name: "deploy" });
  mocks.invalidateByNamespaceAndServer.mockResolvedValue(undefined);
  mocks.transaction.mockImplementation(
    async (callback: (executor: typeof tx) => Promise<unknown>) => callback(tx),
  );
});

describe("namespace catalog mutation hooks", () => {
  it.each(["INACTIVE", "ACTIVE"] as const)(
    "invalidates the server tuple and emits after %s status",
    async (status) => {
      const response = await namespacesImplementations.updateServerStatus(
        { namespaceUuid, serverUuid, status },
        "owner",
      );
      expect(response.success).toBe(true);
      expect(mocks.updateServerStatus).toHaveBeenCalledWith(
        { namespaceUuid, serverUuid, status },
        tx,
      );
      expect(mocks.invalidateByNamespaceAndServer).toHaveBeenCalledWith(
        namespaceUuid,
        serverUuid,
      );
      expect(mocks.emitChanged).toHaveBeenCalledWith(namespaceUuid);
    },
  );

  it("does not notify when tuple invalidation fails", async () => {
    mocks.invalidateByNamespaceAndServer.mockRejectedValueOnce(
      new Error("catalog unavailable"),
    );
    const response = await namespacesImplementations.updateServerStatus(
      { namespaceUuid, serverUuid, status: "INACTIVE" },
      "owner",
    );
    expect(response.success).toBe(false);
    expect(mocks.emitChanged).not.toHaveBeenCalled();
  });

  it("notifies on tool activation while preserving raw catalogs", async () => {
    const response = await namespacesImplementations.updateToolStatus(
      { namespaceUuid, serverUuid, toolUuid, status: "INACTIVE" },
      "owner",
    );
    expect(response.success).toBe(true);
    expect(mocks.emitChanged).toHaveBeenCalledWith(namespaceUuid);
    expect(mocks.invalidateByNamespaceAndServer).not.toHaveBeenCalled();
  });

  it("notifies on tool overrides while preserving raw catalogs", async () => {
    const response = await namespacesImplementations.updateToolOverrides(
      { namespaceUuid, serverUuid, toolUuid, overrideName: "deploy" },
      "owner",
    );
    expect(response.success).toBe(true);
    expect(mocks.emitChanged).toHaveBeenCalledWith(namespaceUuid);
    expect(mocks.invalidateByNamespaceAndServer).not.toHaveBeenCalled();
  });
});
