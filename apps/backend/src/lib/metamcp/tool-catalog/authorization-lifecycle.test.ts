import { beforeEach, describe, expect, it, vi } from "vitest";

import { OAuthExecutionError } from "../../oauth-upstream/oauth-errors";
import { CatalogAuthorizationLifecycle } from "./authorization-lifecycle";

vi.mock("../../../db/repositories/namespace-mappings.repo", () => ({
  namespaceMappingsRepository: {},
}));
vi.mock("../../../db/repositories/tool-catalogs.repo", () => ({
  toolCatalogsRepository: {},
}));
vi.mock("../../oauth-upstream/credential-manager", () => ({
  getCanonicalAuthorization: vi.fn(),
}));

const key = { mcp_server_uuid: "server", user_id: "user" };
const input = {
  key,
  observedGeneration: 7,
  deadlineAt: Date.now() + 5_000,
  reason: "revoked" as const,
};
const credential = {
  uuid: "credential",
  authorization_state: "REAUTHORIZATION_REQUIRED",
  token_generation: 7,
};
const error = new OAuthExecutionError("reauthorization_required");

describe("CatalogAuthorizationLifecycle", () => {
  const markTerminal = vi.fn();
  const invalidateByServerAndUser = vi.fn();
  const emitChanged = vi.fn();
  const getCanonical = vi.fn();
  const listNamespaceUuids = vi.fn();
  const lifecycle = new CatalogAuthorizationLifecycle(
    { markTerminal },
    { invalidateByServerAndUser },
    { emitChanged },
    getCanonical,
    listNamespaceUuids,
  );

  beforeEach(() => {
    vi.clearAllMocks();
    invalidateByServerAndUser.mockResolvedValue(undefined);
    listNamespaceUuids.mockResolvedValue(["namespace", "namespace"]);
  });

  it("invalidates after a terminal CAS and emits once per namespace", async () => {
    markTerminal.mockResolvedValue({ kind: "terminal", credential, error });
    await expect(lifecycle.markTerminal(input)).resolves.toMatchObject({
      kind: "terminal",
    });
    expect(markTerminal).toHaveBeenCalledWith(input);
    expect(invalidateByServerAndUser).toHaveBeenCalledWith("server", "user");
    expect(emitChanged).toHaveBeenCalledExactlyOnceWith("namespace");
  });

  it("reloads canonical state after already_current and preserves an authorized winner", async () => {
    markTerminal.mockResolvedValue({ kind: "already_current", credential });
    getCanonical.mockResolvedValue({ state: "AUTHORIZED" });
    await lifecycle.markTerminal(input);
    expect(getCanonical).toHaveBeenCalledWith({
      mcpServerUuid: "server",
      userId: "user",
    });
    expect(invalidateByServerAndUser).not.toHaveBeenCalled();
    expect(emitChanged).not.toHaveBeenCalled();
  });

  it("invalidates when already_current reloads a non-authorized state", async () => {
    markTerminal.mockResolvedValue({ kind: "already_current", credential });
    getCanonical.mockResolvedValue({ state: "REVOKED" });
    await lifecycle.markTerminal(input);
    expect(invalidateByServerAndUser).toHaveBeenCalledWith("server", "user");
    expect(emitChanged).toHaveBeenCalledExactlyOnceWith("namespace");
  });

  it("does not claim revocation on temporary failure", async () => {
    const result = {
      kind: "temporary_failure",
      error: new OAuthExecutionError("temporary_upstream_failure"),
    };
    markTerminal.mockResolvedValue(result);
    await expect(lifecycle.markTerminal(input)).resolves.toEqual(result);
    expect(getCanonical).not.toHaveBeenCalled();
    expect(invalidateByServerAndUser).not.toHaveBeenCalled();
    expect(emitChanged).not.toHaveBeenCalled();
  });

  it("fails closed if catalog invalidation fails", async () => {
    markTerminal.mockResolvedValue({ kind: "terminal", credential, error });
    invalidateByServerAndUser.mockRejectedValue(
      new Error("catalog unavailable"),
    );
    await expect(lifecycle.markTerminal(input)).rejects.toThrow(
      "catalog unavailable",
    );
    expect(emitChanged).not.toHaveBeenCalled();
  });
});
