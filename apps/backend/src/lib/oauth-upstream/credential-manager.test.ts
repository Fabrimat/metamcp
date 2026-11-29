import type { ServerParameters } from "@repo/zod-types";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  OAuthCredentialSnapshot,
  OAuthSessionsRepository,
} from "../../db/repositories/oauth-sessions.repo";
import {
  CredentialManager,
  getCanonicalAuthorization,
} from "./credential-manager";
import { OAuthExecutionError } from "./oauth-errors";
import type { OAuthRefreshCoordinator } from "./refresh-coordinator";

vi.mock("../../db/index", () => ({ db: {}, pool: {} }));
const { findCredential } = vi.hoisted(() => ({ findCredential: vi.fn() }));
vi.mock("../../db/repositories/oauth-sessions.repo", () => ({
  oauthSessionsRepository: { findCredential },
}));
const { afterTerminalResult } = vi.hoisted(() => ({
  afterTerminalResult: vi.fn().mockResolvedValue(undefined),
}));
vi.mock("../metamcp/tool-catalog/authorization-lifecycle", () => ({
  catalogAuthorizationLifecycleFor: () => ({ afterTerminalResult }),
}));

function credential(
  overrides: Partial<OAuthCredentialSnapshot> = {},
): OAuthCredentialSnapshot {
  return {
    uuid: "credential-a",
    mcp_server_uuid: "server",
    user_id: "user-a",
    authorization_state: "AUTHORIZED",
    token_generation: 4,
    auth_surface_revision: 12,
    authorization_epoch: "epoch",
    provider_subject: "workspace-42",
    tokens: {
      access_token: "CANONICAL",
      refresh_token: "ROTATED",
      token_type: "Bearer",
      expires_at: Date.now() + 120_000,
    },
    tokens_issued_at: new Date(),
    client_information: { client_id: "client" },
    code_verifier: null,
    expected_state: null,
    discovery_state: null,
    created_at: new Date(),
    updated_at: new Date(),
    ...overrides,
  };
}
function harness() {
  const repository = {
    findCredential: vi
      .fn<OAuthSessionsRepository["findCredential"]>()
      .mockResolvedValue(credential()),
  };
  const refreshCoordinator = {
    refresh: vi.fn<OAuthRefreshCoordinator["refresh"]>(),
  };
  const params: ServerParameters = {
    uuid: "server",
    name: "server",
    description: "",
    status: "active",
    stderr: "inherit",
    type: "STREAMABLE_HTTP",
    url: "https://provider.test/mcp",
    created_at: "2026-09-29",
    oauth_user_id: "user-a",
    oauth_tokens: {
      access_token: "STALE",
      refresh_token: "OLD",
      token_type: "Bearer",
    },
  };
  const manager = new CredentialManager({ repository, refreshCoordinator });
  return {
    repository,
    refreshCoordinator,
    params,
    manager,
    run: (refreshWindowMs = 60_000) =>
      manager.prepare({
        params,
        deadlineAt: Date.now() + 1_000,
        refreshWindowMs,
      }),
  };
}

describe("canonical credential preparation", () => {
  it.each([10_000, -1])(
    "canonicalizes a post-refresh token with expiry offset %s without another refresh",
    async (offset) => {
      const h = harness();
      h.refreshCoordinator.refresh.mockResolvedValue({
        kind: "refreshed",
        credential: credential(),
      });
      h.repository.findCredential.mockResolvedValue(
        credential({
          tokens: {
            access_token: "JUST_ROTATED",
            refresh_token: "RT",
            token_type: "Bearer",
            expires_at: Date.now() + offset,
          },
        }),
      );
      const result = h.manager.prepare({
        params: h.params,
        deadlineAt: Date.now() + 1000,
        refreshWindowMs: 60_000,
        allowProactiveRefresh: false,
      });
      if (offset > 0)
        await expect(result).resolves.toMatchObject({
          params: { oauth_tokens: { access_token: "JUST_ROTATED" } },
        });
      else
        await expect(result).rejects.toMatchObject({
          failureCode: "temporary_upstream_failure",
        });
      expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
    },
  );

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-09-29T12:00:00Z"));
  });
  afterEach(() => vi.useRealTimers());

  it("passes through a server with no credential", async () => {
    const h = harness();
    h.repository.findCredential.mockResolvedValue(undefined);
    await expect(h.run()).resolves.toEqual({ params: h.params });
    expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
  });
  it("rejects a required OAuth server after its canonical credential is deleted", async () => {
    const h = harness();
    h.params.oauth_required = true;
    h.repository.findCredential.mockResolvedValue(undefined);
    await expect(h.run()).rejects.toMatchObject({
      name: "OAuthExecutionError",
      failureCode: "reauthorization_required",
    });
    expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
  });
  it("passes through an explicitly static server with no credential", async () => {
    const h = harness();
    h.params.oauth_required = false;
    h.repository.findCredential.mockResolvedValue(undefined);
    await expect(h.run()).resolves.toEqual({ params: h.params });
  });
  it("passes a static server through an abandoned tokenless authorization", async () => {
    const h = harness();
    h.params.oauth_required = false;
    h.params.bearerToken = "STATIC";
    h.repository.findCredential.mockResolvedValue(
      credential({
        authorization_state: "PENDING",
        tokens: null,
        client_information: null,
      }),
    );
    await expect(h.run()).resolves.toEqual({ params: h.params });
    expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
  });
  it("still rejects a tokenless authorization on a required OAuth server", async () => {
    const h = harness();
    h.params.oauth_required = true;
    h.repository.findCredential.mockResolvedValue(
      credential({ authorization_state: "PENDING", tokens: null }),
    );
    await expect(h.run()).rejects.toMatchObject({
      failureCode: "reauthorization_required",
    });
  });
  it("rejects required OAuth without an OAuth user before transport setup", async () => {
    const h = harness();
    h.params.oauth_required = true;
    h.params.oauth_user_id = undefined;
    await expect(h.run()).rejects.toMatchObject({
      failureCode: "reauthorization_required",
    });
    expect(h.repository.findCredential).not.toHaveBeenCalled();
  });
  it("leaves STDIO outside the OAuth path", async () => {
    const h = harness();
    h.params.type = "STDIO";
    await expect(h.run()).resolves.toEqual({ params: h.params });
    expect(h.repository.findCredential).not.toHaveBeenCalled();
  });
  it("replaces stale serialized tokens without mutating input", async () => {
    const h = harness();
    const prepared = await h.run();
    expect(prepared).toMatchObject({
      credentialUuid: "credential-a",
      tokenGeneration: 4,
      authorizationState: "AUTHORIZED",
      params: {
        oauth_tokens: { access_token: "CANONICAL", refresh_token: "ROTATED" },
      },
    });
    expect(prepared.params).not.toBe(h.params);
    expect(h.params.oauth_tokens?.access_token).toBe("STALE");
    expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
    expect(h.repository.findCredential).toHaveBeenCalledWith({
      mcp_server_uuid: "server",
      user_id: "user-a",
    });
  });
  it("treats the persisted literal expiry as epoch milliseconds", async () => {
    const h = harness();
    h.repository.findCredential.mockResolvedValue(
      credential({
        tokens: {
          access_token: "literal",
          token_type: "Bearer",
          expires_at: 1790683320000,
        },
      }),
    );
    await expect(h.run()).resolves.toMatchObject({
      tokenGeneration: 4,
      params: { oauth_tokens: { access_token: "literal" } },
    });
    expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
  });
  it("uses already-current committed generations after a concurrent refresh", async () => {
    const h = harness();
    h.repository.findCredential.mockResolvedValue(
      credential({
        tokens: {
          access_token: "old",
          token_type: "Bearer",
          expires_at: Date.now(),
        },
      }),
    );
    h.refreshCoordinator.refresh.mockResolvedValue({
      kind: "already_current",
      credential: credential({ token_generation: 9 }),
    });
    await expect(h.run()).resolves.toMatchObject({ tokenGeneration: 9 });
  });
  it.each([30_000, 60_000, 0, -1])(
    "refreshes at expiry offset %s ms",
    async (offset) => {
      const h = harness();
      h.repository.findCredential.mockResolvedValue(
        credential({
          tokens: {
            access_token: "old",
            token_type: "Bearer",
            expires_at: Date.now() + offset,
          },
        }),
      );
      h.refreshCoordinator.refresh.mockResolvedValue({
        kind: "refreshed",
        credential: credential({ token_generation: 5 }),
      });
      await expect(h.run()).resolves.toMatchObject({ tokenGeneration: 5 });
      expect(h.refreshCoordinator.refresh).toHaveBeenCalledWith({
        key: { mcp_server_uuid: "server", user_id: "user-a" },
        expectedGeneration: 4,
        deadlineAt: Date.now() + 1_000,
        reason: "proactive",
      });
    },
  );
  it.each([30_000, 0, -1])(
    "allows temporary failure only while token remains valid (%s)",
    async (offset) => {
      const h = harness();
      h.repository.findCredential.mockResolvedValue(
        credential({
          tokens: {
            access_token: "old",
            token_type: "Bearer",
            expires_at: Date.now() + offset,
          },
        }),
      );
      h.refreshCoordinator.refresh.mockResolvedValue({
        kind: "temporary_failure",
        error: new OAuthExecutionError("temporary_upstream_failure"),
      });
      if (offset > 0)
        await expect(h.run()).resolves.toMatchObject({
          authorizationState: "AUTHORIZED",
        });
      else
        await expect(h.run()).rejects.toMatchObject({
          failureCode: "temporary_upstream_failure",
        });
    },
  );
  it("checks validity again after a slow refresh failure", async () => {
    const h = harness();
    h.repository.findCredential.mockResolvedValue(
      credential({
        tokens: {
          access_token: "old",
          token_type: "Bearer",
          expires_at: Date.now() + 500,
        },
      }),
    );
    h.refreshCoordinator.refresh.mockImplementation(async () => {
      vi.setSystemTime(Date.now() + 600);
      return {
        kind: "temporary_failure",
        error: new OAuthExecutionError("temporary_upstream_failure"),
      };
    });
    await expect(h.run()).rejects.toMatchObject({
      failureCode: "temporary_upstream_failure",
    });
  });
  it.each(["REAUTHORIZATION_REQUIRED", "REVOKED", "PENDING"] as const)(
    "rejects %s before transport creation",
    async (state) => {
      const h = harness();
      h.repository.findCredential.mockResolvedValue(
        credential({ authorization_state: state }),
      );
      await expect(h.run()).rejects.toMatchObject({
        failureCode: "reauthorization_required",
      });
      expect(h.refreshCoordinator.refresh).not.toHaveBeenCalled();
    },
  );
  it("propagates terminal coordinator outcomes", async () => {
    const h = harness();
    h.repository.findCredential.mockResolvedValue(
      credential({
        tokens: {
          access_token: "old",
          token_type: "Bearer",
          expires_at: Date.now(),
        },
      }),
    );
    h.refreshCoordinator.refresh.mockResolvedValue({
      kind: "terminal",
      credential: credential({ authorization_state: "REVOKED" }),
      error: new OAuthExecutionError("reauthorization_required"),
    });
    await expect(h.run()).rejects.toMatchObject({
      failureCode: "reauthorization_required",
    });
  });
  it("reads exact non-secret metadata afresh on every call", async () => {
    findCredential
      .mockResolvedValueOnce(credential())
      .mockResolvedValueOnce(
        credential({ authorization_state: "REVOKED", token_generation: 5 }),
      );
    const input = { mcpServerUuid: "server", userId: "user-a" };
    await expect(getCanonicalAuthorization(input)).resolves.toEqual({
      credentialUuid: "credential-a",
      state: "AUTHORIZED",
      authSurfaceRevision: 12,
      authorizationEpoch: "epoch",
      tokenGeneration: 4,
      providerSubject: "workspace-42",
    });
    await expect(getCanonicalAuthorization(input)).resolves.toEqual({
      credentialUuid: "credential-a",
      state: "REVOKED",
      authSurfaceRevision: 12,
      authorizationEpoch: "epoch",
      tokenGeneration: 5,
      providerSubject: "workspace-42",
    });
    expect(findCredential).toHaveBeenCalledTimes(2);
  });
});
