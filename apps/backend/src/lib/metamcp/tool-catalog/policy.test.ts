import { describe, expect, it } from "vitest";

import type { DatabaseToolCatalog } from "../../../db/repositories/tool-catalogs.repo";
import type { CanonicalAuthorizationSnapshot } from "../../oauth-upstream/credential-manager";
import type { ToolCatalogConfig } from "./config";
import {
  buildCatalogIdentity,
  classifyCatalog,
  type CurrentCatalogRevisions,
} from "./policy";

const now = new Date("2026-09-29T12:00:00.000Z");
const config: ToolCatalogConfig = {
  writesEnabled: true,
  readsEnabled: true,
  directRoutingEnabled: true,
  listChangedEnabled: true,
  freshMs: 300_000,
  hardHorizonMs: 86_400_000,
  discoveryTimeoutMs: 15_000,
};
const canonical: CanonicalAuthorizationSnapshot = {
  credentialUuid: "credential-a",
  state: "AUTHORIZED",
  authSurfaceRevision: 4,
  authorizationEpoch: "epoch-a",
  tokenGeneration: 5,
  providerSubject: "subject-a",
};
const revisions: CurrentCatalogRevisions = {
  serverConfigRevision: "revision-a",
  authSurfaceRevision: 4,
  authorizationEpoch: "epoch-a",
};
const row: DatabaseToolCatalog = {
  uuid: "row-a",
  user_id: "user-a",
  principal_key: "oauth:credential-a:subject-a",
  namespace_uuid: "namespace-a",
  mcp_server_uuid: "server-a",
  state: "fresh",
  tools: [],
  catalog_hash: "hash-a",
  last_success_at: now,
  server_config_revision: "revision-a",
  auth_surface_revision: 4,
  authorization_epoch: "epoch-a",
  credential_generation: 5,
  last_attempt_at: now,
  failure_count: 0,
  next_refresh_at: null,
  row_version: 7,
  created_at: now,
  updated_at: now,
};

describe("classifyCatalog", () => {
  it.each([
    [0, "fresh"],
    [300_000, "fresh"],
    [300_001, "stale"],
    [86_400_000, "stale"],
    [86_400_001, "expired"],
  ] as const)("classifies age %i as %s", (age, expected) => {
    expect(
      classifyCatalog(
        { ...row, last_success_at: new Date(now.getTime() - age) },
        canonical,
        revisions,
        now,
        config,
        "oauth",
      ),
    ).toBe(expected);
  });

  it("distinguishes missing from a successful empty catalog", () => {
    expect(
      classifyCatalog(undefined, canonical, revisions, now, config, "oauth"),
    ).toBe("missing");
    expect(
      classifyCatalog(row, canonical, revisions, now, config, "oauth"),
    ).toBe("fresh");
  });

  it.each(["PENDING", "REAUTHORIZATION_REQUIRED", "REVOKED"] as const)(
    "invalidates terminal or incomplete OAuth state %s",
    (state) => {
      expect(
        classifyCatalog(
          row,
          { ...canonical, state },
          revisions,
          now,
          config,
          "oauth",
        ),
      ).toBe("invalidated");
    },
  );

  it("rejects absent or epochless required OAuth credentials", () => {
    expect(
      classifyCatalog(row, undefined, revisions, now, config, "oauth"),
    ).toBe("invalidated");
    expect(
      classifyCatalog(
        row,
        { ...canonical, authorizationEpoch: null },
        revisions,
        now,
        config,
        "oauth",
      ),
    ).toBe("invalidated");
  });

  it("requires exact server, auth surface, and authorization epoch revisions", () => {
    for (const changed of [
      { server_config_revision: "old" },
      { auth_surface_revision: 3 },
      { authorization_epoch: "old" },
      { state: "invalidated" as const },
    ]) {
      expect(
        classifyCatalog(
          { ...row, ...changed },
          canonical,
          revisions,
          now,
          config,
          "oauth",
        ),
      ).toBe("invalidated");
    }
    expect(
      classifyCatalog(
        row,
        canonical,
        { ...revisions, authorizationEpoch: "other" },
        now,
        config,
        "oauth",
      ),
    ).toBe("invalidated");
  });

  it("does not invalidate on a routine token generation change", () => {
    expect(
      classifyCatalog(
        row,
        { ...canonical, tokenGeneration: 6 },
        revisions,
        now,
        config,
        "oauth",
      ),
    ).toBe("fresh");
  });

  it("uses a derived static authorization epoch and rejects OAuth state for static servers", () => {
    const staticRevisions = {
      ...revisions,
      authorizationEpoch: "static:revision-a:4",
    };
    expect(
      classifyCatalog(
        { ...row, authorization_epoch: staticRevisions.authorizationEpoch },
        undefined,
        staticRevisions,
        now,
        config,
        "static",
      ),
    ).toBe("fresh");
    expect(
      classifyCatalog(row, undefined, staticRevisions, now, config, "static"),
    ).toBe("invalidated");
    expect(
      classifyCatalog(row, canonical, staticRevisions, now, config, "static"),
    ).toBe("invalidated");
  });
});

describe("buildCatalogIdentity", () => {
  const base = {
    namespaceUuid: "namespace-a",
    serverUuid: "server-a",
    userId: "user-a",
    canonical,
    requiresForwardedHeaders: false,
    authMode: "oauth" as const,
  };

  it("isolates OAuth credentials and provider subjects", () => {
    expect(buildCatalogIdentity(base)).toEqual({
      namespaceUuid: "namespace-a",
      mcpServerUuid: "server-a",
      principalKey: "oauth:credential-a:subject-a",
    });
    expect(
      buildCatalogIdentity({
        ...base,
        canonical: { ...canonical, credentialUuid: "credential-b" },
      }),
    ).not.toEqual(buildCatalogIdentity(base));
  });

  it("uses authorization epoch when an OAuth provider has no verified subject", () => {
    expect(
      buildCatalogIdentity({
        ...base,
        canonical: { ...canonical, providerSubject: null },
      }),
    ).toMatchObject({ principalKey: "oauth:credential-a:epoch-a" });
    expect(
      buildCatalogIdentity({
        ...base,
        canonical: {
          ...canonical,
          providerSubject: null,
          authorizationEpoch: "epoch-b",
        },
      }),
    ).not.toEqual(
      buildCatalogIdentity({
        ...base,
        canonical: { ...canonical, providerSubject: null },
      }),
    );
  });

  it("bypasses forwarded identities without a stable principal key", () => {
    expect(
      buildCatalogIdentity({ ...base, requiresForwardedHeaders: true }),
    ).toBe("bypass");
    expect(
      buildCatalogIdentity({
        ...base,
        requiresForwardedHeaders: true,
        stableForwardedPrincipalKey: "forwarded-user-a",
      }),
    ).toMatchObject({
      principalKey: "oauth:credential-a:subject-a:forwarded-user-a",
    });
  });

  it("fails closed for absent or unusable required OAuth credentials", () => {
    expect(buildCatalogIdentity({ ...base, canonical: undefined })).toBe(
      "bypass",
    );
    expect(
      buildCatalogIdentity({
        ...base,
        canonical: { ...canonical, authorizationEpoch: null },
      }),
    ).toBe("bypass");
    expect(
      buildCatalogIdentity({
        ...base,
        canonical: { ...canonical, state: "REVOKED" },
      }),
    ).toBe("bypass");
  });

  it("uses user-isolated static identity only when static auth is explicit", () => {
    expect(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
      }),
    ).toMatchObject({ principalKey: "static:user-a:server-a" });
    expect(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
        userId: "user-b",
      }),
    ).not.toEqual(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
      }),
    );
    expect(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
        serverUuid: "server-b",
      }),
    ).not.toEqual(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
      }),
    );
  });

  it("uses a server-scoped public static principal without a user", () => {
    expect(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
        userId: null,
      }),
    ).toMatchObject({ principalKey: "static:public:server-a" });
    expect(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
        userId: null,
        serverUuid: "server-b",
      }),
    ).not.toEqual(
      buildCatalogIdentity({
        ...base,
        authMode: "static",
        canonical: undefined,
        userId: null,
      }),
    );
  });
});
