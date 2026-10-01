import type {
  DatabaseToolCatalog,
  ToolCatalogKey,
} from "../../../db/repositories/tool-catalogs.repo";
import type { CanonicalAuthorizationSnapshot } from "../../oauth-upstream/credential-manager";
import type { ToolCatalogConfig } from "./config";

export type CatalogEligibility =
  | "fresh"
  | "stale"
  | "expired"
  | "invalidated"
  | "missing"
  | "bypass";

export type CatalogAuthMode = "oauth" | "static";

export interface CurrentCatalogRevisions {
  serverConfigRevision: string;
  authSurfaceRevision: number;
  authorizationEpoch: string;
}

function authorized(
  canonical: CanonicalAuthorizationSnapshot | undefined,
): canonical is CanonicalAuthorizationSnapshot & {
  authorizationEpoch: string;
} {
  return canonical?.state === "AUTHORIZED" && !!canonical.authorizationEpoch;
}

export function buildCatalogIdentity(input: {
  namespaceUuid: string;
  serverUuid: string;
  userId: string | null;
  canonical: CanonicalAuthorizationSnapshot | undefined;
  requiresForwardedHeaders: boolean;
  stableForwardedPrincipalKey?: string;
  authMode: CatalogAuthMode;
}): ToolCatalogKey | "bypass" {
  if (input.requiresForwardedHeaders && !input.stableForwardedPrincipalKey)
    return "bypass";

  let principalKey: string;
  if (input.authMode === "oauth") {
    if (!input.userId || !authorized(input.canonical)) return "bypass";
    principalKey = `oauth:${input.canonical.credentialUuid}:${input.canonical.providerSubject ?? input.canonical.authorizationEpoch}`;
  } else {
    if (input.canonical) return "bypass";
    principalKey = `static:${input.userId ?? "public"}:${input.serverUuid}`;
  }

  if (input.requiresForwardedHeaders)
    principalKey += `:${input.stableForwardedPrincipalKey}`;

  return {
    namespaceUuid: input.namespaceUuid,
    mcpServerUuid: input.serverUuid,
    principalKey,
  };
}

/** Pure classification; the coordinator persists derived state with row_version CAS. */
export function classifyCatalog(
  row: DatabaseToolCatalog | undefined,
  canonical: CanonicalAuthorizationSnapshot | undefined,
  revisions: CurrentCatalogRevisions,
  now: Date,
  config: ToolCatalogConfig,
  authMode: CatalogAuthMode,
): CatalogEligibility {
  if (authMode === "oauth") {
    if (
      !authorized(canonical) ||
      canonical.authorizationEpoch !== revisions.authorizationEpoch ||
      canonical.authSurfaceRevision !== revisions.authSurfaceRevision
    )
      return "invalidated";
  } else if (
    canonical ||
    revisions.authorizationEpoch !==
      `static:${revisions.serverConfigRevision}:${revisions.authSurfaceRevision}`
  ) {
    return "invalidated";
  }

  if (!row || row.state === "missing") return "missing";
  if (
    row.state === "invalidated" ||
    row.tools === null ||
    row.last_success_at === null ||
    row.catalog_hash === null ||
    row.server_config_revision !== revisions.serverConfigRevision ||
    row.auth_surface_revision !== revisions.authSurfaceRevision ||
    row.authorization_epoch !== revisions.authorizationEpoch
  )
    return "invalidated";

  const age = now.getTime() - row.last_success_at.getTime();
  if (!Number.isFinite(age)) return "invalidated";
  if (age > config.hardHorizonMs) return "expired";
  if (row.state === "expired") return "expired";
  if (age > config.freshMs || row.state === "stale") return "stale";
  return "fresh";
}
