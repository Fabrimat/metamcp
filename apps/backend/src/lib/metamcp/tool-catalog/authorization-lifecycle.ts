import { namespaceMappingsRepository } from "../../../db/repositories/namespace-mappings.repo";
import { toolCatalogsRepository } from "../../../db/repositories/tool-catalogs.repo";
import { getCanonicalAuthorization } from "../../oauth-upstream/credential-manager";
import type {
  OAuthRefreshCoordinator,
  RefreshCredentialResult,
  TerminalAuthorizationInput,
  TerminalAuthorizationResult,
} from "../../oauth-upstream/refresh-coordinator";
import { type ToolCatalogEvents, toolCatalogEvents } from "./events";

type CredentialKey = TerminalAuthorizationInput["key"];

/** Catalog side effects follow a confirmed terminal coordinator result. */
export class CatalogAuthorizationLifecycle {
  constructor(
    private readonly refreshCoordinator: Pick<
      OAuthRefreshCoordinator,
      "markTerminal"
    >,
    private readonly catalogs: Pick<
      typeof toolCatalogsRepository,
      "invalidateByServerAndUser"
    >,
    private readonly events: Pick<ToolCatalogEvents, "emitChanged">,
    private readonly getCanonical: typeof getCanonicalAuthorization,
    private readonly listNamespaceUuids: (
      mcpServerUuid: string,
      userId: string,
    ) => Promise<string[]>,
  ) {}

  async markTerminal(
    input: TerminalAuthorizationInput,
  ): Promise<TerminalAuthorizationResult> {
    const result = await this.refreshCoordinator.markTerminal(input);
    await this.afterTerminalResult(input.key, result);
    return result;
  }

  /** Refresh can itself win a terminal CAS for invalid_grant or missing auth. */
  async afterTerminalResult(
    key: CredentialKey,
    result: TerminalAuthorizationResult | RefreshCredentialResult,
  ): Promise<void> {
    if (
      result.kind === "temporary_failure" ||
      result.kind === "refreshed" ||
      result.kind === "not_oauth"
    )
      return;
    if (result.kind === "already_current") {
      const canonical = await this.getCanonical({
        mcpServerUuid: key.mcp_server_uuid,
        userId: key.user_id,
      });
      if (canonical?.state === "AUTHORIZED") return;
    }
    await this.invalidateForCredential(key.mcp_server_uuid, key.user_id);
  }

  private async invalidateForCredential(
    mcpServerUuid: string,
    userId: string,
  ): Promise<void> {
    await this.catalogs.invalidateByServerAndUser(mcpServerUuid, userId);
    const namespaces = await this.listNamespaceUuids(mcpServerUuid, userId);
    for (const namespaceUuid of new Set(namespaces))
      this.events.emitChanged(namespaceUuid);
  }
}

export function catalogAuthorizationLifecycleFor(
  coordinator: Pick<OAuthRefreshCoordinator, "markTerminal">,
): CatalogAuthorizationLifecycle {
  return new CatalogAuthorizationLifecycle(
    coordinator,
    toolCatalogsRepository,
    toolCatalogEvents,
    getCanonicalAuthorization,
    (mcpServerUuid) =>
      namespaceMappingsRepository.findNamespacesByServerUuid(mcpServerUuid),
  );
}
