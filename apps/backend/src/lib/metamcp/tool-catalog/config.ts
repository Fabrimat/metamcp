export interface ToolCatalogConfig {
  writesEnabled: boolean;
  readsEnabled: boolean;
  directRoutingEnabled: boolean;
  listChangedEnabled: boolean;
  freshMs: number;
  hardHorizonMs: number;
  discoveryTimeoutMs: number;
}

function duration(value: string | undefined, fallback: number): number {
  if (value === undefined || !/^[1-9]\d*$/.test(value)) return fallback;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : fallback;
}

/** Resolve flags for one namespace, including their rollout dependencies. */
export function resolveToolCatalogConfig(
  env: NodeJS.ProcessEnv,
  namespaceUuid: string,
): ToolCatalogConfig {
  const allowlist = (env.MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  const allowed = allowlist.length === 0 || allowlist.includes(namespaceUuid);
  const writesEnabled =
    allowed && env.MCP_TOOL_CATALOG_WRITES_ENABLED === "true";
  const readsEnabled =
    writesEnabled && env.MCP_TOOL_CATALOG_READS_ENABLED === "true";

  return {
    writesEnabled,
    readsEnabled,
    directRoutingEnabled:
      readsEnabled && env.MCP_DIRECT_TOOL_ROUTING_ENABLED === "true",
    listChangedEnabled:
      readsEnabled && env.MCP_TOOL_LIST_CHANGED_ENABLED === "true",
    freshMs: duration(env.MCP_TOOL_CATALOG_FRESH_MS, 300_000),
    hardHorizonMs: duration(env.MCP_TOOL_CATALOG_HARD_HORIZON_MS, 86_400_000),
    discoveryTimeoutMs: duration(
      env.MCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS,
      15_000,
    ),
  };
}
