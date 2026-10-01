import { describe, expect, it } from "vitest";

import { resolveToolCatalogConfig } from "./config";

const namespace = "11111111-1111-1111-1111-111111111111";

describe("resolveToolCatalogConfig", () => {
  it("defaults every behavioral flag off and uses documented durations", () => {
    expect(resolveToolCatalogConfig({}, namespace)).toEqual({
      writesEnabled: false,
      readsEnabled: false,
      directRoutingEnabled: false,
      listChangedEnabled: false,
      freshMs: 300_000,
      hardHorizonMs: 86_400_000,
      discoveryTimeoutMs: 15_000,
    });
  });

  it("enables reads and dependent behaviors only when writes are enabled", () => {
    const env = {
      MCP_TOOL_CATALOG_READS_ENABLED: "true",
      MCP_DIRECT_TOOL_ROUTING_ENABLED: "true",
      MCP_TOOL_LIST_CHANGED_ENABLED: "true",
    };
    expect(resolveToolCatalogConfig(env, namespace)).toMatchObject({
      writesEnabled: false,
      readsEnabled: false,
      directRoutingEnabled: false,
      listChangedEnabled: false,
    });
    expect(
      resolveToolCatalogConfig(
        { ...env, MCP_TOOL_CATALOG_WRITES_ENABLED: "true" },
        namespace,
      ),
    ).toMatchObject({
      writesEnabled: true,
      readsEnabled: true,
      directRoutingEnabled: true,
      listChangedEnabled: true,
    });
  });

  it("permits writes-only shadow mode", () => {
    expect(
      resolveToolCatalogConfig(
        { MCP_TOOL_CATALOG_WRITES_ENABLED: "true" },
        namespace,
      ),
    ).toMatchObject({ writesEnabled: true, readsEnabled: false });
  });

  it("requires exact namespace allowlist membership and exact true values", () => {
    const env = {
      MCP_TOOL_CATALOG_WRITES_ENABLED: "true",
      MCP_TOOL_CATALOG_READS_ENABLED: "TRUE",
      MCP_TOOL_CATALOG_NAMESPACE_ALLOWLIST: ` ${namespace} ,another`,
    };
    expect(resolveToolCatalogConfig(env, namespace)).toMatchObject({
      writesEnabled: true,
      readsEnabled: false,
    });
    expect(
      resolveToolCatalogConfig(
        { ...env, MCP_TOOL_CATALOG_READS_ENABLED: "true" },
        `${namespace}-suffix`,
      ),
    ).toMatchObject({ writesEnabled: false, readsEnabled: false });
  });

  it("rejects malformed or nonpositive durations without affecting valid values", () => {
    expect(
      resolveToolCatalogConfig(
        {
          MCP_TOOL_CATALOG_FRESH_MS: "not-a-number",
          MCP_TOOL_CATALOG_HARD_HORIZON_MS: "-1",
          MCP_TOOL_CATALOG_DISCOVERY_TIMEOUT_MS: "2500",
        },
        namespace,
      ),
    ).toMatchObject({
      freshMs: 300_000,
      hardHorizonMs: 86_400_000,
      discoveryTimeoutMs: 2_500,
    });
  });
});
