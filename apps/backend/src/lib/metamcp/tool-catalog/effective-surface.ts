import type { Tool } from "@modelcontextprotocol/sdk/types.js";

import { hashCompleteTools } from "./revision";

export interface ToolMapping {
  toolName: string;
  toolUuid?: string;
  status?: "ACTIVE" | "INACTIVE" | null;
  overrideName?: string | null;
  overrideTitle?: string | null;
  overrideDescription?: string | null;
  overrideAnnotations?: Record<string, unknown> | null;
}

/** A complete raw catalog plus current mappings for one permitted server. */
export interface RawCatalogSource {
  namespaceUuid: string;
  serverUuid: string;
  serverName: string;
  tools: Tool[];
  mappings: ToolMapping[];
}

export type ToolRoute =
  | {
      kind: "upstream";
      effectiveName: string;
      upstreamName: string;
      namespaceUuid: string;
      serverUuid: string;
      toolUuid?: string;
    }
  | {
      kind: "admin";
      effectiveName: string;
      namespaceUuid: string;
    };

export interface ToolCollision {
  effectiveName: string;
  sources: Array<
    | { serverUuid: string; toolUuid?: string; upstreamName: string }
    | { kind: "admin"; upstreamName: string }
  >;
}

export interface EffectiveToolSurface {
  tools: Tool[];
  routes: ReadonlyMap<string, ToolRoute>;
  collisions: ToolCollision[];
  /** Digest of visible Tool[] content only; identity belongs in cache eligibility. */
  hash: string;
}

/** Missing mappings remain active, matching the compatibility middleware. */
export function isToolMappingActive(status?: ToolMapping["status"]): boolean {
  return status !== "INACTIVE";
}

/** Shared read-time override semantics for catalogs and legacy middleware. */
export function applyToolOverride(
  tool: Tool,
  serverPrefix: string,
  override?: Omit<ToolMapping, "toolName" | "toolUuid" | "status"> | null,
): Tool {
  const name =
    override?.overrideName && override.overrideName.trim() !== ""
      ? `${serverPrefix}__${override.overrideName}`
      : tool.name;
  if (!override) return name === tool.name ? tool : { ...tool, name };

  let annotations = tool.annotations
    ? ({ ...tool.annotations } as Record<string, unknown>)
    : undefined;
  if (annotations && "title" in annotations) {
    delete annotations.title;
    if (Object.keys(annotations).length === 0) annotations = undefined;
  }
  if (
    override.overrideAnnotations &&
    Object.keys(override.overrideAnnotations).length
  ) {
    annotations = { ...annotations, ...override.overrideAnnotations };
  }

  return {
    ...tool,
    name,
    title:
      override.overrideTitle === undefined
        ? tool.title
        : override.overrideTitle === null
          ? undefined
          : override.overrideTitle,
    description:
      override.overrideDescription === null ||
      override.overrideDescription === undefined
        ? tool.description
        : override.overrideDescription,
    annotations: annotations as Tool["annotations"],
  };
}

type Candidate = {
  tool: Tool;
  route: ToolRoute;
  source: ToolCollision["sources"][number];
};

const compare = (left: string, right: string): number =>
  left < right ? -1 : left > right ? 1 : 0;

export function toolServerPrefix(serverName: string): string {
  return serverName.replace(/[^a-zA-Z0-9_-]/g, "");
}

function sourceKey(source: Candidate["source"]): [string, string, string] {
  return "serverUuid" in source
    ? [source.serverUuid, source.toolUuid ?? "", source.upstreamName]
    : ["", "", source.upstreamName];
}

function compareSources(
  left: Candidate["source"],
  right: Candidate["source"],
): number {
  const a = sourceKey(left);
  const b = sourceKey(right);
  return compare(a[0], b[0]) || compare(a[1], b[1]) || compare(a[2], b[2]);
}

/** Admin tools participate in the same collision resolution as upstream tools. */
export function resolveEffectiveToolSurface(
  sources: RawCatalogSource[],
  adminTools: Tool[] = [],
  adminNamespaceUuid: string = sources[0]?.namespaceUuid ?? "",
): EffectiveToolSurface {
  const groups = new Map<string, Candidate[]>();
  const add = (candidate: Candidate): void => {
    const group = groups.get(candidate.tool.name) ?? [];
    group.push(candidate);
    groups.set(candidate.tool.name, group);
  };

  for (const source of sources) {
    // Match the proxy's sanitizeName without importing its database-backed utils.
    const prefix = toolServerPrefix(source.serverName);
    const mappings = new Map(
      source.mappings.map((mapping) => [mapping.toolName, mapping]),
    );
    for (const upstreamTool of source.tools) {
      const mapping = mappings.get(upstreamTool.name);
      if (!isToolMappingActive(mapping?.status)) continue;
      const tool = applyToolOverride(
        { ...upstreamTool, name: `${prefix}__${upstreamTool.name}` },
        prefix,
        mapping,
      );
      add({
        tool,
        route: {
          kind: "upstream",
          effectiveName: tool.name,
          upstreamName: upstreamTool.name,
          namespaceUuid: source.namespaceUuid,
          serverUuid: source.serverUuid,
          toolUuid: mapping?.toolUuid,
        },
        source: {
          serverUuid: source.serverUuid,
          toolUuid: mapping?.toolUuid,
          upstreamName: upstreamTool.name,
        },
      });
    }
  }

  for (const tool of adminTools) {
    add({
      tool,
      route: {
        kind: "admin",
        effectiveName: tool.name,
        namespaceUuid: adminNamespaceUuid,
      },
      source: { kind: "admin", upstreamName: tool.name },
    });
  }

  const tools: Tool[] = [];
  const routes = new Map<string, ToolRoute>();
  const collisions: ToolCollision[] = [];
  for (const [effectiveName, group] of [...groups].sort(([a], [b]) =>
    compare(a, b),
  )) {
    if (group.length > 1) {
      collisions.push({
        effectiveName,
        sources: group.map(({ source }) => source).sort(compareSources),
      });
      continue;
    }
    tools.push(group[0].tool);
    routes.set(effectiveName, group[0].route);
  }
  return { tools, routes, collisions, hash: hashCompleteTools(tools) };
}
