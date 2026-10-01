import { createHash } from "node:crypto";

import type { Tool } from "@modelcontextprotocol/sdk/types.js";

/** Sort object keys recursively while leaving array order untouched. */
function stableJson(value: unknown): string {
  return JSON.stringify(value, (_key, current: unknown) => {
    if (
      current !== null &&
      typeof current === "object" &&
      !Array.isArray(current)
    ) {
      return Object.fromEntries(
        Object.entries(current).sort(([left], [right]) =>
          left < right ? -1 : left > right ? 1 : 0,
        ),
      );
    }
    return current;
  });
}

function sha256(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function computeServerConfigRevision(input: {
  serverRevision: number;
  mappingRevision: number;
  type: string;
  name: string;
  url: string | null;
  command: string | null;
  args: string[];
  forwardHeaders: Record<string, string>;
}): string {
  return sha256(
    stableJson({
      serverRevision: input.serverRevision,
      mappingRevision: input.mappingRevision,
      type: input.type,
      name: input.name,
      url: input.url,
      command: input.command,
      args: input.args,
      forwardedHeaderNames: Object.keys(input.forwardHeaders).sort(),
    }),
  );
}

export function hashCompleteTools(tools: Tool[]): string {
  return sha256(
    stableJson(
      [...tools].sort((left, right) =>
        left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
      ),
    ),
  );
}
