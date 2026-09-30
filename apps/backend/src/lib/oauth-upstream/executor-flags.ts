import type { McpOperationKind } from "../metamcp/operation-executor";

export type OAuthExecutorMode = "off" | "list" | "all";

export function parseOAuthExecutorMode(
  value = process.env.MCP_OAUTH_EXECUTOR_MODE,
): OAuthExecutorMode {
  return value === "off" || value === "list" || value === "all" ? value : "off";
}

export function parseOAuthRefreshSafetyWindowMs(
  value = process.env.MCP_OAUTH_REFRESH_SAFETY_WINDOW_MS,
): number {
  if (value === undefined) return 60_000;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 300_000
    ? parsed
    : 60_000;
}

const LIST_OPERATIONS = new Set<McpOperationKind>([
  "tools/list",
  "prompts/list",
  "resources/list",
  "resources/templates/list",
]);

export function executorEnabledFor(
  mode: OAuthExecutorMode,
  operation: McpOperationKind,
): boolean {
  return mode === "all" || (mode === "list" && LIST_OPERATIONS.has(operation));
}
