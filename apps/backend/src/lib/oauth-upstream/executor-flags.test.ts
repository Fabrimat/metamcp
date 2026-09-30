import { describe, expect, it } from "vitest";

import {
  executorEnabledFor,
  parseOAuthExecutorMode,
  parseOAuthRefreshSafetyWindowMs,
} from "./executor-flags";

describe("OAuth executor rollout flags", () => {
  it.each([
    ["list", "tools/list", true],
    ["list", "prompts/list", true],
    ["list", "resources/list", true],
    ["list", "tools/call", false],
    ["all", "proxy/notification", true],
    ["off", "tools/list", false],
  ] as const)(
    "maps mode %s and operation %s to %s",
    (mode, operation, enabled) => {
      expect(executorEnabledFor(mode, operation)).toBe(enabled);
    },
  );

  it("defaults invalid executor modes to off", () => {
    expect(parseOAuthExecutorMode(undefined)).toBe("off");
    expect(parseOAuthExecutorMode("LIST")).toBe("off");
    expect(parseOAuthExecutorMode("unexpected")).toBe("off");
  });

  it("accepts only bounded integer refresh safety windows", () => {
    expect(parseOAuthRefreshSafetyWindowMs(undefined)).toBe(60_000);
    expect(parseOAuthRefreshSafetyWindowMs("0")).toBe(0);
    expect(parseOAuthRefreshSafetyWindowMs("300000")).toBe(300_000);
    expect(parseOAuthRefreshSafetyWindowMs("1.5")).toBe(60_000);
    expect(parseOAuthRefreshSafetyWindowMs("300001")).toBe(60_000);
    expect(parseOAuthRefreshSafetyWindowMs("-1")).toBe(60_000);
  });
});
