import { describe, expect, it, vi } from "vitest";

import { CredentialTransportRegistry } from "./credential-transport-registry";

describe("CredentialTransportRegistry", () => {
  it("awaits every close, isolates credentials, and tolerates throwing closers", async () => {
    const registry = new CredentialTransportRegistry();
    let finish!: () => void;
    const slow = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          finish = resolve;
        }),
    );
    const throwing = vi.fn(() => {
      throw new Error("close failed");
    });
    const other = vi.fn(async () => {});
    registry.register("a", "slow", slow);
    registry.register("a", "throwing", throwing);
    registry.register("b", "other", other);
    let settled = false;
    const invalidating = registry.invalidate("a").then(() => {
      settled = true;
    });
    await vi.waitFor(() => expect(slow).toHaveBeenCalledOnce());
    expect(settled).toBe(false);
    finish();
    await invalidating;
    await registry.invalidate("a");
    expect(slow).toHaveBeenCalledOnce();
    expect(throwing).toHaveBeenCalledOnce();
    expect(other).not.toHaveBeenCalled();
  });

  it("an obsolete unregister cannot remove a replacement or a new credential map", async () => {
    const registry = new CredentialTransportRegistry();
    const close = vi.fn(async () => {});
    const old = registry.register("a", "same-id", close);
    registry.register("a", "same-id", close);
    old();
    await registry.invalidate("a");
    expect(close).toHaveBeenCalledOnce();
    const newer = vi.fn(async () => {});
    registry.register("a", "new", newer);
    old();
    await registry.invalidate("a");
    expect(newer).toHaveBeenCalledOnce();
  });

  it("supports unregister and preserves registrations made during invalidation", async () => {
    const registry = new CredentialTransportRegistry();
    const removed = vi.fn(async () => {});
    registry.register("a", "removed", removed)();
    const replacement = vi.fn(async () => {});
    registry.register("a", "old", async () => {
      registry.register("a", "new", replacement);
    });
    await registry.invalidate("a");
    expect(removed).not.toHaveBeenCalled();
    expect(replacement).not.toHaveBeenCalled();
    await registry.invalidate("a");
    expect(replacement).toHaveBeenCalledOnce();
  });
});
