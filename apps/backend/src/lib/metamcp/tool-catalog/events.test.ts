import { describe, expect, it, vi } from "vitest";

import { subscribeToToolListChanges, ToolCatalogEvents } from "./events";

const flush = async () => {
  await new Promise((resolve) => setTimeout(resolve, 0));
};

function harness(enabled = true) {
  const events = new ToolCatalogEvents();
  const listToolsNoRefresh = vi.fn<() => Promise<{ hash: string }>>();
  const sendToolListChanged = vi.fn(async () => undefined);
  const subscription = enabled
    ? subscribeToToolListChanges({
        events,
        namespaceUuid: "namespace-a",
        listToolsNoRefresh,
        sendToolListChanged,
      })
    : undefined;
  return { events, listToolsNoRefresh, sendToolListChanged, subscription };
}

describe("tool catalog change notifications", () => {
  it("coalesces concurrent events and notifies once for changed content", async () => {
    const f = harness();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh.mockResolvedValue({ hash: "hash-b" });
    f.events.emitChanged("namespace-a");
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.listToolsNoRefresh).toHaveBeenCalledOnce();
    expect(f.sendToolListChanged).toHaveBeenCalledOnce();
    expect(f.subscription?.currentHash()).toBe("hash-b");
  });

  it("ignores unchanged content, disabled notifications, and events before first list", async () => {
    const f = harness();
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.listToolsNoRefresh).not.toHaveBeenCalled();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh.mockResolvedValue({ hash: "hash-a" });
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.sendToolListChanged).not.toHaveBeenCalled();
    const disabled = harness(false);
    disabled.events.emitChanged("namespace-a");
    await flush();
    expect(disabled.listToolsNoRefresh).not.toHaveBeenCalled();
  });

  it("retains the previous hash after failed recomputation or send", async () => {
    const f = harness();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh.mockRejectedValueOnce(
      new Error("database unavailable"),
    );
    f.listToolsNoRefresh.mockResolvedValue({ hash: "hash-b" });
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.subscription?.currentHash()).toBe("hash-a");
    f.sendToolListChanged.mockRejectedValueOnce(new Error("transport closed"));
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.subscription?.currentHash()).toBe("hash-a");
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.subscription?.currentHash()).toBe("hash-b");
  });

  it("stops after cleanup", async () => {
    const f = harness();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh.mockResolvedValue({ hash: "hash-b" });
    f.subscription?.unsubscribe();
    f.events.emitChanged("namespace-a");
    await flush();
    expect(f.listToolsNoRefresh).not.toHaveBeenCalled();
  });
});
