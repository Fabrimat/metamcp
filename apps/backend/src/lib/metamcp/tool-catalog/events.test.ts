import { describe, expect, it, vi } from "vitest";

import { subscribeToToolListChanges, ToolCatalogEvents } from "./events";

const flush = async () => {
  await new Promise((resolve) => setTimeout(resolve, 0));
};

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function harness(enabled = true) {
  const events = new ToolCatalogEvents();
  const listToolsNoRefresh = vi.fn<() => Promise<{ hash: string }>>();
  const sendToolListChanged = vi.fn<() => Promise<void>>(async () => undefined);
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

  it("rechecks the latest content when a change arrives during recomputation", async () => {
    const f = harness();
    const first = deferred<{ hash: string }>();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh
      .mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce({ hash: "hash-c" });
    f.events.emitChanged("namespace-a");
    await vi.waitFor(() => expect(f.listToolsNoRefresh).toHaveBeenCalledOnce());
    f.events.emitChanged("namespace-a");
    first.resolve({ hash: "hash-b" });
    await vi.waitFor(() =>
      expect(f.listToolsNoRefresh).toHaveBeenCalledTimes(2),
    );
    await flush();
    expect(f.sendToolListChanged).toHaveBeenCalledOnce();
    expect(f.subscription?.currentHash()).toBe("hash-c");
  });

  it("does not overwrite a newer returned list with an older recomputation", async () => {
    const f = harness();
    const first = deferred<{ hash: string }>();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh
      .mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce({ hash: "hash-new" });
    f.events.emitChanged("namespace-a");
    await vi.waitFor(() => expect(f.listToolsNoRefresh).toHaveBeenCalledOnce());
    f.subscription?.recordReturnedHash("hash-new");
    first.resolve({ hash: "hash-old" });
    await vi.waitFor(() =>
      expect(f.listToolsNoRefresh).toHaveBeenCalledTimes(2),
    );
    await flush();
    expect(f.sendToolListChanged).not.toHaveBeenCalled();
    expect(f.subscription?.currentHash()).toBe("hash-new");
  });

  it("rechecks events arriving during notification delivery", async () => {
    const f = harness();
    const firstSend = deferred<void>();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh
      .mockResolvedValueOnce({ hash: "hash-b" })
      .mockResolvedValueOnce({ hash: "hash-c" });
    f.sendToolListChanged.mockReturnValueOnce(firstSend.promise);
    f.events.emitChanged("namespace-a");
    await vi.waitFor(() =>
      expect(f.sendToolListChanged).toHaveBeenCalledOnce(),
    );
    f.events.emitChanged("namespace-a");
    firstSend.resolve();
    await vi.waitFor(() =>
      expect(f.listToolsNoRefresh).toHaveBeenCalledTimes(2),
    );
    await flush();
    expect(f.sendToolListChanged).toHaveBeenCalledTimes(2);
    expect(f.subscription?.currentHash()).toBe("hash-c");
  });

  it("keeps a newer returned list when notification delivery finishes later", async () => {
    const f = harness();
    const firstSend = deferred<void>();
    f.subscription?.recordReturnedHash("hash-a");
    f.listToolsNoRefresh
      .mockResolvedValueOnce({ hash: "hash-b" })
      .mockResolvedValueOnce({ hash: "hash-new" });
    f.sendToolListChanged.mockReturnValueOnce(firstSend.promise);
    f.events.emitChanged("namespace-a");
    await vi.waitFor(() =>
      expect(f.sendToolListChanged).toHaveBeenCalledOnce(),
    );
    f.subscription?.recordReturnedHash("hash-new");
    firstSend.resolve();
    await vi.waitFor(() =>
      expect(f.listToolsNoRefresh).toHaveBeenCalledTimes(2),
    );
    await flush();
    expect(f.subscription?.currentHash()).toBe("hash-new");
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
