/** Local catalog change signals. A deployment with multiple instances needs a shared bus. */
export class ToolCatalogEvents {
  private readonly listeners = new Map<
    string,
    Set<() => Promise<void> | void>
  >();

  emitChanged(namespaceUuid: string): void {
    for (const listener of this.listeners.get(namespaceUuid) ?? []) {
      void Promise.resolve()
        .then(listener)
        .catch(() => undefined);
    }
  }

  subscribe(
    namespaceUuid: string,
    listener: () => Promise<void> | void,
  ): () => void {
    const listeners = this.listeners.get(namespaceUuid) ?? new Set();
    listeners.add(listener);
    this.listeners.set(namespaceUuid, listeners);
    return () => {
      listeners.delete(listener);
      if (listeners.size === 0) this.listeners.delete(namespaceUuid);
    };
  }
}

export const toolCatalogEvents = new ToolCatalogEvents();

/** One adapter per MCP connection; comparisons use only the last returned list. */
export function subscribeToToolListChanges(input: {
  events: ToolCatalogEvents;
  namespaceUuid: string;
  listToolsNoRefresh(): Promise<{ hash: string }>;
  sendToolListChanged(): Promise<void>;
}) {
  let previousHash: string | undefined;
  let pending = false;
  let dirty = false;
  let returnedListVersion = 0;
  let closed = false;
  const onChanged = async () => {
    if (closed || previousHash === undefined) return;
    dirty = true;
    if (pending) return;
    pending = true;
    try {
      // Let same-turn signals join this drain before taking the first snapshot.
      await Promise.resolve();
      while (dirty && !closed) {
        dirty = false;
        const version = returnedListVersion;
        try {
          const next = await input.listToolsNoRefresh();
          if (closed) break;
          if (dirty || version !== returnedListVersion) {
            dirty = true;
            continue;
          }
          if (next.hash === previousHash) continue;
          await input.sendToolListChanged();
          if (closed) break;
          if (version === returnedListVersion) previousHash = next.hash;
          else dirty = true;
        } catch {
          // Preserve the last hash. Retry only if a newer event arrived.
        }
      }
    } finally {
      pending = false;
    }
  };
  const unsubscribe = input.events.subscribe(input.namespaceUuid, onChanged);
  return {
    recordReturnedHash(hash: string): void {
      if (closed) return;
      previousHash = hash;
      returnedListVersion++;
      if (pending) dirty = true;
    },
    currentHash(): string | undefined {
      return previousHash;
    },
    unsubscribe(): void {
      closed = true;
      unsubscribe();
    },
  };
}
