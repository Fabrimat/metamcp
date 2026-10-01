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
  let closed = false;
  const onChanged = async () => {
    if (closed || pending || previousHash === undefined) return;
    pending = true;
    try {
      const next = await input.listToolsNoRefresh();
      if (closed || next.hash === previousHash) return;
      await input.sendToolListChanged();
      if (!closed) previousHash = next.hash;
    } catch {
      // A later event retries against the last list actually returned or notified.
    } finally {
      pending = false;
    }
  };
  const unsubscribe = input.events.subscribe(input.namespaceUuid, onChanged);
  return {
    recordReturnedHash(hash: string): void {
      if (!closed) previousHash = hash;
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
