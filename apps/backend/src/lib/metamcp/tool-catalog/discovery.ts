import {
  ListToolsResultSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";

export class CatalogDiscoveryTimeoutError extends Error {
  constructor() {
    super("Tool catalog discovery deadline exceeded or aborted");
    this.name = "CatalogDiscoveryTimeoutError";
  }
}

/** One invocation is one credential attempt: no partial result escapes. */
export async function discoverCompleteToolCatalog(input: {
  requestPage(
    cursor: string | undefined,
    signal: AbortSignal,
  ): Promise<unknown>;
  deadlineAt: number;
  signal?: AbortSignal;
}): Promise<Tool[]> {
  const cursors = new Set<string>();
  const names = new Set<string>();
  const tools: Tool[] = [];
  let cursor: string | undefined;
  do {
    if (cursor !== undefined) {
      if (cursors.has(cursor)) throw new Error("Repeated tools/list cursor");
      cursors.add(cursor);
    }
    const page = ListToolsResultSchema.parse(
      await withDeadline(
        (signal) => input.requestPage(cursor, signal),
        input.deadlineAt,
        input.signal,
      ),
    );
    for (const tool of page.tools) {
      if (names.has(tool.name))
        throw new Error("Duplicate tools/list tool name");
      names.add(tool.name);
      tools.push(tool);
    }
    cursor = page.nextCursor;
  } while (cursor !== undefined);
  return tools;
}

async function withDeadline<T>(
  start: (signal: AbortSignal) => Promise<T>,
  deadlineAt: number,
  parent?: AbortSignal,
): Promise<T> {
  const remaining = deadlineAt - Date.now();
  if (remaining <= 0 || parent?.aborted)
    throw new CatalogDiscoveryTimeoutError();
  const controller = new AbortController();
  const abort = () => controller.abort();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    controller.signal.addEventListener(
      "abort",
      () => reject(new CatalogDiscoveryTimeoutError()),
      { once: true },
    );
  });
  parent?.addEventListener("abort", abort, { once: true });
  try {
    timer = setTimeout(abort, remaining);
    return await Promise.race([start(controller.signal), aborted]);
  } finally {
    clearTimeout(timer);
    parent?.removeEventListener("abort", abort);
    controller.abort();
  }
}
