import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CatalogDiscoveryTimeoutError,
  discoverCompleteToolCatalog,
} from "./discovery";

const tool = (name: string) => ({
  name,
  inputSchema: { type: "object" as const },
});
afterEach(() => vi.useRealTimers());

describe("complete catalog discovery", () => {
  it("collects every validated page", async () => {
    const requestPage = vi
      .fn()
      .mockResolvedValueOnce({ tools: [tool("a")], nextCursor: "two" })
      .mockResolvedValueOnce({ tools: [tool("b")] });
    await expect(
      discoverCompleteToolCatalog({
        requestPage,
        deadlineAt: Date.now() + 1000,
      }),
    ).resolves.toEqual([tool("a"), tool("b")]);
    expect(requestPage).toHaveBeenNthCalledWith(
      1,
      undefined,
      expect.any(AbortSignal),
    );
    expect(requestPage).toHaveBeenNthCalledWith(
      2,
      "two",
      expect.any(AbortSignal),
    );
  });
  it.each([
    ["malformed page", [{ tools: [{ name: 42 }] }]],
    [
      "repeated cursor",
      [
        { tools: [], nextCursor: "same" },
        { tools: [], nextCursor: "same" },
      ],
    ],
    [
      "duplicate tool",
      [{ tools: [tool("a")], nextCursor: "two" }, { tools: [tool("a")] }],
    ],
  ])("rejects %s", async (_name, pages) => {
    const requestPage = vi.fn();
    for (const page of pages) requestPage.mockResolvedValueOnce(page);
    await expect(
      discoverCompleteToolCatalog({
        requestPage,
        deadlineAt: Date.now() + 1000,
      }),
    ).rejects.toThrow();
  });
  it("rejects later page failure without partial tools", async () => {
    const requestPage = vi
      .fn()
      .mockResolvedValueOnce({ tools: [tool("a")], nextCursor: "two" })
      .mockRejectedValueOnce(new Error("failed"));
    await expect(
      discoverCompleteToolCatalog({
        requestPage,
        deadlineAt: Date.now() + 1000,
      }),
    ).rejects.toThrow("failed");
  });
  it("accepts an empty catalog", async () => {
    await expect(
      discoverCompleteToolCatalog({
        requestPage: vi.fn().mockResolvedValue({ tools: [] }),
        deadlineAt: Date.now() + 1000,
      }),
    ).resolves.toEqual([]);
  });
  it.each(["timeout", "abort"])(
    "bounds never-settling requests on %s",
    async (reason) => {
      vi.useFakeTimers();
      const controller = new AbortController();
      let signal: AbortSignal | undefined;
      const pending = discoverCompleteToolCatalog({
        requestPage: (_cursor, received) => {
          signal = received;
          return new Promise(() => {});
        },
        deadlineAt: Date.now() + 1000,
        signal: controller.signal,
      });
      const rejection = expect(pending).rejects.toBeInstanceOf(
        CatalogDiscoveryTimeoutError,
      );
      if (reason === "abort") controller.abort();
      else await vi.advanceTimersByTimeAsync(1001);
      await rejection;
      expect(signal?.aborted).toBe(true);
    },
  );
});
