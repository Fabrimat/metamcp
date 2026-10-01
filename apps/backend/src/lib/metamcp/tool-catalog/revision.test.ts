import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";

import { computeServerConfigRevision, hashCompleteTools } from "./revision";

const server = {
  serverRevision: 1,
  mappingRevision: 2,
  type: "STREAMABLE_HTTP",
  name: "example",
  url: "https://example.test/mcp",
  command: null,
  args: [],
  forwardHeaders: { Authorization: "secret-a", "X-User": "alice" },
};

describe("computeServerConfigRevision", () => {
  it("does not incorporate forwarded header values or object insertion order", () => {
    expect(computeServerConfigRevision(server)).toBe(
      computeServerConfigRevision({
        ...server,
        forwardHeaders: { "X-User": "bob", Authorization: "secret-b" },
      }),
    );
  });

  it("changes when a nonsecret effective setting or header name changes", () => {
    const original = computeServerConfigRevision(server);
    expect(
      computeServerConfigRevision({ ...server, mappingRevision: 3 }),
    ).not.toBe(original);
    expect(
      computeServerConfigRevision({
        ...server,
        forwardHeaders: { Authorization: "secret-a" },
      }),
    ).not.toBe(original);
    expect(original).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe("hashCompleteTools", () => {
  const one = {
    name: "one",
    description: "first",
    inputSchema: { type: "object" },
  } as Tool;
  const two = {
    name: "two",
    description: "second",
    inputSchema: { type: "object" },
  } as Tool;

  it("is independent of top-level tool ordering", () => {
    expect(hashCompleteTools([one, two])).toBe(hashCompleteTools([two, one]));
  });

  it("includes descriptions, schemas, annotations, and nested array ordering", () => {
    const baseline = hashCompleteTools([one]);
    expect(hashCompleteTools([{ ...one, description: "changed" }])).not.toBe(
      baseline,
    );
    expect(
      hashCompleteTools([{ ...one, annotations: { readOnlyHint: true } }]),
    ).not.toBe(baseline);
    expect(
      hashCompleteTools([
        { ...one, inputSchema: { type: "object", required: ["b", "a"] } },
      ]),
    ).not.toBe(
      hashCompleteTools([
        { ...one, inputSchema: { type: "object", required: ["a", "b"] } },
      ]),
    );
  });

  it("normalizes nested object key order", () => {
    expect(
      hashCompleteTools([
        { ...one, inputSchema: { type: "object", title: "x" } },
      ]),
    ).toBe(
      hashCompleteTools([
        { ...one, inputSchema: { title: "x", type: "object" } },
      ]),
    );
  });
});
