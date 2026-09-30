import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

async function productionTypeScriptFiles(root: string): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(root, { withFileTypes: true })) {
    if (
      entry.name === "node_modules" ||
      entry.name === "generated" ||
      entry.name === "dist"
    )
      continue;
    const path = join(root, entry.name);
    if (entry.isDirectory())
      files.push(...(await productionTypeScriptFiles(path)));
    else if (
      entry.isFile() &&
      entry.name.endsWith(".ts") &&
      !entry.name.endsWith(".test.ts") &&
      entry.name !== "operation-executor.ts"
    )
      files.push(path);
  }
  return files;
}

describe("OAuth executor production coverage", () => {
  it("contains no message-based auth recovery or direct refresh bypass", async () => {
    const files = await productionTypeScriptFiles("src");
    const source = (
      await Promise.all(files.map((file) => readFile(file, "utf8")))
    ).join("\n");

    expect(source).not.toContain("Invalid or expired OAuth access token");
    expect(source).not.toContain("tryRefreshUpstreamTokens");
    expect(source).not.toContain("isUpstreamUnauthorizedError");
    expect(source).not.toMatch(/\.client\.(request|ping)\(/);
  });

  it("contains no direct legacy pool acquisition outside the rollout fallback", async () => {
    const files = await productionTypeScriptFiles("src");
    const localSessionLookups = new Set([
      "src/routers/public-metamcp/sse.ts",
      "src/routers/public-metamcp/streamable-http.ts",
    ]);
    const violations: string[] = [];

    for (const file of files) {
      const normalized = file.replaceAll("\\", "/");
      let source = await readFile(file, "utf8");
      if (localSessionLookups.has(normalized))
        source = source.replaceAll(/sessionManager\.getSession\(/g, "");
      if (/\.getSession\(/.test(source)) violations.push(normalized);
    }

    expect(
      violations,
      `Direct getSession() bypasses found outside the SessionLifetimeManager allowlist:\n${violations.join("\n")}`,
    ).toEqual([]);
  });
});
