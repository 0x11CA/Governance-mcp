// src/core never imports from MCP, CLI, sources, config, network or AI-provider code.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { join, relative, resolve, dirname } from "node:path";

const ROOT = resolve(import.meta.dirname, "../..");

async function files(dir: string): Promise<string[]> {
  const out: string[] = [];
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...(await files(p)));
    else if (p.endsWith(".ts")) out.push(p);
  }
  return out;
}

const imports = (src: string) => [...src.matchAll(/(?:import|export)[^'"]*?from\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g)].map((m) => m[1] ?? m[2]!);

test("core imports only core, standards and node:crypto", async () => {
  for (const f of await files(join(ROOT, "src/core"))) {
    for (const spec of imports(await readFile(f, "utf8"))) {
      if (spec.startsWith(".")) {
        const target = relative(join(ROOT, "src"), resolve(dirname(f), spec));
        assert.ok(/^(core|standards)\//.test(target), `${relative(ROOT, f)} imports ${spec}`);
      } else {
        assert.ok(spec === "node:crypto", `${relative(ROOT, f)} imports package ${spec}`);
      }
    }
  }
});

test("MCP layer doesn't import the CLI; CLI doesn't import the MCP layer statically", async () => {
  for (const f of await files(join(ROOT, "src/mcp"))) for (const s of imports(await readFile(f, "utf8"))) assert.ok(!s.includes("/cli/"), `${f}: ${s}`);
  for (const f of await files(join(ROOT, "src/cli"))) {
    const src = await readFile(f, "utf8");
    assert.ok(!/from\s+["'][^"']*\/mcp\//.test(src), `${f} statically imports mcp`);
  }
});

test("no telemetry or outbound HTTP clients anywhere in src", async () => {
  for (const f of await files(join(ROOT, "src"))) {
    const src = await readFile(f, "utf8");
    for (const bad of ["node:http", "node:https", "fetch(", "axios", "undici", "posthog", "segment", "sentry"]) assert.ok(!src.includes(bad), `${relative(ROOT, f)} contains ${bad}`);
  }
});
