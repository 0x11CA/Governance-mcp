// The npm package holds built code, docs and examples only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "../..");

test("npm pack contents: no PDFs, env files, sources, tests, fixtures or SQL", async () => {
  const { stdout } = await promisify(execFile)("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: ROOT, maxBuffer: 10 * 1024 * 1024 });
  const files: string[] = JSON.parse(stdout)[0].files.map((f: { path: string }) => f.path);
  assert.ok(files.includes("package.json"));
  for (const f of files) {
    assert.ok(/^(dist\/.*\.js|docs\/.*\.md|examples\/.*|README\.md|package\.json|LICENSE|NOTICE)$/.test(f), `unexpected file in package: ${f}`);
    assert.ok(!/\.(pdf|env|sql|ts|tgz|log)$/i.test(f) && !/(^|\/)\.env/.test(f), `forbidden file: ${f}`);
    assert.ok(!f.startsWith("tests/") && !f.startsWith("src/"), f);
  }
});
