import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { parse } from "yaml";
import { projectSchema } from "../../src/config/project.js";
import { policySchema } from "../../src/config/policy.js";

const ROOT = resolve(import.meta.dirname, "../..");

test("examples/governance.example.yaml is a valid project config", async () => {
  const r = projectSchema.safeParse(parse(await readFile(resolve(ROOT, "examples/governance.example.yaml"), "utf8")));
  assert.ok(r.success, JSON.stringify(!r.success && r.error.issues));
});

test("examples/policy.example.yaml is a valid policy, with HTTP off", async () => {
  const r = policySchema.safeParse(parse(await readFile(resolve(ROOT, "examples/policy.example.yaml"), "utf8")));
  assert.ok(r.success, JSON.stringify(!r.success && r.error.issues));
  assert.equal(r.data.http.enabled, false);
});

test("the test fixture config is valid", async () => {
  const r = projectSchema.safeParse(parse(await readFile(resolve(ROOT, "tests/fixtures/example-payments/governance.yaml"), "utf8")));
  assert.ok(r.success);
});
