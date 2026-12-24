// A project too large for one tool answer: assess sends the grouped summary instead of cutting the report off.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { makeProject, tempDir } from "../helpers/project.js";

const ROOT = resolve(import.meta.dirname, "../..");
const MAIN = resolve(ROOT, "src/cli/main.ts");

let client: Client;
let project: string;

before(async () => {
  const sql = Array.from({ length: 500 }, (_, i) => `CREATE TABLE Clients${i} (id INT NOT NULL, email VARCHAR(320), mobile VARCHAR(20), notes TEXT, amount FLOAT, PRIMARY KEY (id));`).join("\n");
  project = await makeProject({ "governance.yaml": "version: 1\nproject: Large Example\nsources:\n  - id: design\n    type: mysql-ddl\n    paths: [db]\n", "db/schema.sql": sql });
  const home = await tempDir("gov-home-");
  client = new Client({ name: "governance-mcp-tests", version: "0.0.0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ["--import", "tsx", MAIN, "serve", "--allow-root", project], cwd: ROOT, env: { ...(process.env as Record<string, string>), GOVERNANCE_MCP_HOME: home }, stderr: "pipe" }));
});
after(async () => { await client?.close(); });

const call = async (args: Record<string, unknown>) => {
  const r = await client.callTool({ name: "assess", arguments: { project, ...args } }) as { isError?: boolean; content: { text: string }[] };
  assert.ok(!r.isError, r.content.map((c) => c.text).join("\n"));
  return r.content.map((c) => c.text).join("\n");
};

test("the default answer is the summary, and it fits", async () => {
  const t = await call({});
  assert.match(t, /Governance assessment \(summary\)/);
  assert.ok(t.length < 200_000);
});

test("JSON that won't fit falls back to the summary with advice; markdown lists the first findings and says how to see more", async () => {
  for (const format of ["json", "sarif"]) {
    const t = await call({ format });
    assert.match(t, /larger than 200000 characters, so here is the grouped summary/, format);
    assert.match(t, /`rules` and\/or `target`/, format);
  }
  const md = await call({ format: "markdown" });
  assert.ok(md.length < 200_000 && !md.includes("truncated"));
  assert.match(md, /more\. Narrow the report with the rules or target filter/);
});

test("rules and target filters give the full detail for part of the project", async () => {
  const t = await call({ format: "markdown", rules: ["DQ-003"], target: "Clients1*" });
  assert.match(t, /Filtered: \d+ of \d+ results · rules DQ-003/);
  assert.match(t, /### .*DQ-003/);
  assert.ok(!/GOV-005/.test(t.split("## Findings")[1] ?? ""));
  const j = JSON.parse(await call({ format: "json", target: "Clients7.email" }).then((x) => x.split("\n\nNotes:")[0]!));
  assert.ok(j.results.length > 0 && j.results.every((r: { target: string }) => r.target === "Clients7.email"));
});

test("an invalid rule id is rejected by the schema", async () => {
  const r = await client.callTool({ name: "assess", arguments: { project, rules: ["DROP TABLE"] } }) as { isError?: boolean };
  assert.ok(r.isError);
});
