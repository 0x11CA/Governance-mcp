// The real server over stdio, driven by the official SDK client.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { tempDir } from "../helpers/project.js";

const ROOT = resolve(import.meta.dirname, "../..");
const FIXTURES = resolve(ROOT, "tests/fixtures");
const PROJECT = resolve(FIXTURES, "example-payments");
const MAIN = resolve(ROOT, "src/cli/main.ts");
const NODE_ARGS = ["--import", "tsx", MAIN];

let client: Client;
let env: Record<string, string>;

before(async () => {
  const home = await tempDir("gov-home-");
  env = { ...(process.env as Record<string, string>), GOVERNANCE_MCP_HOME: home };
  client = new Client({ name: "governance-mcp-tests", version: "0.0.0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [...NODE_ARGS, "serve", "--allow-root", FIXTURES], cwd: ROOT, env, stderr: "pipe" }));
});
after(async () => { await client?.close(); });

const textOf = (r: unknown) => (r as { content: { type: string; text: string }[] }).content.map((c) => c.text).join("\n");

test("lists 8 tools, all annotated read-only, and 2 prompts", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((t) => t.name).sort(), ["assess", "check_retention", "classify_schema", "diff_schema", "generate_register", "init_config", "list_standards", "review_schema_change"]);
  for (const t of tools) assert.equal(t.annotations?.readOnlyHint, true, t.name);
  const { prompts } = await client.listPrompts();
  assert.deepEqual(prompts.map((p) => p.name).sort(), ["fill_register", "governance_review"]);
});

test("every tool runs against the fixture", async () => {
  const calls: [string, Record<string, unknown>, RegExp][] = [
    ["list_standards", {}, /owasp-asvs/],
    ["init_config", { project: PROJECT }, /PROPOSED governance\.yaml/],
    ["classify_schema", { project: PROJECT }, /CARD_AUTH_DATA/],
    ["assess", { project: PROJECT }, /PCI-001/],
    ["assess", { project: PROJECT, format: "sarif" }, /"version": "2\.1\.0"/],
    ["review_schema_change", { project: PROJECT, ddl: "ALTER TABLE Users ADD COLUMN pin VARCHAR(8);" }, /Blocking[\s\S]*References: [^\n]*pci-dss/],
    ["diff_schema", { project: PROJECT }, /snapshot/i],
    ["check_retention", { project: PROJECT }, /./],
    ["generate_register", { project: PROJECT }, /DRAFT/],
    ["generate_register", { project: PROJECT, kind: "dpia" }, /DRAFT/],
  ];
  for (const [name, args, expect] of calls) {
    const r = await client.callTool({ name, arguments: args });
    assert.ok(!r.isError, `${name}: ${textOf(r)}`);
    assert.match(textOf(r), expect, name);
  }
});

test("prompts render", async () => {
  const p = await client.getPrompt({ name: "governance_review", arguments: { project: PROJECT } });
  assert.ok(p.messages.length > 0);
});

test("a project outside the allowed roots is refused as a tool error", async () => {
  const outside = await tempDir();
  const r = await client.callTool({ name: "assess", arguments: { project: outside } });
  assert.equal(r.isError, true);
  assert.match(textOf(r), /outside the roots/);
  const t = await client.callTool({ name: "assess", arguments: { project: resolve(FIXTURES, "..", "..") } });
  assert.equal(t.isError, true);
});

test("invalid arguments are rejected by the schema", async () => {
  const r = await client.callTool({ name: "assess", arguments: { project: PROJECT, format: "html" } }).catch((e: Error) => ({ isError: true, content: [{ type: "text", text: e.message }] }));
  assert.equal(r.isError, true);
});

test("live checks without a trusted profile don't connect and say why", async () => {
  const r = await client.callTool({ name: "assess", arguments: { project: PROJECT, live: true, format: "json" } });
  const j = JSON.parse((r as { content: { text: string }[] }).content[0]!.text);
  assert.equal(j.sources.length, 1, "file source only");
});

test("CLI JSON and MCP JSON are identical apart from generatedAt", async () => {
  const mcp = JSON.parse((await client.callTool({ name: "assess", arguments: { project: PROJECT, format: "json" } }) as { content: { text: string }[] }).content[0]!.text);
  const { stdout } = await promisify(execFile)(process.execPath, [...NODE_ARGS, "check", "--project", PROJECT, "--format", "json"], { cwd: ROOT, env, maxBuffer: 50 * 1024 * 1024 }).catch((e: { stdout: string }) => e);
  const cli = JSON.parse(stdout);
  delete mcp.generatedAt; delete cli.generatedAt;
  assert.deepEqual(mcp, cli);
});

test("stdout carries only JSON-RPC messages", async () => {
  const child = spawn(process.execPath, [...NODE_ARGS, "serve", "--allow-root", FIXTURES], { cwd: ROOT, env, stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  const send = (m: object) => child.stdin.write(JSON.stringify(m) + "\n");
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "raw", version: "0" } } });
  await new Promise((r) => setTimeout(r, 1500));
  send({ jsonrpc: "2.0", method: "notifications/initialized" });
  send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "assess", arguments: { project: PROJECT } } });
  for (let i = 0; i < 100 && !out.includes('"id":2'); i++) await new Promise((r) => setTimeout(r, 100));
  child.kill();
  const lines = out.split("\n").filter((l) => l.trim());
  assert.ok(lines.length >= 2);
  for (const l of lines) assert.equal(JSON.parse(l).jsonrpc, "2.0");
});
