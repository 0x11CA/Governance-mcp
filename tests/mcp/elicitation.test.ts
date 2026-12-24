// MCP elicitation: live checks are authorised by the PERSON through the client, never by the AI.
// The live host here is unreachable on purpose: what matters is whether the server gets past authorisation.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { chmod, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { CONFIG, makeProject, SCHEMA, tempDir } from "../helpers/project.js";

const ROOT = resolve(import.meta.dirname, "../..");
const MAIN = resolve(ROOT, "src/cli/main.ts");
let project = "";
let home = "";

before(async () => {
  project = await makeProject({
    "governance.yaml": CONFIG("  - id: staging\n    type: mysql-live\n    profile: unreachable\n"),
    "db/1.sql": SCHEMA,
  });
  home = await tempDir("gov-home-");
  await chmod(home, 0o700);
  await writeFile(join(home, "policy.yaml"), `version: 1
profiles:
  unreachable:
    engine: mysql
    host: 127.0.0.1
    port: 9
    database: app
    hostAllowlist: ["127.0.0.1:9"]
    user: gov_reader
    passwordEnv: GOV_ELICIT_TEST_PW
    allowedProjects: ["${project}"]
    permissions: { liveMetadata: true, retentionCounts: true }
`, { mode: 0o600 });
});

const asked: string[] = [];

async function clientWith(answer: "accept" | "decline" | "cancel" | null): Promise<Client> {
  const c = new Client({ name: "elicit-test", version: "0" }, { capabilities: answer === null ? {} : { elicitation: {} } });
  if (answer !== null) {
    c.setRequestHandler(ElicitRequestSchema, async (req) => {
      asked.push(req.params.message);
      return answer === "accept" ? { action: "accept", content: { approve: true } } : { action: answer };
    });
  }
  await c.connect(new StdioClientTransport({ command: process.execPath, args: ["--import", "tsx", MAIN, "serve", "--allow-root", project], cwd: ROOT, env: { ...(process.env as Record<string, string>), GOVERNANCE_MCP_HOME: home, GOV_ELICIT_TEST_PW: "elicit-test-pw-77" }, stderr: "pipe" }));
  return c;
}

const textOf = (r: unknown) => (r as { content: { text: string }[] }).content.map((c) => c.text).join("\n");

test("accepted in the client: the server proceeds to connect (and reports the connection failure)", async () => {
  const c = await clientWith("accept");
  const before = asked.length;
  const t = textOf(await c.callTool({ name: "assess", arguments: { project, live: true, format: "json" } }));
  assert.equal(asked.length, before + 1, "the person was asked once");
  assert.match(asked.at(-1)!, /read-only/);
  assert.match(t, /Connection to source \\?"staging\\?" failed/);
  assert.doesNotMatch(t, /must authorise/);
  assert.ok(!t.includes("elicit-test-pw-77"));
  await c.close();
});

test("declined or cancelled: no connection is attempted", async () => {
  for (const a of ["decline", "cancel"] as const) {
    const c = await clientWith(a);
    const t = textOf(await c.callTool({ name: "assess", arguments: { project, live: true, format: "json" } }));
    assert.match(t, /must authorise/, a);
    assert.doesNotMatch(t, /Connection to source/, a);
    await c.close();
  }
});

test("client without elicitation: nothing is asked, the person must use `authorize` in a terminal", async () => {
  const c = await clientWith(null);
  const before = asked.length;
  const t = textOf(await c.callTool({ name: "check_retention", arguments: { project } }));
  assert.equal(asked.length, before);
  assert.match(t, /governance-mcp authorize/);
  await c.close();
});

test("retention: accepting in the client authorises connect + counts for this call only", async () => {
  const c = await clientWith("accept");
  const t = textOf(await c.callTool({ name: "check_retention", arguments: { project } }));
  assert.match(asked.at(-1)!, /COUNT rows/);
  assert.match(t, /Connection to source "staging" failed/);
  await c.close();
  const again = await clientWith(null);
  assert.match(textOf(await again.callTool({ name: "check_retention", arguments: { project } })), /must authorise/, "nothing persisted");
  await again.close();
});
