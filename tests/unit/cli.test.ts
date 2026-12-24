// The real CLI binary (via tsx): exit codes, trusted-baseline rules, and commands that need a person at a terminal.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, readdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { makeBaseline } from "../../src/core/baseline.js";
import { runAssessment } from "../../src/app/index.js";
import { CONFIG, makeProject, SCHEMA, tempDir, useTrustHome } from "../helpers/project.js";

const ROOT = resolve(import.meta.dirname, "../..");
const MAIN = resolve(ROOT, "src/cli/main.ts");

function cli(args: string[], env: Record<string, string> = {}): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((done) => {
    // stdin is not a TTY here, as for any script or AI agent.
    const child = execFile(process.execPath, ["--import", "tsx", MAIN, ...args], { cwd: ROOT, env: { ...process.env, ...env }, maxBuffer: 50 * 1024 * 1024 }, (err, stdout, stderr) => {
      done({ code: err ? (typeof err.code === "number" ? err.code : 99) : 0, stdout, stderr });
    });
    child.stdin?.end();
  });
}

const PW = "CREATE TABLE U (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4 COMMENT='x';";

test("check: exit 0 complete, 2 incomplete; json on stdout, notes on stderr", async () => {
  const home = await useTrustHome();
  const ok = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const r = await cli(["check", "--project", ok, "--format", "json"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(r.code, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).complete, true);
  const bad = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": "CREATE TABLE ((( ;" });
  assert.equal((await cli(["check", "--project", bad], { GOVERNANCE_MCP_HOME: home })).code, 2);
});

test("config error exits 2 with a readable message", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": "version: 1\nproject: x\nsources: []\nbogus: 1\n" });
  const r = await cli(["check", "--project", p], { GOVERNANCE_MCP_HOME: home });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /not valid/);
});

test("gate: mandatory failure exits 1 even with a baseline and --fail-on info relaxed flags", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": PW });
  const a = (await runAssessment({ project: p, allowedRoots: [p] })).assessment;
  const bdir = await tempDir();
  const bfile = join(bdir, "baseline.json");
  await writeFile(bfile, JSON.stringify(makeBaseline(a, new Date())), { mode: 0o600 });
  const r = await cli(["gate", "--project", p, "--baseline", bfile, "--allow-incomplete", "--format", "json"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.ok(JSON.parse(r.stdout).mandatoryFailures.includes("SEC-001|u.password"));
});

test("gate: a baseline inside the project is not used and exits 2", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const a = (await runAssessment({ project: p, allowedRoots: [p] })).assessment;
  await writeFile(join(p, "baseline.json"), JSON.stringify(makeBaseline(a, new Date())));
  const r = await cli(["gate", "--project", p, "--baseline", join(p, "baseline.json"), "--format", "json"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(r.code, 2);
  assert.match(JSON.parse(r.stdout).reasons.join(), /inside the assessed project/);
});

test("gate: an edited baseline is detected", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const a = (await runAssessment({ project: p, allowedRoots: [p] })).assessment;
  const b = makeBaseline(a, new Date());
  b.accepted.push("SEC-001|u.password");
  const bfile = join(await tempDir(), "b.json");
  await writeFile(bfile, JSON.stringify(b), { mode: 0o600 });
  const r = await cli(["gate", "--project", p, "--baseline", bfile, "--format", "json"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(r.code, 2);
  assert.match(JSON.parse(r.stdout).reasons.join(), /edited/);
});

test("terminal-only commands refuse without a TTY and write nothing", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG("exceptions:\n  - { id: EX-1, rule: DQ-003, target: P.fee, reason: Legacy column to remove }\n"), "db/1.sql": SCHEMA });
  const bfile = join(await tempDir(), "b.json");
  for (const args of [
    ["authorize", "--profile", "x", "--check", "connect", "--project", p],
    ["authorize", "--profile", "x", "--check", "retention-counts", "--project", p],
    ["approve-exception", "EX-1", "--project", p],
    ["gate", "--project", p, "--baseline", bfile, "--update-baseline"],
  ]) {
    const r = await cli(args, { GOVERNANCE_MCP_HOME: home });
    assert.notEqual(r.code, 0, args.join(" "));
    assert.match(r.stderr, /interactive terminal/, args.join(" "));
  }
  assert.deepEqual(await readdir(home), []);
});

test("--update-baseline refuses a target inside the project before asking anything", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const r = await cli(["gate", "--project", p, "--baseline", join(p, "ci", "baseline.json"), "--update-baseline"], { GOVERNANCE_MCP_HOME: home });
  assert.notEqual(r.code, 0);
  assert.match(r.stderr, /inside the project/);
  assert.deepEqual((await readdir(p)).sort(), ["db", "governance.yaml"]);
});

test("approve-exception refuses a mandatory rule before asking anything", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG("exceptions:\n  - { id: EX-2, rule: SEC-001, target: U.password, reason: Please let this one through }\n"), "db/1.sql": PW });
  const r = await cli(["approve-exception", "EX-2", "--project", p], { GOVERNANCE_MCP_HOME: home });
  assert.equal(r.code, 2);
  assert.match(r.stderr, /mandatory/);
});

test("init prints a proposal and --write never overwrites", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": "keep me", "db/migrations/1.sql": SCHEMA });
  const r = await cli(["init", "--project", p, "--write"], { GOVERNANCE_MCP_HOME: home });
  assert.notEqual(r.code, 0);
  const { readFile } = await import("node:fs/promises");
  assert.equal(await readFile(join(p, "governance.yaml"), "utf8"), "keep me");
});

test("a world-writable trust home's policy is refused", async () => {
  const home = await useTrustHome("version: 1\nmandatoryRules: [GOV-002]\n");
  await chmod(join(home, "policy.yaml"), 0o646);
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const r = await cli(["check", "--project", p, "--format", "json"], { GOVERNANCE_MCP_HOME: home });
  assert.match(r.stderr, /writable/);
  assert.ok(!JSON.parse(r.stdout).results.some((x: { ruleId: string; mandatory: boolean }) => x.ruleId === "GOV-002" && x.mandatory));
});

test("snapshot then diff reports added fields; register is a DRAFT", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  assert.equal((await cli(["diff", "--project", p], { GOVERNANCE_MCP_HOME: home })).code, 2, "no snapshot yet");
  assert.equal((await cli(["snapshot", "--project", p], { GOVERNANCE_MCP_HOME: home })).code, 0);
  await writeFile(join(p, "db", "2.sql"), "ALTER TABLE Customers ADD COLUMN phone VARCHAR(30);");
  const d = await cli(["diff", "--project", p, "--format", "json"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(d.code, 0);
  assert.deepEqual(JSON.parse(d.stdout).map((c: { kind: string; field?: string }) => `${c.kind}:${c.field}`), ["field-added:phone"]);
  const reg = await cli(["register", "--project", p], { GOVERNANCE_MCP_HOME: home });
  assert.match(reg.stdout, /DRAFT/);
  const dpia = await cli(["register", "--dpia", "--project", p], { GOVERNANCE_MCP_HOME: home });
  assert.match(dpia.stdout, /DRAFT/);
});

test("check: summary format, rule and target filters, and an unknown format refused", async () => {
  const home = await useTrustHome();
  const p = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const sum = await cli(["check", "--project", p, "--format", "summary"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(sum.code, 0, sum.stderr);
  assert.match(sum.stdout, /Governance assessment \(summary\)/);
  const f = await cli(["check", "--project", p, "--format", "json", "--rule", "GOV-001", "--rule", "DQ-001", "--target", "*"], { GOVERNANCE_MCP_HOME: home });
  const j = JSON.parse(f.stdout);
  assert.ok(j.results.length > 0 && j.results.every((r: { ruleId: string }) => ["GOV-001", "DQ-001"].includes(r.ruleId)));
  assert.deepEqual(j.filter.rules, ["GOV-001", "DQ-001"]);
  const bad = await cli(["check", "--project", p, "--format", "html"], { GOVERNANCE_MCP_HOME: home });
  assert.equal(bad.code, 2);
  assert.match(bad.stderr, /--format must be/);
});
