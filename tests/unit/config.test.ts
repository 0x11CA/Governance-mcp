import { test } from "node:test";
import assert from "node:assert/strict";
import { chmod, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { loadProjectConfig, ConfigError } from "../../src/config/project.js";
import { findGrant, loadPolicy, writeGrant } from "../../src/config/policy.js";
import { runAssessment, reviewChange, proposeConfig } from "../../src/app/index.js";
import { CONFIG, makeProject, SCHEMA, tempDir, useTrustHome } from "../helpers/project.js";

test("valid config loads; defaults filled", async () => {
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const { config, decisions } = await loadProjectConfig(root);
  assert.equal(config.project, "Example Payments");
  assert.deepEqual(decisions.exceptions, []);
});

for (const [why, extra] of [
  ["unknown key (typo protection)", "scope:\n  jurisdiction: [OM]\n"],
  ["credentials can't live in the project", "  - id: live\n    type: mysql-live\n    profile: p\n    password: hunter2\n"],
  ["a host can't be defined by the project", "  - id: live\n    type: mysql-live\n    host: db.example.com\n"],
  ["bad legal basis", "defaults:\n  legalBasis: because\n"],
  ["custom rule can't take a built-in id", "customRules:\n  - id: SEC-001\n    title: mine\n    severity: low\n    select: {}\n    require: { entityHasComment: true }\n    remediation: { summary: x }\n"],
  ["identifier with SQL in it", "entities:\n  \"Users; DROP TABLE x\":\n    owner: a\n"],
  ["exception without a real reason", "exceptions:\n  - id: E1\n    rule: DQ-003\n    target: P.fee\n    reason: x\n"],
] as const) {
  test(`config refused: ${why}`, async () => {
    const root = await makeProject({ "governance.yaml": CONFIG(extra), "db/1.sql": SCHEMA });
    await assert.rejects(loadProjectConfig(root), ConfigError);
  });
}

test("YAML alias bombs are refused", async () => {
  const bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n" + Array.from({ length: 60 }, (_, i) => `b${i}: &b${i} [*${i === 0 ? "a" : "b" + (i - 1)},*${i === 0 ? "a" : "b" + (i - 1)}]`).join("\n");
  const root = await makeProject({ "governance.yaml": bomb });
  await assert.rejects(loadProjectConfig(root));
});

test("an oversized config is refused", async () => {
  const root = await makeProject({ "governance.yaml": CONFIG() + "#" + "x".repeat(1024 * 1024 + 10) });
  await assert.rejects(loadProjectConfig(root));
});

test("policy inside the project is ignored and reported", async () => {
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA, "policy.yaml": "version: 1\nmandatoryRules: []\n" });
  await chmod(join(root, "policy.yaml"), 0o600);
  const p = await loadPolicy({ projectRoots: [root], policyFile: join(root, "policy.yaml") });
  assert.equal(p.files.length, 0);
  assert.match(p.problems.join(), /inside the assessed project/);
});

test("group- or world-writable policy is ignored", async () => {
  const home = await useTrustHome("version: 1\nmandatoryRules: [DQ-003]\n");
  await chmod(join(home, "policy.yaml"), 0o666);
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const p = await loadPolicy({ projectRoots: [root] });
  assert.deepEqual(p.trust.extraMandatoryRules, []);
  assert.match(p.problems.join(), /writable/);
});

test("trusted user policy: approvals and extra mandatory rules take effect", async () => {
  await useTrustHome(`version: 1
mandatoryRules: [DQ-003]
approvals:
  scope:
    - { standard: gdpr, decision: not-applicable, reason: "No EU processing at all", approvedBy: "Data Protection Officer", date: "2026-12-01" }
`);
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const r = await runAssessment({ project: root, allowedRoots: [root] });
  assert.equal(r.assessment.scope.find((s) => s.standard === "gdpr")?.source, "trusted-approval");
  assert.match(r.trustOrigin, /user policy/);
});

test("project exception approval doesn't count: the project can't approve itself", async () => {
  await useTrustHome();
  const extra = `exceptions:
  - id: EX-1
    rule: DQ-003
    target: P.fee
    reason: Legacy column, removal planned
    approvedBy: me
`;
  const root = await makeProject({ "governance.yaml": CONFIG(extra), "db/1.sql": "CREATE TABLE P (id INT NOT NULL, fee DOUBLE, PRIMARY KEY (id));" });
  await assert.rejects(runAssessment({ project: root, allowedRoots: [root] }), ConfigError, "approvedBy is not a project key");
});

test("grants: written by the CLI, found per profile/check/project, expired ones dropped", async () => {
  await useTrustHome();
  const project = await tempDir();
  const now = new Date();
  await writeGrant({ profile: "staging", check: "connect", project, createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + 60_000).toISOString(), via: "terminal" });
  assert.ok(await findGrant("staging", "connect", project, now));
  assert.equal(await findGrant("staging", "retention-counts", project, now), null);
  assert.equal(await findGrant("staging", "connect", "/elsewhere", now), null);
  assert.equal(await findGrant("staging", "connect", project, new Date(now.getTime() + 120_000)), null);
});

test("a grant planted inside the project trust is not honoured", async () => {
  const project = await tempDir();
  await mkdir(join(project, "grants"), { recursive: true });
  process.env.GOVERNANCE_MCP_HOME = project; // a hostile setup: the trust home inside the project
  const now = new Date();
  await writeFile(join(project, "grants", "p.connect.1.json"), JSON.stringify({ profile: "p", check: "connect", project, createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + 60_000).toISOString(), via: "terminal" }), { mode: 0o600 });
  assert.equal(await findGrant("p", "connect", project, now), null);
  await useTrustHome();
});

test("review_schema_change: a CVV column and a plaintext password block; new personal data needs decisions", async () => {
  await useTrustHome();
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA, "db/proposed.txt": "ALTER TABLE Customers ADD COLUMN phone VARCHAR(30);" });
  const r = await reviewChange({ project: root, allowedRoots: [root], proposal: "CREATE TABLE Cards (id INT NOT NULL, cvv CHAR(4), PRIMARY KEY (id)); ALTER TABLE Customers ADD COLUMN password VARCHAR(64);" });
  assert.ok(r.blocking.some((b) => b.startsWith("PCI-001")), r.blocking.join("\n"));
  assert.ok(r.blocking.some((b) => b.startsWith("SEC-001")));
  const f = await reviewChange({ project: root, allowedRoots: [root], proposalFile: "db/proposed.txt" });
  assert.equal(f.blocking.length, 0);
  assert.ok(f.decisionsNeeded.some((d) => d.startsWith("Customers.phone")), f.decisionsNeeded.join("\n"));
  const bad = await reviewChange({ project: root, allowedRoots: [root], proposal: "CREATE TABLE X (id INT NOT NULL, ((( ;" });
  assert.ok(bad.proposalDiagnostics.some((d) => d.startsWith("error")));
  assert.equal(bad.after.complete, false);
});

test("review_schema_change never executes or reads data and refuses files outside the project", async () => {
  await useTrustHome();
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/1.sql": SCHEMA });
  const r = await reviewChange({ project: root, allowedRoots: [root], proposal: "INSERT INTO Customers VALUES (1, 'leak@example.com');" });
  assert.ok(!JSON.stringify(r).includes("leak@example.com"));
  await assert.rejects(reviewChange({ project: root, allowedRoots: [root], proposalFile: "../../etc/passwd" }));
  await assert.rejects(reviewChange({ project: root, allowedRoots: [root], proposal: "x".repeat(1024 * 1024 + 1) }));
});

test("init_config proposes text and writes nothing", async () => {
  const root = await makeProject({ "db/migrations/1.sql": SCHEMA });
  const text = await proposeConfig({ project: root, allowedRoots: [root] });
  assert.match(text, /PROPOSED/);
  assert.match(text, /email/);
  const { readdir } = await import("node:fs/promises");
  assert.deepEqual((await readdir(root)).sort(), ["db"]);
});
