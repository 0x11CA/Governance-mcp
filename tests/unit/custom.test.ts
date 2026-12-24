import { test } from "node:test";
import assert from "node:assert/strict";
import type { CustomRule } from "../../src/core/decisions.js";
import { runAssessment } from "../../src/app/index.js";
import { ConfigError } from "../../src/config/project.js";
import { find, run } from "../helpers/engine.js";
import { CONFIG, makeProject, SCHEMA, useTrustHome } from "../helpers/project.js";

const rule = (over: Partial<CustomRule>): CustomRule => ({ id: "ORG-001", title: "Org rule", severity: "medium", obligation: "internal-policy", refs: [], select: {}, require: {}, remediation: { summary: "Fix it", steps: [] }, ...over });
const SQL = "CREATE TABLE Customers (id INT NOT NULL, email VARCHAR(320) NULL, createdAt DATETIME NOT NULL COMMENT 'When', PRIMARY KEY (id)); CREATE TABLE Countries (code CHAR(2) NOT NULL, PRIMARY KEY (code));";

test("entity-level requirement: a field must exist", () => {
  const a = run({ sql: SQL, d: { customRules: [rule({ select: { entities: ["Cust*"] }, require: { entityHasField: "updatedAt" } })] } });
  assert.equal(find(a, "ORG-001", "Customers")[0]!.status, "FAIL");
  assert.equal(find(a, "ORG-001", "Countries").length, 0, "not selected");
});

test("field-level requirements by category: personal fields must be NOT NULL and documented", () => {
  const a = run({ sql: SQL, d: { customRules: [rule({ select: { fieldCategory: ["PERSONAL"] }, require: { fieldNotNull: true, fieldHasComment: true } })] } });
  const r = find(a, "ORG-001", "Customers.email")[0]!;
  assert.equal(r.status, "FAIL");
  assert.match(r.message, /no comment; allows NULL/);
  assert.equal(find(a, "ORG-001", "Customers.createdAt").length, 0);
});

test("protection must be declared; types restricted by glob", () => {
  const a = run({ sql: SQL, d: { customRules: [rule({ select: { fields: ["email"] }, require: { protectionDeclared: ["encrypted"], fieldTypeIn: ["varbinary*"] } })] } });
  assert.match(find(a, "ORG-001", "Customers.email")[0]!.message, /type varchar\(320\) not allowed; protection must be declared as encrypted/);
});

test("nothing selected → NOT_APPLICABLE; custom rules ignore standards scope (internal policy always applies)", () => {
  const none = run({ sql: SQL, d: { customRules: [rule({ select: { entities: ["Nope"] }, require: { entityHasComment: true } })] } });
  assert.equal(find(none, "ORG-001")[0]!.status, "NOT_APPLICABLE");
  const fail = run({ sql: SQL, d: { customRules: [rule({ require: { entityHasComment: true } })] } });
  assert.equal(find(fail, "ORG-001", "Countries")[0]!.status, "FAIL", "not hidden behind undetermined scope");
  assert.equal(find(fail, "ORG-001", "Countries")[0]!.standards.every((s) => s.obligation === "internal-policy"), true);
});

test("custom rule files load from the project; bad ones are refused", async () => {
  await useTrustHome();
  const good = await makeProject({
    "governance.yaml": CONFIG("customRuleFiles: [governance/rules]\n"), "db/1.sql": SCHEMA,
    "governance/rules/org.yaml": "- id: ORG-002\n  title: Tables are documented\n  severity: low\n  select: {}\n  require: { entityHasComment: true }\n  remediation: { summary: Add comments }\n",
  });
  const r = await runAssessment({ project: good, allowedRoots: [good] });
  assert.equal(find(r.assessment, "ORG-002", "Customers")[0]!.status, "PASS");
  const bad = await makeProject({
    "governance.yaml": CONFIG("customRuleFiles: [governance/rules]\n"), "db/1.sql": SCHEMA,
    "governance/rules/org.yaml": "- id: GOV-001\n  title: Shadow a built-in\n  severity: low\n  select: {}\n  require: { entityHasComment: true }\n  remediation: { summary: x }\n",
  });
  await assert.rejects(runAssessment({ project: bad, allowedRoots: [bad] }), ConfigError);
});
