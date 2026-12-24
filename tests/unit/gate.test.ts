import { test } from "node:test";
import assert from "node:assert/strict";
import { baselineIntact, diffResults, diffSnapshots, gate, makeBaseline, snapshotOf } from "../../src/core/baseline.js";
import { ALL_IN_SCOPE, modelOf, NOW, run } from "../helpers/engine.js";

const CLEAN_D = { defaults: { owner: "x" }, ruleOverrides: { "SEC-002": "off" as const } };
const OPT = { failOn: "high" as const, failOnWarning: false, allowIncomplete: false };
const CLEAN = "CREATE TABLE Countries (code CHAR(2) NOT NULL COMMENT 'ISO code', PRIMARY KEY (code)) DEFAULT CHARSET=utf8mb4 COMMENT='Lookup';";
const MONEY = "CREATE TABLE P (id INT NOT NULL, fee DOUBLE, PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4;";
const PLAIN_PW = "CREATE TABLE U (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4;";

test("exit 0 when nothing at or above the threshold", () => {
  const g = gate(run({ sql: CLEAN, trust: ALL_IN_SCOPE, d: CLEAN_D }), null, OPT);
  assert.equal(g.exitCode, 0, g.reasons.join("; "));
});

test("new high finding → exit 1; accepted in a baseline → exit 0", () => {
  const a = run({ sql: MONEY, trust: ALL_IN_SCOPE, d: CLEAN_D });
  assert.equal(gate(a, null, OPT).exitCode, 1);
  const b = makeBaseline(a, NOW);
  assert.ok(baselineIntact(b));
  assert.equal(gate(a, b, OPT).exitCode, 0);
});

test("mandatory failures are never put in a baseline and always fail the gate", () => {
  const a = run({ sql: PLAIN_PW, trust: ALL_IN_SCOPE });
  const b = makeBaseline(a, NOW);
  assert.ok(!b.accepted.some((f) => f.startsWith("SEC-001")));
  // Even a hand-edited baseline listing it can't accept it.
  const forged = { ...b, accepted: [...b.accepted, "SEC-001|u.password"] };
  assert.equal(baselineIntact(forged), false, "content hash detects the edit");
  const g = gate(a, forged, OPT);
  assert.equal(g.exitCode, 1);
  assert.equal(g.mandatoryFailures.length, 1);
  // And with every threshold relaxed.
  assert.equal(gate(a, forged, { failOn: "info", failOnWarning: false, allowIncomplete: true }).pass, false);
});

test("a mandatory WARNING resting on an untrusted claim also blocks", () => {
  const a = run({ sql: "CREATE TABLE U (id INT NOT NULL, apiToken VARCHAR(64), PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { U: { fields: { apiToken: { protection: "hashed" } } } } } });
  assert.equal(gate(a, makeBaseline(a, NOW), OPT).pass, false);
});

test("incomplete run → exit 2 unless allowed; extra problems → exit 2", () => {
  const a = run({ sql: CLEAN + "CREATE TABLE B (((;", trust: ALL_IN_SCOPE, d: CLEAN_D });
  assert.equal(gate(a, null, OPT).exitCode, 2);
  assert.equal(gate(a, null, { ...OPT, allowIncomplete: true }).exitCode, 0);
  const ok = run({ sql: CLEAN, trust: ALL_IN_SCOPE, d: CLEAN_D });
  assert.equal(gate(ok, null, OPT, ["baseline inside the project"]).exitCode, 2);
});

test("failOnWarning and the severity threshold", () => {
  const a = run({ sql: "CREATE TABLE A (id INT NOT NULL, customerId INT, PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4 COMMENT='x'; CREATE TABLE Customer (id INT NOT NULL, PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4 COMMENT='y';", trust: ALL_IN_SCOPE, d: CLEAN_D });
  assert.equal(gate(a, null, OPT).exitCode, 0);
  assert.equal(gate(a, null, { ...OPT, failOn: "low", failOnWarning: true }).exitCode, 1);
});

test("result diff: added, resolved, changed", () => {
  const before = run({ sql: MONEY, trust: ALL_IN_SCOPE });
  const after = run({ sql: MONEY.replace("DOUBLE", "DECIMAL(20,6)") + PLAIN_PW, trust: ALL_IN_SCOPE });
  const d = diffResults(before, after);
  assert.ok(d.added.some((r) => r.ruleId === "SEC-001"));
  assert.ok(d.changed.some((c) => c.after.ruleId === "DQ-003" && c.before.status === "FAIL") || d.resolved.some((r) => r.ruleId === "DQ-003"));
});

test("schema snapshots: hashes only, and a diff of tables and columns", () => {
  const s1 = snapshotOf([modelOf("CREATE TABLE A (id INT NOT NULL, x INT, PRIMARY KEY (id)); CREATE TABLE Gone (id INT);")], NOW);
  const s2 = snapshotOf([modelOf("CREATE TABLE A (id INT NOT NULL, x BIGINT, email VARCHAR(100), PRIMARY KEY (id)); CREATE TABLE New (id INT);")], NOW);
  const kinds = diffSnapshots(s1, s2).map((c) => `${c.kind}:${c.entity}${c.field ? "." + c.field : ""}`).sort();
  assert.deepEqual(kinds, ["entity-added:New", "entity-removed:Gone", "field-added:A.email", "field-changed:A.x"]);
});
