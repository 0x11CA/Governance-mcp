import { test } from "node:test";
import assert from "node:assert/strict";
import { toJson, toSarif } from "../../src/core/report/formats.js";
import { toMarkdown } from "../../src/core/report/markdown.js";
import { DRAFT_BANNER, toDpia, toRegister } from "../../src/core/report/register.js";
import { classifyEntity } from "../../src/core/classify.js";
import { mergeEntities } from "../../src/core/assess.js";
import { DISCLAIMER } from "../../src/core/types.js";
import { ALL_IN_SCOPE, decisions, modelOf, run } from "../helpers/engine.js";

const SQL = "CREATE TABLE Users (id INT NOT NULL, email VARCHAR(320), password VARCHAR(64), PRIMARY KEY (id)) COMMENT='People';\nCREATE TABLE Broken (((;";

test("Markdown: disclaimer, incomplete banner, mandatory marked, no certification claim", () => {
  const md = toMarkdown(run({ sql: SQL, trust: ALL_IN_SCOPE }));
  assert.ok(md.includes(DISCLAIMER));
  assert.match(md, /incomplete/i);
  assert.match(md, /mandatory/);
  assert.doesNotMatch(md, /\b(is|are) (certified|compliant)\b/i);
});

test("JSON is stable and versioned", () => {
  const j = JSON.parse(toJson(run({ sql: SQL, trust: ALL_IN_SCOPE })));
  assert.equal(j.schemaVersion, "1.0");
  assert.equal(j.complete, false);
  assert.ok(Array.isArray(j.results) && Array.isArray(j.coverage));
});

test("SARIF 2.1.0 shape: rules, levels, file and line locations, fingerprints", () => {
  const s = JSON.parse(toSarif(run({ sql: SQL, trust: ALL_IN_SCOPE })));
  assert.equal(s.version, "2.1.0");
  assert.match(s.$schema, /sarif/);
  const run0 = s.runs[0];
  assert.equal(run0.tool.driver.name, "governance-mcp");
  const ruleIds = new Set(run0.tool.driver.rules.map((r: { id: string }) => r.id));
  for (const r of run0.results) {
    assert.ok(ruleIds.has(r.ruleId), `rule ${r.ruleId} declared`);
    assert.ok(["error", "warning", "note", "none"].includes(r.level));
    assert.ok(r.message.text.length > 0);
    assert.ok(r.partialFingerprints);
  }
  const pw = run0.results.find((r: { ruleId: string }) => r.ruleId === "SEC-001");
  assert.equal(pw.level, "error");
  assert.equal(pw.locations[0].physicalLocation.artifactLocation.uri, "schema.sql");
  assert.equal(pw.locations[0].physicalLocation.region.startLine, 1);
});

test("register and DPIA are labelled DRAFT and need human review", () => {
  const d = decisions();
  const m = modelOf(SQL);
  const classes = mergeEntities([m], d).map((e) => classifyEntity(e, d));
  const a = run({ models: [m] });
  for (const doc of [toRegister(a, classes, d), toDpia(a, classes, d)]) {
    assert.ok(doc.startsWith(DRAFT_BANNER) || doc.includes(DRAFT_BANNER));
    assert.match(doc, /DRAFT/);
    assert.match(doc, /not legal advice/i);
  }
});
