import { test } from "node:test";
import assert from "node:assert/strict";
import { CONTROLS } from "../../src/standards/catalog.js";

test("a verified reference always records when and where it was checked", () => {
  for (const c of CONTROLS.filter((x) => x.verified)) {
    assert.match(c.verifiedOn ?? "", /^\d{4}-\d{2}-\d{2}$/, c.id);
    assert.match(c.verifiedFrom ?? "", /^https?:\/\//, c.id);
  }
});

test("GDPR references are confirmed against the Official Journal text", () => {
  const gdpr = CONTROLS.filter((c) => c.standard === "gdpr");
  assert.equal(gdpr.length, 10);
  for (const c of gdpr) {
    assert.equal(c.verified, true, c.id);
    assert.match(c.verifiedFrom!, /publications\.europa\.eu\/resource\/celex\/32016R0679$/, c.id);
  }
});
