// Governance rules: ownership, documentation, purpose and legal basis, retention, classification decisions.
import { decisionsFor } from "../decisions.js";
import { findField } from "../model.js";
import { levelRank } from "../classify.js";
import type { Evidence } from "../types.js";
import { classOf, declared, entityEvidence, fieldTarget, inScope, inferred, type Draft, type RuleDef } from "./rule.js";

const DATE_TYPE = /^(date|datetime|timestamp)\b/;

export const GOV_001: RuleDef = {
  id: "GOV-001",
  title: "Every entity has a named owner",
  severity: "medium",
  controls: ["dama:Data Governance", "iso27001:A.5.9"],
  remediation: {
    summary: "Name an accountable owner for the entity in governance.yaml.",
    steps: ["Add `owner:` to the entity, its domain or the defaults in governance.yaml.", "Use a role (e.g. \"Head of Payments\"), not a person's private details."],
    example: "domains:\n  payments:\n    tables: [\"Payment*\"]\n    owner: Head of Payments",
  },
  evaluate(ctx) {
    return inScope(ctx).map((e): Draft => {
      const dec = decisionsFor(ctx.decisions, e.name);
      const personal = classOf(ctx, e.name)?.holdsPersonalData ?? false;
      if (dec.owner) return { target: e.name, status: "PASS", confidence: "high", message: `Owner recorded: ${dec.owner}.`, evidence: [declared(`owner: ${dec.owner}${dec.domain ? ` (domain ${dec.domain})` : ""}`)] };
      return {
        target: e.name,
        status: "FAIL",
        severity: personal ? "medium" : "low",
        confidence: "high",
        message: personal ? "No owner is recorded for an entity that holds personal data." : "No owner is recorded.",
        evidence: [declared("no owner in governance.yaml")],
      };
    });
  },
};

export const GOV_002: RuleDef = {
  id: "GOV-002",
  title: "Every entity is documented",
  severity: "low",
  controls: ["dama:Metadata Management"],
  needs: ["comments"],
  remediation: {
    summary: "Describe what the entity holds and why.",
    steps: ["Add a table comment in the schema, or `purpose:` in governance.yaml."],
    example: "ALTER TABLE Customers COMMENT = 'Companies that use the service; one row per legal entity';",
  },
  evaluate(ctx) {
    return inScope(ctx).map((e): Draft => {
      const dec = decisionsFor(ctx.decisions, e.name);
      if (e.comment) return { target: e.name, status: "PASS", confidence: "high", message: "The entity has a comment.", evidence: [entityEvidence(e, "entity comment present")] };
      if (dec.purpose) return { target: e.name, status: "PASS", confidence: "medium", message: "The entity's purpose is recorded in governance.yaml.", evidence: [declared("purpose recorded")] };
      return { target: e.name, status: "FAIL", confidence: "high", message: "The entity has no comment and no recorded purpose.", evidence: [entityEvidence(e, "no entity comment")] };
    });
  },
};

export const GOV_003: RuleDef = {
  id: "GOV-003",
  title: "Fields holding personal or sensitive data are documented",
  severity: "low",
  controls: ["dama:Metadata Management", "owasp-asvs:14.1.1"],
  needs: ["comments"],
  remediation: {
    summary: "Add a column comment that says what the value is and how it is protected.",
    steps: ["Add a COMMENT to the column, or a `note:` for the field in governance.yaml."],
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      const cls = classOf(ctx, e.name);
      for (const fc of cls?.fields ?? []) {
        if (!fc.categories.length) continue;
        const f = findField(e, fc.field);
        const dec = decisionsFor(ctx.decisions, e.name).fields[fc.field];
        const note = typeof dec === "object" && dec.note;
        if (f?.comment) out.push({ target: fieldTarget(e.name, fc.field), status: "PASS", confidence: "high", message: "The field has a comment.", evidence: [entityEvidence(e, "column comment present", f.location)] });
        else if (note) out.push({ target: fieldTarget(e.name, fc.field), status: "PASS", confidence: "medium", message: "The field is described in governance.yaml.", evidence: [declared("field note recorded")] });
        else out.push({ target: fieldTarget(e.name, fc.field), status: "FAIL", confidence: "high", message: `The field looks like ${fc.categories.join(", ")} data and has no description.`, evidence: [entityEvidence(e, "no column comment", f?.location)] });
      }
    }
    return out;
  },
};

export const GOV_004: RuleDef = {
  id: "GOV-004",
  title: "Personal data has a recorded purpose and legal basis",
  severity: "high",
  controls: ["gdpr:Art. 6", "gdpr:Art. 30", "pdpl-er:Art. 28-29", "iso27001:A.5.34"],
  remediation: {
    summary: "Record why the personal data is processed and on what legal basis.",
    steps: ["Add `purpose:` and `legalBasis:` (consent, contract, legal-obligation, vital-interests, public-task or legitimate-interests) for the entity or its domain.", "Have the data protection officer or legal counsel confirm the legal basis."],
    example: "entities:\n  Customers:\n    purpose: Onboarding and serving business customers\n    legalBasis: contract",
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      if (!classOf(ctx, e.name)?.holdsPersonalData) continue;
      const dec = decisionsFor(ctx.decisions, e.name);
      const missing = [!dec.purpose && "purpose", !dec.legalBasis && "legal basis"].filter(Boolean);
      if (!missing.length) out.push({ target: e.name, status: "PASS", confidence: "medium", message: `Purpose and legal basis (${dec.legalBasis}) are recorded. They are declarations; confirm them with your DPO.`, evidence: [declared(`purpose and legalBasis ${dec.legalBasis} recorded`)] });
      else out.push({ target: e.name, status: "FAIL", confidence: "high", message: `Personal data without a recorded ${missing.join(" and ")}.`, evidence: [declared(`missing: ${missing.join(", ")}`)] });
    }
    return out;
  },
};

export const GOV_005: RuleDef = {
  id: "GOV-005",
  title: "Personal data has a retention period that is enforced",
  severity: "high",
  controls: ["gdpr:Art. 5(1)(e)", "pdpl-er:Art. 27", "iso27001:A.8.10", "owasp-asvs:14.2.7", "pci-dss:3.2.1"],
  remediation: {
    summary: "Define how long the data is kept, enforce it with a deletion or anonymisation job, and prove it runs.",
    steps: [
      "Add `retention: { days, dateField }` for the entity in governance.yaml, with the legal or business basis.",
      "Build a scheduled job that deletes or anonymises rows past the period.",
      "Prove it works: allow the counts-only retention check for a trusted connection profile, or record an attestation with evidence.",
    ],
    example: "entities:\n  Customers:\n    retention: { days: 1825, dateField: closedAt, filters: [{ field: closedAt, op: is-not-null }], basis: \"5 years after closure\" }",
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      if (!classOf(ctx, e.name)?.holdsPersonalData) continue;
      const dec = decisionsFor(ctx.decisions, e.name);
      if (!dec.retention) {
        out.push({ target: e.name, status: "FAIL", confidence: "high", message: "Personal data without a retention period.", evidence: [declared("no retention policy")] });
        continue;
      }
      const policy: Evidence = declared(`retention ${dec.retention.days} days from ${dec.retention.dateField}${dec.retention.basis ? ` (${dec.retention.basis})` : ""}`);
      const counted = ctx.live.flatMap((l) => l.retentionCounts ?? []).find((r) => r.entity.toLowerCase() === e.name.toLowerCase());
      if (counted) {
        const ev: Evidence = { layer: "behaviour", basis: "observed", detail: `${counted.overdue} row(s) past the retention period (counts-only live check)` };
        out.push(counted.overdue === 0
          ? { target: e.name, status: "PASS", confidence: "high", message: "Retention period defined and no rows past it at the time of the check.", evidence: [policy, ev] }
          : { target: e.name, status: "FAIL", confidence: "high", message: `${counted.overdue} row(s) are past the retention period: deletion is not working.`, evidence: [policy, ev] });
        continue;
      }
      const att = ctx.decisions.attestations.find((a) => a.rule === "GOV-005" && a.target.toLowerCase() === e.name.toLowerCase());
      if (att) {
        out.push({ target: e.name, status: "PASS", confidence: "medium", message: `Retention defined; enforcement attested on ${att.date} (declared, not verified by the tool).`, evidence: [policy, declared(`attestation: ${att.statement} (evidence: ${att.evidence})`, "behaviour")] });
        continue;
      }
      out.push({ target: e.name, status: "WARNING", confidence: "medium", message: "A retention period is defined, but nothing shows it is enforced. A configured policy is not proof of deletion.", evidence: [policy] });
    }
    return out;
  },
};

export const GOV_006: RuleDef = {
  id: "GOV-006",
  title: "Retention policies point at real date fields",
  severity: "medium",
  controls: ["owasp-asvs:14.2.7", "iso27001:A.8.10"],
  remediation: { summary: "Point the retention policy at an existing date or datetime field.", steps: ["Fix `dateField` and every filter's `field` in governance.yaml so they name existing fields."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      const r = decisionsFor(ctx.decisions, e.name).retention;
      if (!r) continue;
      const f = findField(e, r.dateField);
      const badFilters = r.filters.filter((x) => !findField(e, x.field)).map((x) => x.field);
      if (!f) out.push({ target: e.name, status: "FAIL", confidence: "high", message: `Retention dateField "${r.dateField}" doesn't exist.`, evidence: [entityEvidence(e, "field not found")] });
      else if (!DATE_TYPE.test(f.type)) out.push({ target: e.name, status: "FAIL", confidence: "high", message: `Retention dateField "${r.dateField}" is ${f.type}, not a date.`, evidence: [entityEvidence(e, `type ${f.type}`, f.location)] });
      else if (badFilters.length) out.push({ target: e.name, status: "FAIL", confidence: "high", message: `Retention filter field(s) not found: ${badFilters.join(", ")}.`, evidence: [entityEvidence(e, "filter field not found")] });
      else out.push({ target: e.name, status: "PASS", confidence: "high", message: "The retention policy names existing fields.", evidence: [entityEvidence(e, `dateField ${f.name} is ${f.type}`, f.location)] });
    }
    return out;
  },
};

export const GOV_008: RuleDef = {
  id: "GOV-008",
  title: "Classification of personal and sensitive fields is confirmed",
  severity: "medium",
  controls: ["owasp-asvs:14.1.1", "iso27001:A.5.12"],
  remediation: {
    summary: "Confirm or correct what the tool inferred from the field name.",
    steps: ["Add the field under the entity's `fields:` in governance.yaml with its `categories`, or `ignore` if it is not personal or sensitive."],
    example: "entities:\n  Customers:\n    fields:\n      contactEmail: { categories: [PERSONAL] }",
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      for (const fc of classOf(ctx, e.name)?.fields ?? []) {
        if (fc.categoryBasis === "declared") {
          if (fc.categories.length || fc.inferredCategories.length) out.push({ target: fieldTarget(e.name, fc.field), status: "PASS", confidence: "high", message: `Classification recorded: ${fc.categories.join(", ") || "not personal or sensitive"}.`, evidence: [declared("field classification recorded")] });
        } else if (fc.categoryBasis === "inferred") {
          out.push({ target: fieldTarget(e.name, fc.field), status: "WARNING", confidence: "low", message: `Looks like ${fc.categories.join(", ")} data (${fc.indicators.join("; ")}). Confirm or correct the classification.`, evidence: [inferred(fc.indicators.join("; "))] });
        }
      }
    }
    return out;
  },
};

export const GOV_009: RuleDef = {
  id: "GOV-009",
  title: "Declared entity classification is not lower than its contents",
  severity: "medium",
  controls: ["iso27001:A.5.12", "owasp-asvs:14.1.1"],
  remediation: { summary: "Raise the entity's classification, or correct the field classifications that drive it.", steps: ["Check `classification:` for the entity in governance.yaml against its most sensitive field."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      const cls = classOf(ctx, e.name);
      if (!cls || cls.levelBasis !== "declared") continue;
      const highest = cls.fields.reduce((acc, f) => (levelRank(f.level) > levelRank(acc) ? f.level : acc), "PUBLIC" as typeof cls.level);
      if (levelRank(cls.level) < levelRank(highest)) out.push({ target: e.name, status: "WARNING", confidence: "medium", message: `Declared ${cls.level}, but it contains ${highest} fields.`, evidence: [declared(`classification ${cls.level}`)] });
      else out.push({ target: e.name, status: "PASS", confidence: "medium", message: `Declared ${cls.level}, consistent with its fields.`, evidence: [declared(`classification ${cls.level}`)] });
    }
    return out;
  },
};

export const GOV_010: RuleDef = {
  id: "GOV-010",
  title: "Free-form fields have a recorded classification",
  severity: "low",
  controls: ["owasp-asvs:14.1.1", "dama:Metadata Management"],
  remediation: {
    summary: "Say what the free-text, JSON or file field may hold, so its protection and retention can be decided.",
    steps: ["Add the field under the entity's `fields:` in governance.yaml with the categories it may hold, or `ignore` if it never holds personal or sensitive data.", "Where people can type anything, treat it as possibly personal and keep it out of logs."],
    example: "entities:\n  SupportTickets:\n    fields:\n      notes: { categories: [PERSONAL] }",
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      for (const fc of classOf(ctx, e.name)?.fields ?? []) {
        if (!fc.freeForm) continue;
        const target = fieldTarget(e.name, fc.field);
        const type = findField(e, fc.field)?.type ?? "unknown type";
        if (fc.decided) out.push({ target, status: "PASS", confidence: "high", message: `Classification recorded for a free-form field: ${fc.categories.join(", ") || "not personal or sensitive"}.`, evidence: [declared("field classification recorded")] });
        else out.push({ target, status: "WARNING", confidence: "medium", message: `Free-form field (${type}): its name and type can't show whether it holds personal data. Record what it may hold.`, evidence: [inferred(`free-form name or type: ${fc.field} ${type}`)] });
      }
    }
    return out;
  },
};

export const GOVERNANCE_RULES = [GOV_001, GOV_002, GOV_003, GOV_004, GOV_005, GOV_006, GOV_008, GOV_009, GOV_010];
