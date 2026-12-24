// Data quality, conflicts between sources, and integrity of the project configuration itself.
import { words } from "../classify.js";
import { findEntity, findField, type DataModel, type Entity } from "../model.js";
import { declared, entityEvidence, fieldTarget, inScope, type Draft, type RuleDef } from "./rule.js";

const MONEY = new Set(["amount", "price", "fee", "fees", "balance", "total", "cost", "salary", "payment", "charge", "tax", "vat", "discount", "rate", "subtotal", "credit", "debit"]);

export const DQ_001: RuleDef = {
  id: "DQ-001",
  title: "Every table has a primary key",
  severity: "medium",
  controls: ["dama:Data Modeling and Design", "dama:Data Quality"],
  needs: ["primaryKeys"],
  remediation: { summary: "Add a primary key.", steps: ["Add a surrogate key (e.g. BIGINT AUTO_INCREMENT) or declare the natural key as PRIMARY KEY."] },
  evaluate(ctx) {
    return inScope(ctx).filter((e) => e.kind === "table").map((e): Draft =>
      e.primaryKey.length
        ? { target: e.name, status: "PASS", confidence: "high", message: `Primary key (${e.primaryKey.join(", ")}).`, evidence: [entityEvidence(e, `PRIMARY KEY (${e.primaryKey.join(", ")})`)] }
        : { target: e.name, status: "FAIL", confidence: "high", message: "No primary key.", evidence: [entityEvidence(e, "no primary key")] });
  },
};

function candidateTargets(prefix: string): string[] {
  const p = prefix.toLowerCase();
  return [p, `${p}s`, `${p}es`, p.endsWith("y") ? `${p.slice(0, -1)}ies` : ""].filter(Boolean);
}

export const DQ_002: RuleDef = {
  id: "DQ-002",
  title: "Reference fields are enforced by foreign keys",
  severity: "low",
  controls: ["dama:Data Quality", "dama:Data Modeling and Design"],
  needs: ["relations"],
  remediation: { summary: "Add a foreign key so the database refuses broken links.", steps: ["ALTER TABLE ... ADD CONSTRAINT fk_... FOREIGN KEY (field) REFERENCES Target (id);"] },
  evaluate(ctx) {
    const names = new Map(ctx.entities.map((e) => [e.name.toLowerCase(), e.name]));
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      for (const f of e.fields) {
        const w = words(f.name);
        if (w.length < 2 || w[w.length - 1] !== "id" || e.primaryKey.includes(f.name)) continue;
        const target = candidateTargets(w.slice(0, -1).join("")).map((c) => names.get(c)).find(Boolean);
        if (!target || target.toLowerCase() === e.name.toLowerCase()) continue;
        const linked = e.relations.some((r) => r.kind === "enforced" && r.fields.some((x) => x.toLowerCase() === f.name.toLowerCase()));
        out.push(linked
          ? { target: fieldTarget(e.name, f.name), status: "PASS", confidence: "high", message: `Enforced by a foreign key.`, evidence: [entityEvidence(e, "foreign key present", f.location)] }
          : { target: fieldTarget(e.name, f.name), status: "WARNING", confidence: "low", message: `Looks like a reference to ${target}, but no foreign key enforces it.`, evidence: [entityEvidence(e, "no foreign key", f.location)] });
      }
    }
    return out;
  },
};

export const DQ_003: RuleDef = {
  id: "DQ-003",
  title: "Money is stored as exact decimals",
  severity: "high",
  controls: ["dama:Data Quality"],
  needs: ["fields"],
  remediation: { summary: "Use DECIMAL with enough scale (or integer minor units), never FLOAT or DOUBLE.", steps: ["ALTER TABLE ... MODIFY amount DECIMAL(20,6) NOT NULL;"] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      for (const f of e.fields) {
        if (!words(f.name).some((w) => MONEY.has(w))) continue;
        if (/^(float|double|real)\b/.test(f.type)) out.push({ target: fieldTarget(e.name, f.name), status: "FAIL", confidence: "medium", message: `Looks like money but is ${f.type}: rounding errors.`, evidence: [entityEvidence(e, `type ${f.type}`, f.location)] });
        else if (/^(decimal|numeric|bigint|int)\b/.test(f.type)) out.push({ target: fieldTarget(e.name, f.name), status: "PASS", confidence: "medium", message: `Exact type ${f.type}.`, evidence: [entityEvidence(e, `type ${f.type}`, f.location)] });
      }
    }
    return out;
  },
};

export const DQ_004: RuleDef = {
  id: "DQ-004",
  title: "Text uses a full Unicode character set",
  severity: "low",
  controls: ["dama:Data Quality"],
  needs: ["charset"],
  remediation: { summary: "Use utf8mb4 so every character (including Arabic and emoji) is stored correctly.", steps: ["ALTER TABLE ... CONVERT TO CHARACTER SET utf8mb4;"] },
  evaluate(ctx) {
    return inScope(ctx).filter((e) => e.charset).map((e): Draft =>
      e.charset!.startsWith("utf8mb4")
        ? { target: e.name, status: "PASS", confidence: "high", message: `Character set ${e.charset}.`, evidence: [entityEvidence(e, `charset ${e.charset}`)] }
        : { target: e.name, status: "WARNING", confidence: "high", message: `Character set ${e.charset} can't hold every character.`, evidence: [entityEvidence(e, `charset ${e.charset}`)] });
  },
};

// ---- Conflicts between intended design and deployed configuration ----

const normType = (t: string) => t.toLowerCase().replace(/\b(tinyint|smallint|mediumint|int|bigint)\(\d+\)/g, "$1").replace(/\s+/g, " ").replace(/ (character set|charset|collate) \S+/g, "").trim();

function pairs(models: DataModel[]): { intended: DataModel; deployed: DataModel }[] {
  const intended = models.filter((m) => m.layer === "intended");
  const deployed = models.filter((m) => m.layer === "deployed");
  return intended.flatMap((i) => deployed.map((d) => ({ intended: i, deployed: d })));
}

const loc = (m: DataModel, e: Entity) => e.location ?? { sourceId: m.sourceId };

export const CON_001: RuleDef = {
  id: "CON-001",
  title: "Design and deployed database have the same entities",
  severity: "medium",
  controls: ["dama:Metadata Management"],
  remediation: { summary: "Apply the missing migrations, or update the design files to match what is deployed.", steps: ["Compare the migration history with the deployed schema and fix the drift."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const { intended, deployed } of pairs(ctx.models)) {
      for (const e of intended.entities) if (!findEntity(deployed, e.name)) out.push({ target: e.name, status: "WARNING", confidence: "high", message: `In the design (${intended.sourceId}) but not deployed (${deployed.sourceId}).`, evidence: [{ layer: "intended", basis: "ddl", detail: "entity in design", location: loc(intended, e) }, { layer: "deployed", basis: "catalog", detail: "entity not found", location: { sourceId: deployed.sourceId } }] });
      for (const e of deployed.entities) if (!findEntity(intended, e.name)) out.push({ target: e.name, status: "WARNING", confidence: "high", message: `Deployed (${deployed.sourceId}) but not in the design (${intended.sourceId}).`, evidence: [{ layer: "deployed", basis: "catalog", detail: "entity deployed", location: loc(deployed, e) }, { layer: "intended", basis: "ddl", detail: "entity not in design", location: { sourceId: intended.sourceId } }] });
    }
    return out;
  },
};

export const CON_002: RuleDef = {
  id: "CON-002",
  title: "Design and deployed fields match",
  severity: "medium",
  controls: ["dama:Metadata Management", "dama:Data Quality"],
  remediation: { summary: "Bring the deployed field and the design back in line.", steps: ["Write a migration for the difference, or correct the design files."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const { intended, deployed } of pairs(ctx.models)) {
      for (const ie of intended.entities) {
        const de = findEntity(deployed, ie.name);
        if (!de) continue;
        for (const f of ie.fields) {
          const g = findField(de, f.name);
          const t = fieldTarget(ie.name, f.name);
          const ev = (detail: string, layer: "intended" | "deployed", l?: typeof f.location) => ({ layer, basis: layer === "intended" ? ("ddl" as const) : ("catalog" as const), detail, location: l });
          if (!g) out.push({ target: t, status: "WARNING", confidence: "high", message: "Field in the design but not deployed.", evidence: [ev(`${f.name} ${f.type}`, "intended", f.location)] });
          else if (normType(f.type) !== normType(g.type) || f.nullable !== g.nullable) out.push({ target: t, status: "WARNING", confidence: "high", message: `Design says ${f.type}${f.nullable ? "" : " NOT NULL"}; deployed is ${g.type}${g.nullable ? "" : " NOT NULL"}.`, evidence: [ev(f.type, "intended", f.location), ev(g.type, "deployed", g.location)] });
        }
        for (const g of de.fields) if (!findField(ie, g.name)) out.push({ target: fieldTarget(ie.name, g.name), status: "WARNING", confidence: "high", message: "Field deployed but not in the design.", evidence: [{ layer: "deployed", basis: "catalog", detail: `${g.name} ${g.type}`, location: g.location }] });
      }
    }
    return out;
  },
};

export const CON_003: RuleDef = {
  id: "CON-003",
  title: "Triggers in the design are deployed",
  severity: "medium",
  controls: ["owasp-asvs:16.4.2", "dama:Metadata Management"],
  remediation: { summary: "Deploy the missing triggers, or remove them from the design.", steps: ["Re-run the migration that creates the trigger and check it exists live."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const { intended, deployed } of pairs(ctx.models)) {
      if (!deployed.capabilities.includes("triggers")) continue;
      for (const ie of intended.entities) {
        const de = findEntity(deployed, ie.name);
        if (!de) continue;
        for (const t of ie.triggers) if (!de.triggers.some((x) => x.name.toLowerCase() === t.name.toLowerCase())) out.push({ target: `${ie.name}#${t.name}`, status: "WARNING", confidence: "high", message: `Trigger ${t.name} is in the design but not deployed.`, evidence: [{ layer: "intended", basis: "ddl", detail: `${t.timing} ${t.event}`, location: t.location }] });
      }
    }
    return out;
  },
};

export const CON_004: RuleDef = {
  id: "CON-004",
  title: "Declared protection is consistent with the field type",
  severity: "medium",
  controls: ["owasp-asvs:14.2.4"],
  remediation: { summary: "Check the declaration: an encrypted or hashed value can't be stored in a number or date field.", steps: ["Correct the protection in governance.yaml, or change the field to a binary or text type that can hold the ciphertext or hash."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of ctx.entities) {
      for (const fc of ctx.classes.get(e.name.toLowerCase())?.fields ?? []) {
        if (fc.protection?.basis !== "declared" || !["encrypted", "hashed"].includes(fc.protection.value)) continue;
        const f = findField(e, fc.field);
        if (f && /^(tinyint|smallint|mediumint|int|bigint|decimal|numeric|float|double|date|datetime|timestamp|time|year|bit|bool)/.test(f.type)) {
          out.push({ target: fieldTarget(e.name, fc.field), status: "WARNING", confidence: "high", message: `Declared ${fc.protection.value}, but the field is ${f.type}, which can't hold a ciphertext or hash.`, evidence: [declared(`protection: ${fc.protection.value}`), entityEvidence(e, `type ${f.type}`, f.location)] });
          continue;
        }
        // Too short for any ciphertext (IV + tag alone is 28 bytes) or any common hash (bcrypt 60, SHA-256 base64 44).
        const len = f ? /^(var)?(char|binary)\((\d+)\)/.exec(f.type) : null;
        const min = fc.protection.value === "encrypted" ? (len?.[2] === "binary" ? 28 : 40) : 32;
        if (f && len && Number(len[3]) < min) {
          out.push({ target: fieldTarget(e.name, fc.field), status: "WARNING", confidence: "medium", message: `Declared ${fc.protection.value}, but ${f.type} is shorter than any common ${fc.protection.value === "encrypted" ? "ciphertext" : "hash"} (at least ${min}).`, evidence: [declared(`protection: ${fc.protection.value}`), entityEvidence(e, `type ${f.type}`, f.location)] });
        }
      }
    }
    return out;
  },
};

// ---- Integrity of the project configuration ----

export const CFG_001: RuleDef = {
  id: "CFG-001",
  title: "Project config doesn't try to weaken mandatory checks",
  severity: "high",
  controls: ["dama:Data Governance"],
  remediation: { summary: "Remove the override. Mandatory checks can only be cleared by fixing the issue.", steps: ["Delete the entry from `rules:` or `exceptions:` in governance.yaml."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const [rule, o] of Object.entries(ctx.decisions.ruleOverrides)) {
      if (!ctx.mandatory.has(rule)) continue;
      out.push({ target: `rules.${rule}`, status: "WARNING", confidence: "high", message: `The project config tries to ${o === "off" ? "turn off" : `change the severity of`} mandatory check ${rule}. Ignored.`, evidence: [declared(`rules.${rule}: ${JSON.stringify(o)}`)] });
    }
    for (const x of ctx.decisions.exceptions) {
      if (ctx.mandatory.has(x.rule)) out.push({ target: `exceptions.${x.id}`, status: "WARNING", confidence: "high", message: `Exception ${x.id} targets mandatory check ${x.rule}. Mandatory failures can't be excepted; ignored.`, evidence: [declared(`exception ${x.id}`)] });
    }
    return out;
  },
};

export const CFG_002: RuleDef = {
  id: "CFG-002",
  title: "Exception requests are valid and approved",
  severity: "low",
  controls: ["dama:Data Governance"],
  remediation: { summary: "Fix or approve the exception request.", steps: ["An approver records it in the trusted policy: governance-mcp approve-exception <id> (interactive terminal).", "Give every exception an expiry date and a reason."] },
  evaluate(ctx) {
    const out: Draft[] = [];
    const today = ctx.now.toISOString().slice(0, 10);
    for (const x of ctx.decisions.exceptions) {
      if (ctx.mandatory.has(x.rule)) continue;
      const approval = ctx.trust.exceptionApprovals.find((a) => a.id === x.id);
      const expires = approval?.expires ?? x.expires ?? null;
      const target = `exceptions.${x.id}`;
      if (expires && expires < today) out.push({ target, status: "WARNING", severity: "medium", confidence: "high", message: `Exception ${x.id} expired on ${expires}; the finding counts again.`, evidence: [declared(`expires ${expires}`)] });
      else if (!approval) out.push({ target, status: "WARNING", severity: "info", confidence: "high", message: `Exception ${x.id} is requested in the project config but not approved in the trusted policy, so it has no effect.`, evidence: [declared(`requested: ${x.rule} on ${x.target}`)] });
      else if (approval.rule !== x.rule || approval.target !== x.target) out.push({ target, status: "WARNING", severity: "medium", confidence: "high", message: `The approval for ${x.id} covers ${approval.rule} on ${approval.target}, not ${x.rule} on ${x.target}; not applied.`, evidence: [declared("approval mismatch")] });
      else out.push({ target, status: "PASS", confidence: "high", message: `Exception ${x.id} approved by ${approval.approvedBy}${expires ? ` until ${expires}` : ""}.`, evidence: [declared(`approved ${approval.approvedOn}`)] });
    }
    return out;
  },
};

export const QUALITY_RULES = [DQ_001, DQ_002, DQ_003, DQ_004, CON_001, CON_002, CON_003, CON_004, CFG_001, CFG_002];
