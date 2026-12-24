// Declarative organisational rules: selected by glob, category or level; no code runs.
import { decisionsFor, fieldDecision, globMatch, type CustomRule } from "../decisions.js";
import { levelRank } from "../classify.js";
import { findField } from "../model.js";
import { classOf, declared, entityEvidence, fieldTarget, inScope, type Draft, type RuleContext } from "./rule.js";

export function evaluateCustom(rule: CustomRule, ctx: RuleContext): Draft[] {
  const out: Draft[] = [];
  const s = rule.select;
  for (const e of inScope(ctx)) {
    if (s.entities && !s.entities.some((p) => globMatch(p, e.name))) continue;
    const cls = classOf(ctx, e.name);
    if (s.hasCategory && !s.hasCategory.some((c) => cls?.categories.includes(c))) continue;
    if (s.minLevel && levelRank(cls?.level ?? "INTERNAL") < levelRank(s.minLevel)) continue;
    const dec = decisionsFor(ctx.decisions, e.name);
    const fieldLevel = s.fields || s.fieldCategory || rule.require.fieldHasComment || rule.require.fieldNotNull || rule.require.fieldTypeIn || rule.require.protectionDeclared;
    if (!fieldLevel) {
      const problems: string[] = [];
      if (rule.require.entityHasField && !findField(e, rule.require.entityHasField)) problems.push(`no field ${rule.require.entityHasField}`);
      if (rule.require.entityHasComment && !e.comment) problems.push("no comment");
      for (const d of rule.require.decision ?? []) if (!dec[d]) problems.push(`no ${d} decision`);
      out.push(problems.length
        ? { target: e.name, status: "FAIL", confidence: "high", message: problems.join("; "), evidence: [entityEvidence(e, problems.join("; "))] }
        : { target: e.name, status: "PASS", confidence: "high", message: "Meets the organisational rule.", evidence: [entityEvidence(e, "requirements met")] });
      continue;
    }
    for (const f of e.fields) {
      if (s.fields && !s.fields.some((p) => globMatch(p, f.name))) continue;
      const fc = cls?.fields.find((x) => x.field === f.name);
      if (s.fieldCategory && !s.fieldCategory.some((c) => fc?.categories.includes(c))) continue;
      const problems: string[] = [];
      if (rule.require.fieldHasComment && !f.comment) problems.push("no comment");
      if (rule.require.fieldNotNull && f.nullable) problems.push("allows NULL");
      if (rule.require.fieldTypeIn && !rule.require.fieldTypeIn.some((p) => globMatch(p, f.type))) problems.push(`type ${f.type} not allowed`);
      if (rule.require.protectionDeclared) {
        const fd = fieldDecision(dec, f.name);
        const p = typeof fd === "object" ? fd.protection : undefined;
        if (!p || !rule.require.protectionDeclared.includes(p)) problems.push(`protection must be declared as ${rule.require.protectionDeclared.join(" or ")}`);
      }
      out.push(problems.length
        ? { target: fieldTarget(e.name, f.name), status: "FAIL", confidence: "high", message: problems.join("; "), evidence: [entityEvidence(e, problems.join("; "), f.location)] }
        : { target: fieldTarget(e.name, f.name), status: "PASS", confidence: "high", message: "Meets the organisational rule.", evidence: [entityEvidence(e, "requirements met", f.location)] });
    }
  }
  if (!out.length) out.push({ target: "project", status: "NOT_APPLICABLE", confidence: "high", message: "Nothing matched the rule's selection.", evidence: [declared("no match")] });
  return out;
}
