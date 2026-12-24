// The engine: merges sources, classifies, runs rules, applies scope, overrides and exceptions, builds coverage.
// Pure: no files, no network, no MCP. The same function serves the CLI and the MCP server.
import { CONTROLS, controlById, standardById } from "../standards/catalog.js";
import { classifyEntity, type EntityClass } from "./classify.js";
import { globMatch, type ProjectDecisions, type TrustContext } from "./decisions.js";
import type { Capability, DataModel, LiveObservations } from "./model.js";
import { BUILTIN_MANDATORY, type Draft, type MergedEntity, type RuleContext, type RuleDef } from "./rules/rule.js";
import { GOVERNANCE_RULES } from "./rules/governance.js";
import { SECURITY_RULES } from "./rules/security.js";
import { QUALITY_RULES } from "./rules/quality.js";
import { evaluateCustom } from "./rules/custom.js";
import { decideScope } from "./scope.js";
import {
  DISCLAIMER, fingerprintOf, isVerified, severityRank,
  type Assessment, type Coverage, type Result, type ScopeDecision, type StandardRef, type Status,
} from "./types.js";

export const BUILTIN_RULES: RuleDef[] = [...GOVERNANCE_RULES, ...SECURITY_RULES, ...QUALITY_RULES];
const LIVE_ONLY: Capability[] = ["transport", "privileges", "retentionCounts"];

export type AssessInput = {
  project: string;
  models: DataModel[];
  live: LiveObservations[];
  decisions: ProjectDecisions;
  trust: TrustContext;
  now: Date;
  toolVersion: string;
  /** Problems found before the engine ran (missing source, refused connection, ...). */
  incompleteReasons: string[];
};

export function mergeEntities(models: DataModel[], d: ProjectDecisions): MergedEntity[] {
  const byName = new Map<string, MergedEntity>();
  const ordered = [...models.filter((m) => m.layer === "deployed"), ...models.filter((m) => m.layer === "intended")];
  for (const m of ordered) {
    const basis = m.layer === "deployed" ? ("catalog" as const) : ("ddl" as const);
    const hasTriggers = m.capabilities.includes("triggers");
    for (const e of m.entities) {
      const key = e.name.toLowerCase();
      const existing = byName.get(key);
      if (!existing) {
        byName.set(key, {
          ...e,
          origin: { layer: m.layer, basis, sourceId: m.sourceId },
          triggerOrigin: hasTriggers ? { layer: m.layer, basis, sourceId: m.sourceId } : null,
          ignoredByProject: d.ignoreEntities.some((p) => globMatch(p, e.name)),
        });
      } else if (!existing.triggerOrigin && hasTriggers) {
        // The deployed source couldn't see triggers; use the design's, clearly labelled as intended.
        existing.triggers = e.triggers;
        existing.triggerOrigin = { layer: m.layer, basis, sourceId: m.sourceId };
      }
    }
  }
  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
}

function refsFor(controls: string[]): StandardRef[] {
  return controls.flatMap((id) => {
    const c = controlById(id);
    if (!c) return [];
    const s = standardById(c.standard);
    return [{ standard: c.standard, ref: c.ref, topic: c.topic, obligation: s?.obligation ?? "framework", verified: c.verified }];
  });
}

export function assess(input: AssessInput): Assessment {
  const { decisions: d, trust, now } = input;
  const entities = mergeEntities(input.models, d);
  const classes = new Map<string, EntityClass>(entities.map((e) => [e.name.toLowerCase(), classifyEntity(e, d)]));
  const capabilities = new Set<Capability>(input.models.flatMap((m) => m.capabilities));
  if (input.live.length) {
    capabilities.add("transport");
    capabilities.add("privileges");
    if (input.live.some((l) => l.retentionCounts)) capabilities.add("retentionCounts");
  }
  const mandatory = new Set([...BUILTIN_MANDATORY, ...trust.extraMandatoryRules]);
  const ctx: RuleContext = { decisions: d, trust, entities, classes, models: input.models, live: input.live, capabilities, now, mandatory };
  const scope = decideScope(d, trust);
  const today = now.toISOString().slice(0, 10);

  const results: Result[] = [];
  const customDefs: RuleDef[] = d.customRules.map((r) => ({
    id: r.id,
    title: r.title,
    severity: r.severity,
    controls: [],
    remediation: { summary: r.remediation.summary, steps: r.remediation.steps },
    evaluate: (c) => evaluateCustom(r, c),
  }));

  for (const rule of [...BUILTIN_RULES, ...customDefs]) {
    const isMandatory = mandatory.has(rule.id);
    const override = d.ruleOverrides[rule.id];
    const custom = d.customRules.find((r) => r.id === rule.id);
    const standards: StandardRef[] = custom
      ? custom.refs.map((x) => ({ standard: x.standard, ref: x.ref, topic: x.topic, obligation: custom.obligation, verified: false }))
      : refsFor(rule.controls);

    if (override === "off" && !isMandatory) {
      results.push(make(rule, { target: "project", status: "NOT_APPLICABLE", confidence: "high", message: "Turned off by the project config.", evidence: [{ layer: "intended", basis: "declared", detail: `rules.${rule.id}: off` }] }, standards, isMandatory, undefined));
      continue;
    }
    const missing = (rule.needs ?? []).filter((c) => !capabilities.has(c) && !(LIVE_ONLY.includes(c) && !input.live.length));
    let drafts: Draft[];
    if (missing.length && input.models.length) {
      drafts = [{ target: "project", status: "UNKNOWN", confidence: "low", message: `No source in this assessment can show ${missing.join(", ")}.`, evidence: [{ layer: "intended", basis: "inferred", detail: `missing capability: ${missing.join(", ")}` }] }];
    } else {
      drafts = rule.evaluate(ctx);
    }
    const severityOverride = !isMandatory && override && override !== "off" ? override.severity : undefined;
    for (const draft of drafts) results.push(make(rule, draft, standards, isMandatory, severityOverride));
  }

  for (const r of results) {
    applyScope(r, scope, d);
    applyException(r, d, trust, today);
  }
  results.sort((a, b) => order(a) - order(b) || severityRank(a.severity) - severityRank(b.severity) || a.ruleId.localeCompare(b.ruleId) || a.target.localeCompare(b.target));

  const incompleteReasons = [
    ...input.incompleteReasons,
    ...input.models.flatMap((m) => m.diagnostics.filter((x) => x.level === "error").map((x) => `${m.sourceId}: ${x.message}${x.location?.file ? ` (${x.location.file}${x.location.line ? `:${x.location.line}` : ""})` : ""}`)),
  ];
  if (!input.models.length) incompleteReasons.push("No data source was assessed.");
  else if (!entities.length) incompleteReasons.push("The sources contained no entities.");

  const summary = { PASS: 0, FAIL: 0, WARNING: 0, UNKNOWN: 0, NOT_APPLICABLE: 0, EXCEPTION: 0, mandatoryFailures: 0 };
  for (const r of results) {
    summary[r.status]++;
    if (blocksAsMandatory(r)) summary.mandatoryFailures++;
  }
  return {
    schemaVersion: "1.0",
    tool: { name: "governance-mcp", version: input.toolVersion },
    project: d.project,
    generatedAt: now.toISOString(),
    complete: incompleteReasons.length === 0,
    incompleteReasons,
    sources: input.models.map((m) => ({ id: m.sourceId, engine: m.engine, layer: m.layer, entities: m.entities.length })),
    scope,
    results,
    coverage: coverage(results, scope, d),
    summary,
    disclaimer: DISCLAIMER,
  };
}

/** A mandatory result that must block the gate: a failure, or a weakening claim the trust store hasn't confirmed. */
export function blocksAsMandatory(r: Result): boolean {
  if (!r.mandatory) return false;
  const s = r.underlyingStatus ?? r.status;
  return s === "FAIL" || (s === "WARNING" && r.untrustedClaim === true);
}

function make(rule: RuleDef, d: Draft, standards: StandardRef[], mandatory: boolean, severityOverride: Result["severity"] | undefined): Result {
  return {
    ruleId: rule.id,
    title: rule.title,
    target: d.target,
    status: d.status,
    severity: severityOverride ?? d.severity ?? rule.severity,
    confidence: d.confidence,
    mandatory,
    message: d.message,
    evidence: d.evidence,
    standards,
    remediation: { ...rule.remediation, ...(d.remediation ?? {}) },
    untrustedClaim: d.untrustedClaim,
    fingerprint: fingerprintOf(rule.id, d.target),
  };
}

function applyScope(r: Result, scope: ScopeDecision[], d: ProjectDecisions): void {
  if (r.mandatory || r.status === "NOT_APPLICABLE") return;
  if (d.customRules.some((c) => c.id === r.ruleId)) return; // internal policies always apply
  const stds = [...new Set(r.standards.map((s) => s.standard))];
  if (!stds.length) return;
  const decisions = stds.map((s) => scope.find((x) => x.standard === s)?.decision ?? "undetermined");
  if (decisions.includes("applicable")) return;
  r.underlyingStatus = r.status;
  if (decisions.every((x) => x === "not-applicable")) {
    r.status = "NOT_APPLICABLE";
    r.message = `${r.message} [Not applicable: ${stds.join(", ")} decided out of scope.]`;
  } else {
    r.status = "UNKNOWN";
    r.message = `${r.message} [Scope undetermined for ${stds.join(", ")}: record a scope decision.]`;
  }
}

function applyException(r: Result, d: ProjectDecisions, trust: TrustContext, today: string): void {
  if (r.mandatory || (r.status !== "FAIL" && r.status !== "WARNING")) return;
  for (const req of d.exceptions) {
    if (req.rule !== r.ruleId || !globMatch(req.target, r.target)) continue;
    const ok = trust.exceptionApprovals.find((a) => a.id === req.id && a.rule === req.rule && a.target === req.target);
    if (!ok) continue;
    const expires = ok.expires ?? req.expires ?? null;
    if (expires && expires < today) continue;
    r.underlyingStatus = r.status;
    r.status = "EXCEPTION";
    r.exception = { id: req.id, approvedBy: ok.approvedBy, expires, reason: ok.reason };
    return;
  }
}

function order(r: Result): number {
  return ["FAIL", "WARNING", "UNKNOWN", "EXCEPTION", "PASS", "NOT_APPLICABLE"].indexOf(r.status as Status);
}

/** 2 = verified facts, 1 = declarations, 0 = inferred / unknown. */
function resultStrength(r: Result): number {
  const verified = r.evidence.some(isVerified);
  const declaredEv = r.evidence.some((e) => e.basis === "declared");
  const inferredEv = r.evidence.some((e) => e.basis === "inferred");
  switch (r.underlyingStatus ?? r.status) {
    case "FAIL": return verified ? 2 : declaredEv ? 1 : 0;
    case "PASS": return declaredEv ? 1 : verified && !inferredEv ? 2 : 0;
    case "WARNING": return verified && !inferredEv && !declaredEv ? 2 : declaredEv && !inferredEv ? 1 : 0;
    default: return 0;
  }
}

function coverage(results: Result[], scope: ScopeDecision[], d: ProjectDecisions): Coverage[] {
  const out: Coverage[] = [];
  for (const c of CONTROLS) {
    const s = standardById(c.standard);
    const decision = scope.find((x) => x.standard === c.standard)?.decision ?? "undetermined";
    const related = results.filter((r) => r.standards.some((x) => x.standard === c.standard && x.ref === c.ref) && r.status !== "NOT_APPLICABLE");
    const base = { control: c.id, standard: c.standard, ref: c.ref, topic: c.topic, obligation: s?.obligation ?? "framework", verifiedReference: c.verified, failing: related.filter((r) => (r.underlyingStatus ?? r.status) === "FAIL" && r.status !== "EXCEPTION").length, automated: !c.manual } as const;
    if (decision === "not-applicable") { out.push({ ...base, state: "out-of-scope" }); continue; }
    if (decision === "undetermined") { out.push({ ...base, state: "undetermined-scope" }); continue; }
    if (c.manual) {
      const org = d.controls[c.id];
      out.push({ ...base, state: "unverified", note: org ? `Manual control; project records "${org.status}"${org.evidence ? ` (${org.evidence})` : ""}. Not verified by the tool.` : "Manual control: needs a person to check it." });
      continue;
    }
    if (!related.length) { out.push({ ...base, state: "unverified", note: "No automated result for this control in this assessment." }); continue; }
    // Weakest link: a control is only as verified as its least-supported result.
    const strength = related.map(resultStrength);
    const weakest = Math.min(...strength);
    const designOnly = related.every((r) => r.evidence.filter(isVerified).every((e) => e.layer === "intended"));
    if (weakest === 2) out.push({ ...base, state: "verified", note: designOnly ? "Verified against the design files only, not a deployed database." : undefined });
    else if (weakest === 1) out.push({ ...base, state: "declared-only", note: "Rests at least partly on declarations in configuration." });
    else out.push({ ...base, state: "unverified", note: "At least one result rests on inferred or missing evidence." });
  }
  return out;
}
