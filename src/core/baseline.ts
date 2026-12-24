// Baselines, schema snapshots, result diffs and the CI gate decision.
// - A baseline lists accepted (known) non-mandatory findings. It must come from a trusted location (the config
//   layer enforces that); mandatory failures are never stored in or accepted by a baseline.
// - A snapshot records the schema's shape (no values) so changes can be detected.
import { createHash } from "node:crypto";
import type { DataModel } from "./model.js";
import { blocksAsMandatory } from "./assess.js";
import { severityRank, type Assessment, type Result, type Severity } from "./types.js";

export type Baseline = { version: 1; createdAt: string; project: string; accepted: string[]; contentHash: string };

export function makeBaseline(a: Assessment, now: Date): Baseline {
  const accepted = a.results.filter((r) => !r.mandatory && (r.status === "FAIL" || r.status === "WARNING")).map((r) => r.fingerprint).sort();
  const body = { version: 1 as const, createdAt: now.toISOString(), project: a.project, accepted };
  return { ...body, contentHash: hashOf(body) };
}

export function baselineIntact(b: Baseline): boolean {
  const { contentHash, ...body } = b;
  return hashOf(body) === contentHash;
}

function hashOf(v: unknown): string {
  return createHash("sha256").update(JSON.stringify(v)).digest("hex");
}

export type GateOptions = { failOn: Severity; failOnWarning: boolean; allowIncomplete: boolean };

export type GateDecision = {
  pass: boolean;
  /** 0 = pass, 1 = findings, 2 = incomplete assessment or configuration problem. */
  exitCode: 0 | 1 | 2;
  reasons: string[];
  newFindings: Result[];
  mandatoryFailures: Result[];
};

export function gate(a: Assessment, baseline: Baseline | null, opt: GateOptions, extraProblems: string[] = []): GateDecision {
  const reasons: string[] = [];
  const accepted = new Set(baseline?.accepted ?? []);
  const mandatoryFailures = a.results.filter(blocksAsMandatory);
  const newFindings = a.results.filter((r) =>
    !r.mandatory &&
    (r.status === "FAIL" || (opt.failOnWarning && r.status === "WARNING")) &&
    severityRank(r.severity) <= severityRank(opt.failOn) &&
    !accepted.has(r.fingerprint));
  let exitCode: 0 | 1 | 2 = 0;
  if (extraProblems.length) { reasons.push(...extraProblems); exitCode = 2; }
  if (!a.complete && !opt.allowIncomplete) { reasons.push(`Incomplete assessment: ${a.incompleteReasons.join("; ")}`); exitCode = 2; }
  if (mandatoryFailures.length) { reasons.push(`${mandatoryFailures.length} mandatory check(s) failing; baselines and exceptions can't accept these.`); if (exitCode === 0) exitCode = 1; }
  if (newFindings.length) { reasons.push(`${newFindings.length} new finding(s) at ${opt.failOn} or above not in the baseline.`); if (exitCode === 0) exitCode = 1; }
  return { pass: exitCode === 0, exitCode, reasons, newFindings, mandatoryFailures };
}

export type ResultDiff = { added: Result[]; resolved: Result[]; changed: { before: Result; after: Result }[] };

const bad = (r: Result) => r.status === "FAIL" || r.status === "WARNING" || r.status === "UNKNOWN";

export function diffResults(before: Assessment, after: Assessment): ResultDiff {
  const b = new Map(before.results.map((r) => [r.fingerprint, r]));
  const a = new Map(after.results.map((r) => [r.fingerprint, r]));
  const added: Result[] = [];
  const resolved: Result[] = [];
  const changed: { before: Result; after: Result }[] = [];
  for (const [fp, r] of a) {
    const old = b.get(fp);
    if (!old) { if (bad(r)) added.push(r); continue; }
    if (old.status !== r.status && (bad(r) || bad(old))) changed.push({ before: old, after: r });
  }
  for (const [fp, r] of b) if (!a.has(fp) && bad(r)) resolved.push(r);
  return { added, resolved, changed };
}

// ---- Schema snapshots (structure only) ----

export type Snapshot = { version: 1; createdAt: string; entities: Record<string, Record<string, string>> };

export function snapshotOf(models: DataModel[], now: Date): Snapshot {
  const entities: Snapshot["entities"] = {};
  for (const m of models.filter((x) => x.layer === "intended")) {
    for (const e of m.entities) {
      entities[e.name] = Object.fromEntries(e.fields.map((f) => [f.name, `${f.type}${f.nullable ? "" : " not null"}`]));
    }
  }
  return { version: 1, createdAt: now.toISOString(), entities };
}

export type SchemaChange = { kind: "entity-added" | "entity-removed" | "field-added" | "field-removed" | "field-changed"; entity: string; field?: string; before?: string; after?: string };

export function diffSnapshots(before: Snapshot, after: Snapshot): SchemaChange[] {
  const out: SchemaChange[] = [];
  const lower = (o: Record<string, unknown>) => new Map(Object.keys(o).map((k) => [k.toLowerCase(), k]));
  const bE = lower(before.entities);
  const aE = lower(after.entities);
  for (const [k, name] of aE) {
    if (!bE.has(k)) { out.push({ kind: "entity-added", entity: name }); continue; }
    const bf = before.entities[bE.get(k)!]!;
    const af = after.entities[name]!;
    const bF = lower(bf);
    const aF = lower(af);
    for (const [fk, fname] of aF) {
      if (!bF.has(fk)) out.push({ kind: "field-added", entity: name, field: fname, after: af[fname] });
      else if (bf[bF.get(fk)!] !== af[fname]) out.push({ kind: "field-changed", entity: name, field: fname, before: bf[bF.get(fk)!], after: af[fname] });
    }
    for (const [fk, fname] of bF) if (!aF.has(fk)) out.push({ kind: "field-removed", entity: name, field: fname, before: bf[fname] });
  }
  for (const [k, name] of bE) if (!aE.has(k)) out.push({ kind: "entity-removed", entity: name });
  return out;
}
