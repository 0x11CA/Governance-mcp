// Builds assessments straight from SQL text and decisions, without files, config or a database.
import { assess } from "../../src/core/assess.js";
import { emptyDecisions, NO_TRUST, type ProjectDecisions, type TrustContext } from "../../src/core/decisions.js";
import type { DataModel, LiveObservations } from "../../src/core/model.js";
import type { Assessment, Result } from "../../src/core/types.js";
import { newState, parseFile } from "../../src/sources/mysql-ddl/parser.js";

export const NOW = new Date("2026-12-24T12:00:00Z");

export function modelOf(sql: string, layer: "intended" | "deployed" = "intended", sourceId = "design"): DataModel {
  const st = newState();
  parseFile(sql, "schema.sql", sourceId, st);
  return {
    sourceId,
    engine: "mysql",
    layer,
    capabilities: ["fields", "comments", "primaryKeys", "relations", "indexes", "triggers", "charset"],
    entities: st.entities,
    diagnostics: st.diagnostics,
  };
}

export function decisions(patch: Partial<ProjectDecisions> = {}): ProjectDecisions {
  return { ...emptyDecisions("Test"), ...patch };
}

export function run(opts: { sql?: string; models?: DataModel[]; d?: Partial<ProjectDecisions>; trust?: Partial<TrustContext>; live?: LiveObservations[]; now?: Date; incomplete?: string[] }): Assessment {
  return assess({
    project: "Test",
    models: opts.models ?? (opts.sql !== undefined ? [modelOf(opts.sql)] : []),
    live: opts.live ?? [],
    decisions: decisions(opts.d),
    trust: { ...NO_TRUST, ...opts.trust },
    now: opts.now ?? NOW,
    toolVersion: "test",
    incompleteReasons: opts.incomplete ?? [],
  });
}

export function find(a: Assessment, ruleId: string, target?: string): Result[] {
  return a.results.filter((r) => r.ruleId === ruleId && (target === undefined || r.target.toLowerCase() === target.toLowerCase()));
}

export function one(a: Assessment, ruleId: string, target: string): Result {
  const r = find(a, ruleId, target);
  if (r.length !== 1) throw new Error(`expected one ${ruleId} for ${target}, got ${r.length}: ${a.results.filter((x) => x.ruleId === ruleId).map((x) => `${x.target}=${x.status}`).join(", ")}`);
  return r[0]!;
}

/** All standards in scope, approved by the trust store, so scope never hides a status. */
export const ALL_IN_SCOPE: Partial<TrustContext> = {
  scopeApprovals: ["pdpl", "pdpl-er", "gdpr", "pci-dss", "owasp-asvs", "iso27001", "dama"].map((standard) => ({ standard, decision: "applicable" as const, reason: "test", approvedBy: "Test Approver", date: "2026-12-01" })),
};
