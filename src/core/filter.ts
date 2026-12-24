// Narrowing an assessment to some rules or targets, so large projects can be read in parts. The summary counts and
// coverage still describe the whole project; `filter` records what was left out.
import { globMatch } from "./decisions.js";
import type { Assessment } from "./types.js";

export type ResultFilter = { rules?: string[]; target?: string };

export function filterAssessment(a: Assessment, f: ResultFilter): Assessment {
  const rules = f.rules?.map((r) => r.toUpperCase());
  if (!rules?.length && !f.target) return a;
  const results = a.results.filter((r) =>
    (!rules?.length || rules.includes(r.ruleId.toUpperCase())) &&
    (!f.target || globMatch(f.target, r.target)));
  return { ...a, results, filter: { rules: rules ?? [], target: f.target ?? null, shown: results.length, total: a.results.length } };
}
