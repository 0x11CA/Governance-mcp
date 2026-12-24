// Formatting of review_schema_change results, shared by the CLI and the MCP server.
import type { reviewChange } from "./index.js";
import { cleanText } from "../core/report/sanitize.js";
import { REFS_NOTE, refLabel } from "../core/report/refs.js";

export function reviewJson(r: Awaited<ReturnType<typeof reviewChange>>) {
  type R = { ruleId: string; target: string; status: string; severity: string; message: string; mandatory: boolean; standards: { standard: string; ref: string; verified: boolean }[] };
  const brief = (x: R) => ({ ruleId: x.ruleId, target: cleanText(x.target), status: x.status, severity: x.severity, mandatory: x.mandatory, message: cleanText(x.message, 500), references: x.standards.map(refLabel) });
  return {
    blocking: r.blocking,
    decisionsNeeded: r.decisionsNeeded,
    proposalDiagnostics: r.proposalDiagnostics,
    added: r.diff.added.map(brief),
    resolved: r.diff.resolved.map(brief),
    changed: r.diff.changed.map((c) => ({ before: brief(c.before), after: brief(c.after) })),
    remediation: Object.fromEntries([...r.diff.added, ...r.diff.changed.map((c) => c.after)].filter((x) => x.status === "FAIL" || x.status === "WARNING").map((x) => [x.ruleId, { summary: x.remediation.summary, example: x.remediation.example }])),
  };
}

export function reviewMarkdown(r: Awaited<ReturnType<typeof reviewChange>>): string {
  const j = reviewJson(r);
  const L = ["# Review of the proposed schema change", "", "> The proposal was parsed, not executed. This is an automated review of technical evidence, not a compliance certification.", "", REFS_NOTE, ""];
  L.push(j.blocking.length ? `## ❌ Blocking (${j.blocking.length})` : "## No blocking issues", ...j.blocking.map((b) => `- ${b}`), "");
  if (j.proposalDiagnostics.length) L.push("## Parts of the proposal that couldn't be read", ...j.proposalDiagnostics.map((d) => `- ${d}`), "");
  if (j.decisionsNeeded.length) L.push("## Governance decisions needed", ...j.decisionsNeeded.map((d) => `- ${d}`), "");
  L.push(`## New findings (${j.added.length})`, ...j.added.map((a) => `- ${a.status} ${a.severity}${a.mandatory ? " (mandatory)" : ""} ${a.ruleId} \`${a.target}\`: ${a.message}${a.references.length ? ` References: ${a.references.join("; ")}.` : ""}`), "");
  L.push(`## Resolved (${j.resolved.length})`, ...j.resolved.map((a) => `- ${a.ruleId} \`${a.target}\``), "");
  if (j.changed.length) L.push(`## Changed (${j.changed.length})`, ...j.changed.map((c) => `- ${c.after.ruleId} \`${c.after.target}\`: ${c.before.status} → ${c.after.status}`), "");
  const rem = Object.entries(j.remediation);
  if (rem.length) L.push("## How to fix", ...rem.map(([id, x]) => `- ${id}: ${x.summary}${x.example ? `\n\n  \`\`\`text\n  ${x.example.replace(/\n/g, "\n  ")}\n  \`\`\`` : ""}`));
  return L.join("\n");
}

