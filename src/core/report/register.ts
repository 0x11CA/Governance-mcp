// DRAFT record of processing and DPIA outline. They gather what the project has declared and what
// the tool found; a person must review, complete and approve them.
import { decisionsFor, type ProjectDecisions } from "../decisions.js";
import type { EntityClass } from "../classify.js";
import type { Assessment } from "../types.js";
import { mdEscape } from "./sanitize.js";
import { redact } from "./redact.js";

export const DRAFT_BANNER =
  "**DRAFT — requires review by the Data Protection Officer or legal counsel. Not legal advice.** Generated from declarations in governance.yaml and indicators in the schema; indicators may be wrong.";

const ORG_CONTROLS: [string, string][] = [
  ["pdpl-er:Art. 34-36", "Personal data protection officer appointed and published"],
  ["pdpl-er:Art. 16-20", "Process for data subject requests (access, deletion, copy, transfer)"],
  ["pdpl-er:Art. 30-33", "Breach response: notify within 72 hours, inform data subjects, keep breach records"],
  ["pdpl-er:Art. 37-40", "Assessment and conditions for transfers outside Oman"],
  ["gdpr:Art. 33", "Breach notification to the supervisory authority (GDPR)"],
  ["gdpr:Art. 35", "Data protection impact assessment where required (GDPR)"],
];

export function toRegister(a: Assessment, classes: EntityClass[], d: ProjectDecisions): string {
  const L: string[] = [];
  L.push(`# Record of processing activities — ${mdEscape(a.project)}`, "", DRAFT_BANNER, "", `Generated ${a.generatedAt}.`, "");
  const personal = classes.filter((c) => c.holdsPersonalData);
  L.push(`## Processing (${personal.length} entities with personal data)`, "");
  L.push("| Entity | Categories | Level | Owner | Purpose | Legal basis | Retention | Protection of restricted fields | Recipients | Outside the country |");
  L.push("|---|---|---|---|---|---|---|---|---|---|");
  for (const c of personal) {
    const dec = decisionsFor(d, c.entity);
    const restricted = c.fields.filter((f) => f.level === "RESTRICTED");
    const prot = restricted.map((f) => `${mdEscape(f.field)}: ${f.protection ? `${f.protection.value} (${f.protection.basis})` : "none recorded"}`).join("; ") || "—";
    L.push(`| ${mdEscape(c.entity)} | ${c.categories.join(", ")} | ${c.level} (${c.levelBasis}) | ${mdEscape(dec.owner ?? "❓ not recorded")} | ${mdEscape(dec.purpose ?? "❓ not recorded")} | ${dec.legalBasis ?? "❓ not recorded"} | ${dec.retention ? `${dec.retention.days} days from ${mdEscape(dec.retention.dateField)}` : "❓ not recorded"} | ${prot} | ${mdEscape((dec.recipients ?? []).join(", ") || "❓")} | ${mdEscape(dec.crossBorder ?? "❓")} |`);
  }
  L.push("", "## Organisational controls (manual; the tool can't verify these)", "");
  for (const [id, label] of ORG_CONTROLS) {
    const c = d.controls[id];
    L.push(`- [${c?.status === "done" ? "x" : " "}] ${label} (${id})${c ? ` — project records "${c.status}"${c.evidence ? `, evidence: ${mdEscape(c.evidence)}` : ""}` : " — not recorded"}`);
  }
  return redact(L.join("\n")) + "\n";
}

export function toDpia(a: Assessment, classes: EntityClass[], d: ProjectDecisions): string {
  const L: string[] = [];
  L.push(`# Data protection impact assessment (outline) — ${mdEscape(a.project)}`, "", DRAFT_BANNER, "");
  L.push("## 1. Description of the processing", "");
  for (const c of classes.filter((x) => x.holdsPersonalData)) {
    const dec = decisionsFor(d, c.entity);
    L.push(`- **${mdEscape(c.entity)}**: ${c.categories.join(", ")}; purpose: ${mdEscape(dec.purpose ?? "to be completed")}; legal basis: ${dec.legalBasis ?? "to be completed"}.`);
  }
  L.push("", "## 2. Necessity and proportionality", "", "To be completed by the controller: why each category is needed, and whether less data would do (data minimisation).", "");
  L.push("## 3. Risks found by the technical assessment", "");
  const risks = a.results.filter((r) => (r.status === "FAIL" || r.status === "WARNING") && ["critical", "high"].includes(r.severity));
  if (!risks.length) L.push("No high or critical technical findings. Technical findings are only part of the risk picture.");
  for (const r of risks.slice(0, 100)) L.push(`- ${r.status} ${r.severity} ${r.ruleId} \`${mdEscape(r.target)}\`: ${mdEscape(r.message, 300)}`);
  L.push("", "## 4. Measures", "", "Declared protections and controls (from governance.yaml). Declarations are not verified by the tool.", "");
  for (const c of classes) for (const f of c.fields) if (f.protection?.basis === "declared") L.push(`- ${mdEscape(c.entity)}.${mdEscape(f.field)}: ${f.protection.value}`);
  L.push("", "## 5. Residual risk and sign-off", "", "- Residual risk: to be assessed", "- DPO opinion: to be recorded", "- Approved by / date: to be recorded");
  return redact(L.join("\n")) + "\n";
}
