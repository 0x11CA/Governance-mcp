// Scope decisions: applicable, not applicable or undetermined, always with a reason and a source.
// The project's facts and proposals are untrusted: they can make a standard applicable, and propose that a
// framework doesn't apply, but laws, regulations and industry standards become not-applicable only with a
// trusted approval.
import { STANDARDS } from "../standards/catalog.js";
import type { ProjectDecisions, TrustContext } from "./decisions.js";
import type { ScopeDecision } from "./types.js";

export function decideScope(d: ProjectDecisions, trust: TrustContext): ScopeDecision[] {
  const f = d.scope;
  const juris = (f.jurisdictions ?? []).map((j) => j.toUpperCase());
  return STANDARDS.map((s): ScopeDecision => {
    const approved = trust.scopeApprovals.find((a) => a.standard === s.id);
    if (approved) return { standard: s.id, decision: approved.decision, reason: approved.reason, source: "trusted-approval", decidedBy: approved.approvedBy, date: approved.date };

    // Facts that make a standard applicable (the project can always widen scope).
    if ((s.id === "pdpl" || s.id === "pdpl-er") && juris.includes("OM")) return proposal(s.id, "applicable", "The project declares processing in Oman (jurisdictions: OM).");
    if (s.id === "gdpr" && (juris.includes("EU") || f.servesEuResidents === true)) return proposal(s.id, "applicable", juris.includes("EU") ? "The project declares processing in the EU (jurisdictions: EU)." : "The project declares it serves EU residents.");
    if (s.id === "pci-dss" && f.processesCardData === true) return proposal(s.id, "applicable", "The project declares it stores, processes or transmits card data.");

    const p = f.proposals[s.id];
    if (p?.decision === "applicable") return proposal(s.id, "applicable", p.reason);
    if (p?.decision === "not-applicable") {
      if (s.obligation === "framework" || s.obligation === "internal-policy") return proposal(s.id, "not-applicable", p.reason);
      return { standard: s.id, decision: "undetermined", reason: `The project proposes "not applicable" (${p.reason}); a ${s.obligation} needs a trusted approval for that.`, source: "project-proposal" };
    }

    // Facts that point away from a legal obligation still leave it undetermined until approved.
    if ((s.id === "pdpl" || s.id === "pdpl-er") && juris.length) return { standard: s.id, decision: "undetermined", reason: "Oman is not among the declared jurisdictions; confirm with a trusted scope approval.", source: "project-proposal" };
    if (s.id === "gdpr" && f.servesEuResidents === false && !juris.includes("EU")) return { standard: s.id, decision: "undetermined", reason: "The project says it doesn't serve EU residents; confirm with a trusted scope approval.", source: "project-proposal" };
    if (s.id === "pci-dss" && f.processesCardData === false) return { standard: s.id, decision: "undetermined", reason: "The project says it handles no card data; confirm with a trusted scope approval.", source: "project-proposal" };
    return { standard: s.id, decision: "undetermined", reason: "No decision recorded.", source: "default" };
  });
}

function proposal(standard: string, decision: "applicable" | "not-applicable", reason: string): ScopeDecision {
  return { standard, decision, reason, source: "project-proposal" };
}
