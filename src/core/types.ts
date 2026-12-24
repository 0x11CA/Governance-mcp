// Shapes of an assessment: results, evidence, scope decisions. Shared by the engine, reports, CLI and MCP.
import type { Layer, SourceLocation } from "./model.js";

export type Status = "PASS" | "FAIL" | "WARNING" | "UNKNOWN" | "NOT_APPLICABLE" | "EXCEPTION";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const severityRank = (s: Severity): number => SEVERITIES.indexOf(s);

/**
 * How a piece of evidence is known.
 * - catalog / ddl / observed: VERIFIED facts (read from a running database, a design file, or seen on a connection)
 * - declared: a person's statement in configuration
 * - inferred: names, types or comments suggest it; never proof
 */
export type Basis = "catalog" | "ddl" | "observed" | "declared" | "inferred";

export type Evidence = {
  layer: Layer;
  basis: Basis;
  /** Plain description. Metadata quoted in it has been sanitised. */
  detail: string;
  location?: SourceLocation;
};

export const isVerified = (e: Evidence) => e.basis === "catalog" || e.basis === "ddl" || e.basis === "observed";

export type Obligation = "law" | "regulation" | "industry-standard" | "framework" | "internal-policy";

export type StandardRef = {
  standard: string;
  ref: string;
  topic: string;
  obligation: Obligation;
  verified: boolean;
};

export type Remediation = { summary: string; steps: string[]; example?: string };

export type Result = {
  ruleId: string;
  title: string;
  target: string;
  status: Status;
  severity: Severity;
  confidence: Confidence;
  mandatory: boolean;
  message: string;
  evidence: Evidence[];
  standards: StandardRef[];
  remediation: Remediation;
  /** The status before scope or exception handling changed it (e.g. FAIL hidden behind UNKNOWN scope). */
  underlyingStatus?: Status;
  exception?: { id: string; approvedBy: string; expires: string | null; reason: string };
  /**
   * The result rests on a claim from the untrusted project config that weakens a mandatory check (a category
   * removed, a protection declared) without trusted approval. Such results block the CI gate.
   */
  untrustedClaim?: boolean;
  /** Stable id for baselines: ruleId + target. */
  fingerprint: string;
};

export type ScopeDecisionValue = "applicable" | "not-applicable" | "undetermined";

export type ScopeDecision = {
  standard: string;
  decision: ScopeDecisionValue;
  reason: string;
  /** Who made the decision: the project (a proposal, untrusted), the trust store, or the default. */
  source: "default" | "project-proposal" | "trusted-approval";
  decidedBy?: string;
  date?: string;
};

export type Coverage = {
  control: string;
  standard: string;
  ref: string;
  topic: string;
  obligation: Obligation;
  verifiedReference: boolean;
  state: "verified" | "declared-only" | "unverified" | "undetermined-scope" | "out-of-scope";
  failing: number;
  automated: boolean;
  note?: string;
};

export type Assessment = {
  schemaVersion: "1.0";
  tool: { name: "governance-mcp"; version: string };
  project: string;
  generatedAt: string;
  complete: boolean;
  incompleteReasons: string[];
  sources: { id: string; engine: string; layer: Layer | "intended" | "deployed"; entities: number }[];
  scope: ScopeDecision[];
  results: Result[];
  coverage: Coverage[];
  summary: Record<Status, number> & { mandatoryFailures: number };
  disclaimer: string;
  /** Present when the results were narrowed to some rules or targets; summary and coverage still cover everything. */
  filter?: { rules: string[]; target: string | null; shown: number; total: number };
};

export const DISCLAIMER =
  "This is an automated assessment of technical evidence. It is not a certification of compliance and not legal advice.";

export function fingerprintOf(ruleId: string, target: string): string {
  return `${ruleId}|${target.toLowerCase()}`;
}
