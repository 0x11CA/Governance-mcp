// How a rule is defined and what it sees. Rules are pure functions over the merged data model and decisions.
import type { Capability, DataModel, Entity, Layer, LiveObservations, SourceLocation } from "../model.js";
import type { Category, ProjectDecisions, TrustContext } from "../decisions.js";
import type { EntityClass } from "../classify.js";
import type { Basis, Confidence, Evidence, Remediation, Severity, Status } from "../types.js";

/** An entity as the rules see it: the deployed version when a live source has it, else the design. */
export type MergedEntity = Entity & {
  origin: { layer: Exclude<Layer, "behaviour">; basis: Basis; sourceId: string };
  /** Where the trigger list came from (it can come from design files when the live source can't see triggers). */
  triggerOrigin: { layer: Exclude<Layer, "behaviour">; basis: Basis; sourceId: string } | null;
  ignoredByProject: boolean;
};

export type RuleContext = {
  decisions: ProjectDecisions;
  trust: TrustContext;
  entities: MergedEntity[];
  classes: Map<string, EntityClass>;
  models: DataModel[];
  live: LiveObservations[];
  /** Capabilities available from at least one source. */
  capabilities: Set<Capability>;
  now: Date;
  /** Mandatory rule ids (built-in + admin policy). */
  mandatory: Set<string>;
};

/** What a rule returns per target; the engine adds ids, standards, scope, exceptions and fingerprints. */
export type Draft = {
  target: string;
  status: Status;
  severity?: Severity;
  confidence: Confidence;
  message: string;
  evidence: Evidence[];
  remediation?: Partial<Remediation>;
  untrustedClaim?: boolean;
};

export type RuleDef = {
  id: string;
  title: string;
  severity: Severity;
  /** Catalog control ids (see src/standards/catalog.ts). */
  controls: string[];
  /** Capabilities the rule needs. Missing → UNKNOWN for every target the rule would look at. */
  needs?: Capability[];
  remediation: Remediation;
  evaluate(ctx: RuleContext): Draft[];
};

export const BUILTIN_MANDATORY = ["SEC-001", "SEC-006", "SEC-007", "PCI-001", "PCI-002"];

export function classOf(ctx: RuleContext, entity: string): EntityClass | undefined {
  return ctx.classes.get(entity.toLowerCase());
}

export function entityEvidence(e: MergedEntity, detail: string, location?: SourceLocation): Evidence {
  return { layer: e.origin.layer, basis: e.origin.basis, detail, location: location ?? e.location };
}

export function declared(detail: string, layer: Layer = "intended"): Evidence {
  return { layer, basis: "declared", detail };
}

export function inferred(detail: string, location?: SourceLocation): Evidence {
  return { layer: "intended", basis: "inferred", detail, location };
}

/** Entities the project hasn't asked to ignore. Mandatory rules use ctx.entities directly (ignore can't hide them). */
export function inScope(ctx: RuleContext): MergedEntity[] {
  return ctx.entities.filter((e) => !e.ignoredByProject);
}

/**
 * Categories of a field for MANDATORY rules: the project may add categories but not remove them; a removal
 * counts only when it is approved in the trust store.
 */
export function mandatoryCategories(ctx: RuleContext, entity: string, field: string): { categories: Category[]; removedByProject: Category[]; trusted: boolean } {
  const fc = classOf(ctx, entity)?.fields.find((f) => f.field === field);
  const approval = ctx.trust.fieldApprovals.find((a) => a.entity.toLowerCase() === entity.toLowerCase() && a.field.toLowerCase() === field.toLowerCase() && a.categories);
  if (approval?.categories) return { categories: approval.categories, removedByProject: [], trusted: true };
  if (!fc) return { categories: [], removedByProject: [], trusted: false };
  const inferredCats = fc.inferredCategories;
  const union = [...new Set([...fc.categories, ...inferredCats])];
  const removed = inferredCats.filter((c) => !fc.categories.includes(c));
  return { categories: union, removedByProject: removed, trusted: false };
}

export const fieldTarget = (entity: string, field: string) => `${entity}.${field}`;
