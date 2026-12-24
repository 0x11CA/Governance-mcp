// What people have decided about their data, as the engine sees it. Two kinds:
// - ProjectDecisions come from the project's governance.yaml: UNTRUSTED (anyone who can edit the repository).
// - TrustContext comes from a policy outside the project (admin, user or protected CI path): TRUSTED.
// The config layer parses and validates files into these shapes; the core never reads files.

export type Category =
  | "PERSONAL"
  | "SPECIAL_CATEGORY"
  | "GOVERNMENT_ID"
  | "FINANCIAL_ID"
  | "CARD_DATA"
  | "CARD_AUTH_DATA"
  | "CREDENTIAL";

export type Level = "PUBLIC" | "INTERNAL" | "CONFIDENTIAL" | "RESTRICTED";
export type Protection = "none" | "encrypted" | "hashed" | "masked" | "tokenized";
export type LegalBasis = "consent" | "contract" | "legal-obligation" | "vital-interests" | "public-task" | "legitimate-interests";

export type RetentionFilter = {
  field: string;
  op: "is-null" | "is-not-null" | "=" | "!=" | "<" | "<=" | ">" | ">=";
  value?: string | number | boolean;
};

export type RetentionPolicy = {
  days: number;
  dateField: string;
  filters: RetentionFilter[];
  basis?: string;
};

export type FieldDecision =
  | "ignore"
  | { categories?: Category[]; protection?: Protection; evidence?: string; note?: string };

export type EntityDecisions = {
  owner?: string;
  steward?: string;
  purpose?: string;
  legalBasis?: LegalBasis;
  retention?: RetentionPolicy;
  classification?: Level;
  recipients?: string[];
  crossBorder?: string;
  fields: Record<string, FieldDecision>;
};

export type Attestation = {
  rule: string;
  target: string;
  /** What was checked and how, e.g. "UPDATE on AuditLog refused in staging test run". */
  statement: string;
  evidence: string;
  date: string;
};

export type ExceptionRequest = {
  id: string;
  rule: string;
  target: string;
  reason: string;
  expires?: string;
};

export type RuleOverride = "off" | { severity: "critical" | "high" | "medium" | "low" | "info" };

export type ScopeFacts = {
  jurisdictions?: string[];
  industries?: string[];
  processesCardData?: boolean;
  servesEuResidents?: boolean;
  /** Proposed decisions for named standards, each with a reason. Untrusted. */
  proposals: Record<string, { decision: "applicable" | "not-applicable"; reason: string }>;
};

export type OrgControl = { status: "done" | "partial" | "not-started" | "not-applicable"; evidence?: string; owner?: string };

export type CustomRule = {
  id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  obligation: "internal-policy" | "framework";
  refs: { standard: string; ref: string; topic: string }[];
  select: {
    entities?: string[];
    hasCategory?: Category[];
    minLevel?: Level;
    fields?: string[];
    fieldCategory?: Category[];
  };
  require: {
    entityHasField?: string;
    entityHasComment?: boolean;
    fieldHasComment?: boolean;
    fieldNotNull?: boolean;
    fieldTypeIn?: string[];
    decision?: ("owner" | "purpose" | "legalBasis" | "retention" | "classification")[];
    protectionDeclared?: Protection[];
  };
  remediation: { summary: string; steps: string[] };
};

export type ProjectDecisions = {
  project: string;
  scope: ScopeFacts;
  tenant?: { field: string; rootEntity?: string; exempt: string[] };
  auditEntity?: string;
  ignoreEntities: string[];
  /** Decisions per entity after defaults → domain → entity are merged. Lookup is case-insensitive. */
  entities: Record<string, EntityDecisions>;
  defaults: Omit<EntityDecisions, "fields">;
  domains: { name: string; patterns: string[]; decisions: Omit<EntityDecisions, "fields"> }[];
  attestations: Attestation[];
  exceptions: ExceptionRequest[];
  ruleOverrides: Record<string, RuleOverride>;
  controls: Record<string, OrgControl>;
  customRules: CustomRule[];
};

export type ExceptionApproval = {
  id: string;
  rule: string;
  target: string;
  approvedBy: string;
  approvedOn: string;
  expires: string | null;
  reason: string;
};

export type ScopeApproval = {
  standard: string;
  decision: "applicable" | "not-applicable";
  reason: string;
  approvedBy: string;
  date: string;
};

/**
 * A classification or protection confirmed in the trust store. Mandatory rules accept removals of categories
 * ("this token is not a credential") and protection claims ("hashed with Argon2id") only from here.
 */
export type FieldApproval = {
  entity: string;
  field: string;
  categories?: Category[];
  protection?: Protection;
  evidence: string;
  approvedBy: string;
  date: string;
};

export type TrustContext = {
  /** Where the trust came from, for reports ("admin policy", "user policy", "CI policy", "none"). */
  origin: string;
  /** Extra mandatory rules from the admin policy. The built-in set is always mandatory too. */
  extraMandatoryRules: string[];
  exceptionApprovals: ExceptionApproval[];
  scopeApprovals: ScopeApproval[];
  fieldApprovals: FieldApproval[];
};

export const NO_TRUST: TrustContext = { origin: "none", extraMandatoryRules: [], exceptionApprovals: [], scopeApprovals: [], fieldApprovals: [] };

export function emptyDecisions(project: string): ProjectDecisions {
  return {
    project,
    scope: { proposals: {} },
    ignoreEntities: [],
    entities: {},
    defaults: {},
    domains: [],
    attestations: [],
    exceptions: [],
    ruleOverrides: {},
    controls: {},
    customRules: [],
  };
}

/** "*" matches any run of characters; case-insensitive. Only globs are accepted from configuration (no regex). */
export function globMatch(pattern: string, value: string): boolean {
  const re = new RegExp(`^${pattern.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "i");
  return re.test(value);
}

/** Merged decisions for one entity: defaults, then the first matching domain, then the entity's own entry. */
export function decisionsFor(d: ProjectDecisions, entity: string): EntityDecisions & { domain: string | null } {
  const out: EntityDecisions & { domain: string | null } = { ...clean(d.defaults), fields: {}, domain: null };
  const dom = d.domains.find((x) => x.patterns.some((p) => globMatch(p, entity)));
  if (dom) {
    Object.assign(out, clean(dom.decisions));
    out.domain = dom.name;
  }
  const own = Object.entries(d.entities).find(([k]) => k.toLowerCase() === entity.toLowerCase())?.[1];
  if (own) {
    const { fields, ...rest } = own;
    Object.assign(out, clean(rest));
    out.fields = fields ?? {};
  }
  return out;
}

export function fieldDecision(dec: EntityDecisions, field: string): FieldDecision | undefined {
  return Object.entries(dec.fields).find(([k]) => k.toLowerCase() === field.toLowerCase())?.[1];
}

function clean<T extends object>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}
