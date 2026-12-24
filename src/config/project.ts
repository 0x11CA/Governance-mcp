// governance.yaml: the project's own decisions. UNTRUSTED: it can name sources and record decisions,
// but it can't define connections, credentials, approvals, mandatory checks or baselines.
import { parse } from "yaml";
import { z } from "zod";
import type { CustomRule, ProjectDecisions } from "../core/decisions.js";
import { listYamlFiles } from "./yaml-files.js";
import { readSmallFile } from "./paths.js";

export const CONFIG_FILE = "governance.yaml";

const name = z.string().min(1).max(128).regex(/^[A-Za-z0-9_$.*\-[\]]+$/, "letters, digits, _ $ . - [ ] and * only");
const text = z.string().max(2000);
const CATEGORY = z.enum(["PERSONAL", "SPECIAL_CATEGORY", "GOVERNMENT_ID", "FINANCIAL_ID", "CARD_DATA", "CARD_AUTH_DATA", "CREDENTIAL"]);
const LEVEL = z.enum(["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]);
const PROTECTION = z.enum(["none", "encrypted", "hashed", "masked", "tokenized"]);
const LEGAL = z.enum(["consent", "contract", "legal-obligation", "vital-interests", "public-task", "legitimate-interests"]);
const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "YYYY-MM-DD");
const SEVERITY = z.enum(["critical", "high", "medium", "low", "info"]);

const retention = z.object({
  days: z.number().int().positive().max(36500),
  dateField: name,
  filters: z.array(z.object({
    field: name,
    op: z.enum(["is-null", "is-not-null", "=", "!=", "<", "<=", ">", ">="]),
    value: z.union([z.string().max(200), z.number(), z.boolean()]).optional(),
  }).strict()).max(10).default([]),
  basis: text.optional(),
}).strict();

const decisions = {
  owner: text.optional(),
  steward: text.optional(),
  purpose: text.optional(),
  legalBasis: LEGAL.optional(),
  retention: retention.optional(),
  classification: LEVEL.optional(),
  recipients: z.array(text).max(50).optional(),
  crossBorder: text.optional(),
};

const fieldDecision = z.union([
  z.literal("ignore"),
  z.object({ categories: z.array(CATEGORY).optional(), protection: PROTECTION.optional(), evidence: text.optional(), note: text.optional() }).strict(),
]);

const fileSource = z.object({ id: name, type: z.literal("mysql-ddl"), paths: z.array(z.string().min(1).max(500)).min(1).max(50) }).strict();
const liveSource = z.object({ id: name, type: z.literal("mysql-live"), profile: name }).strict();

const customRule = z.object({
  id: z.string().regex(/^[A-Z][A-Z0-9]{1,9}-\d{3}$/, "like ORG-001"),
  title: text,
  severity: SEVERITY,
  obligation: z.enum(["internal-policy", "framework"]).default("internal-policy"),
  refs: z.array(z.object({ standard: z.string().max(64), ref: z.string().max(64), topic: text }).strict()).max(20).default([]),
  select: z.object({
    entities: z.array(name).optional(),
    hasCategory: z.array(CATEGORY).optional(),
    minLevel: LEVEL.optional(),
    fields: z.array(name).optional(),
    fieldCategory: z.array(CATEGORY).optional(),
  }).strict(),
  require: z.object({
    entityHasField: name.optional(),
    entityHasComment: z.boolean().optional(),
    fieldHasComment: z.boolean().optional(),
    fieldNotNull: z.boolean().optional(),
    fieldTypeIn: z.array(z.string().max(64)).optional(),
    decision: z.array(z.enum(["owner", "purpose", "legalBasis", "retention", "classification"])).optional(),
    protectionDeclared: z.array(PROTECTION).optional(),
  }).strict().refine((r) => Object.keys(r).length > 0, "at least one requirement"),
  remediation: z.object({ summary: text, steps: z.array(text).max(10).default([]) }).strict(),
}).strict();

export const projectSchema = z.object({
  version: z.literal(1),
  project: z.string().min(1).max(200),
  sources: z.array(z.discriminatedUnion("type", [fileSource, liveSource])).min(1).max(10),
  scope: z.object({
    jurisdictions: z.array(z.string().regex(/^[A-Z]{2}$/, "ISO country code or EU")).optional(),
    industries: z.array(z.string().max(64)).optional(),
    processesCardData: z.boolean().optional(),
    servesEuResidents: z.boolean().optional(),
    standards: z.record(z.string(), z.object({ decision: z.enum(["applicable", "not-applicable"]), reason: z.string().min(5).max(500) }).strict()).default({}),
  }).strict().default({ standards: {} }),
  tenant: z.object({ field: name, rootEntity: name.optional(), exempt: z.array(name).default([]) }).strict().optional(),
  auditEntity: name.optional(),
  ignoreEntities: z.array(name).max(200).default([]),
  defaults: z.object(decisions).strict().default({}),
  domains: z.record(z.string().max(64), z.object({ ...decisions, entities: z.array(name).min(1) }).strict()).default({}),
  entities: z.record(name, z.object({ ...decisions, fields: z.record(name, fieldDecision).optional() }).strict()).default({}),
  attestations: z.array(z.object({ rule: z.string().max(32), target: z.string().max(256), statement: text, evidence: text, date }).strict()).max(500).default([]),
  exceptions: z.array(z.object({ id: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/), rule: z.string().max(32), target: z.string().max(256), reason: z.string().min(10).max(1000), expires: date.optional() }).strict()).max(500).default([]),
  rules: z.record(z.string().max(32), z.union([z.literal("off"), z.object({ severity: SEVERITY }).strict()])).default({}),
  customRules: z.array(customRule).max(200).default([]),
  customRuleFiles: z.array(z.string().max(500)).max(50).default([]),
  controls: z.record(z.string().max(64), z.object({ status: z.enum(["done", "partial", "not-started", "not-applicable"]), evidence: text.optional(), owner: text.optional() }).strict()).default({}),
}).strict();

export type ProjectConfig = z.infer<typeof projectSchema>;

const BUILTIN_PREFIXES = /^(GOV|SEC|PRIV|PCI|DQ|CON|CFG|RET|INC)-/;

export class ConfigError extends Error {}

export function formatZod(err: z.ZodError, file: string): string {
  return `${file} is not valid:\n${err.issues.slice(0, 20).map((i) => `  - ${i.path.join(".") || "(root)"}: ${i.message}`).join("\n")}`;
}

export async function loadProjectConfig(root: string): Promise<{ config: ProjectConfig; decisions: ProjectDecisions }> {
  let raw: unknown;
  try { raw = parse(await readSmallFile(root, CONFIG_FILE), { maxAliasCount: 50 }); }
  catch (err) { throw new ConfigError(`Can't read ${CONFIG_FILE}: ${(err as Error).message}`); }
  const r = projectSchema.safeParse(raw);
  if (!r.success) throw new ConfigError(formatZod(r.error, CONFIG_FILE));
  const config = r.data;
  const custom: CustomRule[] = [...config.customRules];
  for (const file of await listYamlFiles(root, config.customRuleFiles)) {
    const parsed = z.array(customRule).max(200).safeParse(parse(file.text, { maxAliasCount: 50 }));
    if (!parsed.success) throw new ConfigError(formatZod(parsed.error, file.rel));
    custom.push(...parsed.data);
  }
  const ids = new Set<string>();
  for (const c of custom) {
    if (BUILTIN_PREFIXES.test(c.id)) throw new ConfigError(`Custom rule ${c.id}: the prefixes GOV, SEC, PRIV, PCI, DQ, CON, CFG, RET and INC are reserved for built-in rules.`);
    if (ids.has(c.id)) throw new ConfigError(`Custom rule ${c.id} is defined twice.`);
    ids.add(c.id);
  }
  const ids2 = new Set<string>();
  for (const s of config.sources) { if (ids2.has(s.id)) throw new ConfigError(`Source id ${s.id} is used twice.`); ids2.add(s.id); }
  return { config, decisions: toDecisions(config, custom) };
}

function toDecisions(c: ProjectConfig, customRules: CustomRule[]): ProjectDecisions {
  return {
    project: c.project,
    scope: { jurisdictions: c.scope.jurisdictions, industries: c.scope.industries, processesCardData: c.scope.processesCardData, servesEuResidents: c.scope.servesEuResidents, proposals: c.scope.standards },
    tenant: c.tenant,
    auditEntity: c.auditEntity,
    ignoreEntities: c.ignoreEntities,
    entities: Object.fromEntries(Object.entries(c.entities).map(([k, v]) => [k, { ...v, fields: v.fields ?? {} }])),
    defaults: c.defaults,
    domains: Object.entries(c.domains).map(([n, d]) => { const { entities, ...rest } = d; return { name: n, patterns: entities, decisions: rest }; }),
    attestations: c.attestations,
    exceptions: c.exceptions,
    ruleOverrides: c.rules,
    controls: c.controls,
    customRules,
  };
}
