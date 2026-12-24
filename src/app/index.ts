// The application layer: loads config, trusted policy and sources, then calls the pure core. The CLI and the MCP
// server both call these functions, so they produce the same assessment.
import { stringify } from "yaml";
import { assess, mergeEntities } from "../core/assess.js";
import { classifyEntity, type EntityClass } from "../core/classify.js";
import { emptyDecisions, NO_TRUST, type ProjectDecisions } from "../core/decisions.js";
import type { DataModel, LiveObservations } from "../core/model.js";
import type { Assessment } from "../core/types.js";
import { diffResults, diffSnapshots, snapshotOf, type ResultDiff, type SchemaChange, type Snapshot } from "../core/baseline.js";
import { refLabel } from "../core/report/refs.js";
import { cleanText } from "../core/report/sanitize.js";
import { loadProjectConfig, type ProjectConfig } from "../config/project.js";
import { loadPolicy } from "../config/policy.js";
import { listSqlFiles, resolveInside, resolveProject, readSmallFile } from "../config/paths.js";
import { FILE_ADAPTERS } from "../sources/adapter.js";
import "../sources/mysql-ddl/adapter.js";
import { loadMysqlLive } from "../sources/mysql-live/adapter.js";
import { STANDARDS, CONTROLS } from "../standards/catalog.js";
import { BUILTIN_RULES } from "../core/assess.js";
import { BUILTIN_MANDATORY } from "../core/rules/rule.js";
import { VERSION } from "./version.js";

export type RunOptions = {
  project: string;
  allowedRoots: string[];
  policyFile?: string;
  approvalsFile?: string;
  /** Use the project's live sources (needs a trusted profile and a person's authorisation). */
  live?: boolean;
  /** Ask for counts-only retention checks on live sources (needs profile permission and authorisation). */
  retentionCounts?: boolean;
  sessionAuthorised?: Set<"connect" | "retention-counts">;
  now?: Date;
};

export type RunResult = {
  root: string;
  assessment: Assessment;
  config: ProjectConfig;
  decisions: ProjectDecisions;
  models: DataModel[];
  classes: EntityClass[];
  notes: string[];
  trustOrigin: string;
};

export async function loadSources(root: string, config: ProjectConfig, decisions: ProjectDecisions, o: RunOptions, now: Date) {
  const models: DataModel[] = [];
  const live: LiveObservations[] = [];
  const incomplete: string[] = [];
  const notes: string[] = [];
  const pol = await loadPolicy({ projectRoots: [root], policyFile: o.policyFile, approvalsFile: o.approvalsFile });
  notes.push(...pol.problems.map((p) => `Trusted policy: ${p}`));
  for (const s of config.sources) {
    if (s.type === "mysql-live") {
      if (!o.live) { notes.push(`Live source "${s.id}" not used (live checks were not requested).`); continue; }
      const profile = pol.policy.profiles[s.profile];
      if (!profile) { incomplete.push(`Live source "${s.id}": profile "${s.profile}" is not defined in the trusted policy.`); continue; }
      const r = await loadMysqlLive({ sourceId: s.id, profileId: s.profile, profile, projectRoot: root, decisions, now, sessionAuthorised: o.sessionAuthorised ?? new Set(), wantRetentionCounts: o.retentionCounts === true });
      incomplete.push(...r.problems);
      notes.push(...r.notes);
      if (r.model) models.push(r.model);
      if (r.observations) live.push(r.observations);
      continue;
    }
    const adapter = FILE_ADAPTERS.get(s.type);
    if (!adapter) { incomplete.push(`Source "${s.id}": unsupported type ${s.type}.`); continue; }
    models.push(await adapter.load(s, root));
  }
  return { models, live, incomplete, notes, trust: pol.trust, trustOrigin: pol.trust.origin };
}

export async function runAssessment(o: RunOptions): Promise<RunResult> {
  const now = o.now ?? new Date();
  const root = await resolveProject(o.project, o.allowedRoots);
  const { config, decisions } = await loadProjectConfig(root);
  const src = await loadSources(root, config, decisions, o, now);
  const assessment = assess({ project: decisions.project, models: src.models, live: src.live, decisions, trust: src.trust ?? NO_TRUST, now, toolVersion: VERSION, incompleteReasons: src.incomplete });
  const classes = mergeEntities(src.models, decisions).map((e) => classifyEntity(e, decisions));
  return { root, assessment, config, decisions, models: src.models, classes, notes: src.notes, trustOrigin: src.trustOrigin };
}

// ---- review_schema_change ----

export type ReviewResult = {
  diff: ResultDiff;
  blocking: string[];
  decisionsNeeded: string[];
  proposalDiagnostics: string[];
  before: Assessment;
  after: Assessment;
};

export const MAX_PROPOSAL = 1024 * 1024;

export async function reviewChange(o: RunOptions & { proposal?: string; proposalFile?: string; sourceId?: string }): Promise<ReviewResult> {
  const now = o.now ?? new Date();
  const root = await resolveProject(o.project, o.allowedRoots);
  let text = o.proposal ?? "";
  let label = "proposal.sql";
  if (o.proposalFile) { text = await readSmallFile(root, o.proposalFile, MAX_PROPOSAL); label = o.proposalFile; }
  if (!text.trim()) throw new Error("Give the proposed change as DDL text or a file inside the project.");
  if (Buffer.byteLength(text) > MAX_PROPOSAL) throw new Error("The proposal is larger than 1 MB.");
  const { config, decisions } = await loadProjectConfig(root);
  // Review against the design only: no live connection.
  const src = await loadSources(root, config, decisions, { ...o, live: false }, now);
  const target = o.sourceId ? src.models.find((m) => m.sourceId === o.sourceId) : src.models.find((m) => m.layer === "intended");
  if (!target) throw new Error("No design (file) source to apply the proposal to.");
  const adapter = [...FILE_ADAPTERS.values()].find((a) => a.engines.includes(target.engine) && a.applyProposal);
  if (!adapter?.applyProposal) throw new Error(`No adapter can read proposals for ${target.engine}.`);
  const changed = adapter.applyProposal(target, text, label);
  const afterModels = src.models.map((m) => (m === target ? changed : m));
  const base = { project: decisions.project, live: [], decisions, trust: src.trust, now, toolVersion: VERSION, incompleteReasons: src.incomplete };
  const before = assess({ ...base, models: src.models });
  const after = assess({ ...base, models: afterModels });
  const diff = diffResults(before, after);
  const blocking = [...diff.added, ...diff.changed.map((c) => c.after)]
    .filter((r) => (r.mandatory && (r.status === "FAIL" || r.untrustedClaim)) || (r.status === "FAIL" && r.severity === "critical"))
    .map((r) => `${r.ruleId} ${cleanText(r.target)}: ${cleanText(r.message, 300)}${r.standards.length ? ` References: ${r.standards.map(refLabel).join("; ")}.` : ""}`);
  const decisionsNeeded = diff.added
    .filter((r) => ["GOV-001", "GOV-004", "GOV-005", "GOV-008", "PRIV-001", "SEC-001", "PCI-002"].includes(r.ruleId))
    .map((r) => `${cleanText(r.target)}: ${r.title}`);
  const proposalDiagnostics = changed.diagnostics.filter((d) => d.location?.file === label).map((d) => `${d.level}: ${cleanText(d.message, 300)}${d.location?.line ? ` (line ${d.location.line})` : ""}`);
  return { diff, blocking, decisionsNeeded, proposalDiagnostics, before, after };
}

// ---- Schema change detection ----

export const SNAPSHOT_FILE = ".governance/schema-snapshot.json";

export async function schemaDiff(o: RunOptions): Promise<{ changes: SchemaChange[]; snapshotFound: boolean; current: Snapshot }> {
  const now = o.now ?? new Date();
  const root = await resolveProject(o.project, o.allowedRoots);
  const { config, decisions } = await loadProjectConfig(root);
  const src = await loadSources(root, config, decisions, { ...o, live: false }, now);
  const current = snapshotOf(src.models, now);
  let previous: Snapshot | null;
  try { previous = JSON.parse(await readSmallFile(root, SNAPSHOT_FILE, 20 * 1024 * 1024)) as Snapshot; } catch { previous = null; }
  return { changes: previous ? diffSnapshots(previous, current) : [], snapshotFound: previous !== null, current };
}

// ---- init_config: a proposal, never written by MCP ----

export async function proposeConfig(o: { project: string; allowedRoots: string[] }): Promise<string> {
  const root = await resolveProject(o.project, o.allowedRoots);
  const candidates = ["migrations", "db/migrations", "database/migrations", "db", "schema", "sql", "database"];
  const paths: string[] = [];
  for (const c of candidates) {
    try { await resolveInside(root, c); const { files } = await listSqlFiles(root, [c]); if (files.length) { paths.push(c); break; } } catch { /* not there */ }
  }
  if (!paths.length) paths.push("db/migrations");
  const model = await FILE_ADAPTERS.get("mysql-ddl")!.load({ id: "design", type: "mysql-ddl", paths }, root);
  const d = emptyDecisions("Example");
  const classes = model.entities.map((e) => classifyEntity(e, d));
  const entities: Record<string, unknown> = {};
  for (const c of classes) {
    const fields = Object.fromEntries(c.fields.filter((f) => f.categories.length).map((f) => [f.field, { categories: f.categories, ...(f.protection ? { protection: f.protection.value } : {}), note: "inferred from the name: confirm" }]));
    if (Object.keys(fields).length) entities[c.entity] = { owner: "TODO", purpose: "TODO", fields };
  }
  const doc = {
    version: 1,
    project: "TODO project name",
    sources: [{ id: "design", type: "mysql-ddl", paths }],
    scope: { jurisdictions: ["TODO"], processesCardData: false, servesEuResidents: false, standards: {} },
    defaults: { owner: "TODO" },
    entities,
  };
  return `# PROPOSED governance.yaml — review every value before saving it as governance.yaml.\n# Field classifications below were inferred from names and are not verified.\n${stringify(doc)}`;
}

export function catalogSummary() {
  return {
    standards: STANDARDS,
    controls: CONTROLS,
    rules: BUILTIN_RULES.map((r) => ({ id: r.id, title: r.title, severity: r.severity, mandatory: BUILTIN_MANDATORY.includes(r.id), controls: r.controls })),
  };
}
