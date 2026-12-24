// The TRUSTED policy. It lives outside every project:
//   1. admin policy  /etc/governance-mcp/policy.yaml (wins; `locked: true` ignores the user policy)
//   2. user policy   $GOVERNANCE_MCP_HOME/policy.yaml, default ~/.config/governance-mcp/policy.yaml
//   3. CI            --policy <path> (a protected location)
// Approvals the CLI records live next to the user policy (approvals.json); grants in grants/.
// A policy file inside the assessed project, or writable by other users, is refused.
import { constants } from "node:fs";
import { access, mkdir, readFile, readdir, realpath, stat, writeFile, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { parse } from "yaml";
import { z } from "zod";
import type { ExceptionApproval, FieldApproval, ScopeApproval, TrustContext } from "../core/decisions.js";
import { formatZod } from "./project.js";

export const ADMIN_POLICY = "/etc/governance-mcp/policy.yaml";

export function trustHome(): string {
  return process.env.GOVERNANCE_MCP_HOME ? resolve(process.env.GOVERNANCE_MCP_HOME) : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "governance-mcp");
}

const date = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const CATEGORY = z.enum(["PERSONAL", "SPECIAL_CATEGORY", "GOVERNMENT_ID", "FINANCIAL_ID", "CARD_DATA", "CARD_AUTH_DATA", "CREDENTIAL"]);

const exceptionApproval = z.object({ id: z.string(), rule: z.string(), target: z.string(), approvedBy: z.string().min(2), approvedOn: date, expires: date.nullable().default(null), reason: z.string().min(10) }).strict();
const scopeApproval = z.object({ standard: z.string(), decision: z.enum(["applicable", "not-applicable"]), reason: z.string().min(10), approvedBy: z.string().min(2), date }).strict();
const fieldApproval = z.object({ entity: z.string(), field: z.string(), categories: z.array(CATEGORY).optional(), protection: z.enum(["none", "encrypted", "hashed", "masked", "tokenized"]).optional(), evidence: z.string().min(5), approvedBy: z.string().min(2), date }).strict();

const profile = z.object({
  engine: z.enum(["mysql", "mariadb"]),
  host: z.string().min(1).max(253),
  port: z.number().int().min(1).max(65535).default(3306),
  database: z.string().min(1).max(64).regex(/^[A-Za-z0-9_$-]+$/),
  hostAllowlist: z.array(z.string().min(1)).min(1),
  user: z.string().min(1).max(80),
  /** Name of the environment variable holding the password. Never the password itself. */
  passwordEnv: z.string().regex(/^[A-Z_][A-Z0-9_]*$/),
  tls: z.object({ caFile: z.string().optional(), servername: z.string().optional(), allowInsecure: z.boolean().default(false) }).strict().default({ allowInsecure: false }),
  allowedProjects: z.array(z.string().min(1)).min(1),
  permissions: z.object({ liveMetadata: z.boolean().default(true), retentionCounts: z.boolean().default(false) }).strict().default({ liveMetadata: true, retentionCounts: false }),
  requireAuthorization: z.object({ connect: z.boolean().default(true) }).strict().default({ connect: true }),
  queryTimeoutMs: z.number().int().min(1000).max(60000).default(15000),
}).strict();

export const policySchema = z.object({
  version: z.literal(1),
  locked: z.boolean().default(false),
  mandatoryRules: z.array(z.string()).default([]),
  profiles: z.record(z.string().regex(/^[A-Za-z0-9_.-]+$/), profile).default({}),
  approvals: z.object({
    exceptions: z.array(exceptionApproval).default([]),
    scope: z.array(scopeApproval).default([]),
    fields: z.array(fieldApproval).default([]),
  }).strict().default({ exceptions: [], scope: [], fields: [] }),
  http: z.object({ enabled: z.boolean().default(false) }).strict().default({ enabled: false }),
}).strict();

export type Policy = z.infer<typeof policySchema>;
export type Profile = z.infer<typeof profile>;

export type LoadedPolicy = { policy: Policy; trust: TrustContext; files: string[]; problems: string[] };

const approvalsFile = z.object({ exceptions: z.array(exceptionApproval).default([]), scope: z.array(scopeApproval).default([]), fields: z.array(fieldApproval).default([]) }).strict();

const EMPTY: Policy = policySchema.parse({ version: 1 });

async function exists(p: string) { try { await access(p, constants.F_OK); return true; } catch { return false; } }

/** Refuses files a project or another user could have written. Returns a reason, or null when acceptable. */
export async function untrustedReason(file: string, projectRoots: string[]): Promise<string | null> {
  const real = await realpath(file);
  for (const r of projectRoots) {
    const rel = relative(r, real);
    if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))) return `${file} is inside the assessed project; a trusted policy must live outside it.`;
  }
  const s = await stat(real);
  if (s.mode & 0o022) return `${file} is writable by group or others (mode ${(s.mode & 0o777).toString(8)}).`;
  const uid = process.getuid?.();
  if (uid !== undefined && s.uid !== uid && s.uid !== 0) return `${file} is owned by another user.`;
  const d = await stat(dirname(real));
  if (d.mode & 0o002) return `${dirname(real)} is writable by everyone.`;
  return null;
}

async function readPolicy(file: string, projectRoots: string[], problems: string[]): Promise<Policy | null> {
  const why = await untrustedReason(file, projectRoots);
  if (why) { problems.push(`Policy ignored: ${why}`); return null; }
  const r = policySchema.safeParse(parse(await readFile(file, "utf8"), { maxAliasCount: 50 }));
  if (!r.success) { problems.push(formatZod(r.error, file)); return null; }
  return r.data;
}

export async function loadPolicy(opts: { projectRoots: string[]; policyFile?: string; approvalsFile?: string }): Promise<LoadedPolicy> {
  const problems: string[] = [];
  const files: string[] = [];
  let policy: Policy = structuredClone(EMPTY);
  const admin = (await exists(ADMIN_POLICY)) ? await readPolicy(ADMIN_POLICY, opts.projectRoots, problems) : null;
  if (admin) files.push(ADMIN_POLICY);
  const userFile = opts.policyFile ? resolve(opts.policyFile) : join(trustHome(), "policy.yaml");
  const user = !admin?.locked && (await exists(userFile)) ? await readPolicy(userFile, opts.projectRoots, problems) : null;
  if (user) files.push(userFile);
  if (opts.policyFile && !(await exists(userFile))) problems.push(`Policy file not found: ${opts.policyFile}`);
  for (const p of [user, admin]) {
    if (!p) continue;
    policy = {
      version: 1,
      locked: admin?.locked ?? false,
      mandatoryRules: [...new Set([...policy.mandatoryRules, ...p.mandatoryRules])],
      profiles: { ...policy.profiles, ...p.profiles },
      approvals: {
        exceptions: [...policy.approvals.exceptions, ...p.approvals.exceptions],
        scope: [...policy.approvals.scope, ...p.approvals.scope],
        fields: [...policy.approvals.fields, ...p.approvals.fields],
      },
      http: { enabled: (admin?.http.enabled ?? p.http.enabled) === true },
    };
  }
  // Approvals recorded by the CLI (and/or given to CI).
  for (const f of [opts.approvalsFile ? resolve(opts.approvalsFile) : null, admin?.locked ? null : join(trustHome(), "approvals.json")]) {
    if (!f || !(await exists(f))) { if (f && f === opts.approvalsFile) problems.push(`Approvals file not found: ${f}`); continue; }
    const why = await untrustedReason(f, opts.projectRoots);
    if (why) { problems.push(`Approvals ignored: ${why}`); continue; }
    const r = approvalsFile.safeParse(JSON.parse(await readFile(f, "utf8")));
    if (!r.success) { problems.push(formatZod(r.error, f)); continue; }
    files.push(f);
    policy.approvals.exceptions.push(...r.data.exceptions);
    policy.approvals.scope.push(...r.data.scope);
    policy.approvals.fields.push(...r.data.fields);
  }
  const origin = files.length ? files.map((f) => (f === ADMIN_POLICY ? "admin policy" : f === userFile ? (opts.policyFile ? "CI policy" : "user policy") : "approvals")).join(" + ") : "none";
  const trust: TrustContext = {
    origin,
    extraMandatoryRules: policy.mandatoryRules,
    exceptionApprovals: policy.approvals.exceptions as ExceptionApproval[],
    scopeApprovals: policy.approvals.scope as ScopeApproval[],
    fieldApprovals: policy.approvals.fields as FieldApproval[],
  };
  return { policy, trust, files, problems };
}

/** Adds an approval to the user approvals file (CLI only, after an interactive confirmation). */
export async function recordApproval(kind: "exceptions" | "scope" | "fields", entry: ExceptionApproval | ScopeApproval | FieldApproval): Promise<string> {
  const dir = trustHome();
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const f = join(dir, "approvals.json");
  const current = (await exists(f)) ? approvalsFile.parse(JSON.parse(await readFile(f, "utf8"))) : approvalsFile.parse({});
  (current[kind] as unknown[]).push(entry);
  await writeFile(f, JSON.stringify(current, null, 2) + "\n", { mode: 0o600 });
  return f;
}

// ---- Authorisation grants made by a person ----

export type GrantCheck = "connect" | "retention-counts";
export type Grant = { profile: string; check: GrantCheck; project: string; createdAt: string; expiresAt: string; via: "terminal" };

const grantSchema = z.object({ profile: z.string(), check: z.enum(["connect", "retention-counts"]), project: z.string(), createdAt: z.string(), expiresAt: z.string(), via: z.literal("terminal") }).strict();

export async function writeGrant(g: Grant): Promise<string> {
  const dir = join(trustHome(), "grants");
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const f = join(dir, `${g.profile}.${g.check}.${Date.now()}.json`);
  await writeFile(f, JSON.stringify(g) + "\n", { mode: 0o600 });
  return f;
}

export async function findGrant(profileId: string, check: GrantCheck, project: string, now: Date): Promise<Grant | null> {
  const dir = join(trustHome(), "grants");
  if (!(await exists(dir))) return null;
  for (const name of await readdir(dir)) {
    const f = join(dir, name);
    try {
      if (await untrustedReason(f, [project])) continue;
      const g = grantSchema.parse(JSON.parse(await readFile(f, "utf8")));
      if (new Date(g.expiresAt) <= now) { await unlink(f).catch(() => undefined); continue; }
      if (g.profile === profileId && g.check === check && g.project === project) return g;
    } catch { /* unreadable grant files are ignored */ }
  }
  return null;
}
