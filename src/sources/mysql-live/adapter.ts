// Live source for MySQL 8 / MariaDB. Reads structure from information_schema with fixed, parameterised queries.
// Before reading anything it checks: the trusted profile allows this project; the host is allowlisted; a person
// authorised the connection; TLS with a verified certificate (unless the profile explicitly allows otherwise,
// which is reported as a failure); and that the account is read-only including through roles. It never reads or
// returns row values: the only data query is the opt-in COUNT(*) for retention, which returns a number.
import { lookup } from "node:dns/promises";
import { readFile, realpath } from "node:fs/promises";
import { connect, isIP } from "node:net";
import mysql, { type Connection, type RowDataPacket } from "mysql2/promise";
import type { Capability, DataModel, Diagnostic, Entity, LiveObservations } from "../../core/model.js";
import { emptyEntity, findEntity, findField } from "../../core/model.js";
import { decisionsFor, globMatch, type ProjectDecisions, type RetentionFilter } from "../../core/decisions.js";
import { redact, registerSecret } from "../../core/report/redact.js";
import { findGrant, type Profile } from "../../config/policy.js";
import { checkPrivileges } from "./privileges.js";

const CAPS: Capability[] = ["fields", "comments", "primaryKeys", "relations", "indexes", "charset"];
const DATE_TYPE = /^(date|datetime|timestamp)\b/;
const MAX_RETENTION_ENTITIES = 200;

export type LiveOptions = {
  sourceId: string;
  profileId: string;
  profile: Profile;
  projectRoot: string;
  decisions: ProjectDecisions;
  now: Date;
  /** Checks a person authorised for this call through the MCP client (elicitation); never persisted. */
  sessionAuthorised: Set<"connect" | "retention-counts">;
  wantRetentionCounts: boolean;
};

export type LiveLoad = { model: DataModel | null; observations: LiveObservations | null; problems: string[]; notes: string[] };

export async function loadMysqlLive(o: LiveOptions): Promise<LiveLoad> {
  const problems: string[] = [];
  const notes: string[] = [];
  const p = o.profile;
  const fail = (msg: string): LiveLoad => ({ model: null, observations: null, problems: [...problems, msg], notes });

  // 1. Profile allows this project
  const allowed = await Promise.all(p.allowedProjects.map(async (x) => { try { return await realpath(x); } catch { return null; } }));
  if (!allowed.includes(o.projectRoot)) return fail(`Profile "${o.profileId}" does not allow this project (allowedProjects).`);
  if (!p.permissions.liveMetadata) return fail(`Profile "${o.profileId}" does not allow live checks.`);
  // 2. Host allowlist
  const hostPort = `${p.host}:${p.port}`;
  if (!p.hostAllowlist.some((h) => globMatch(h, hostPort))) return fail(`${hostPort} is not in the profile's hostAllowlist.`);
  // 3. A person authorised the connection
  if (p.requireAuthorization.connect && !o.sessionAuthorised.has("connect") && !(await findGrant(o.profileId, "connect", o.projectRoot, o.now))) {
    return fail(`A person must authorise the live connection for profile "${o.profileId}": run \`governance-mcp authorize --profile ${o.profileId} --check connect --project <path>\` in a terminal, or approve the prompt in an MCP client that supports it.`);
  }
  let retentionAllowed = false;
  if (o.wantRetentionCounts) {
    if (!p.permissions.retentionCounts) notes.push(`Retention counts are not permitted by profile "${o.profileId}".`);
    else if (o.sessionAuthorised.has("retention-counts") || (await findGrant(o.profileId, "retention-counts", o.projectRoot, o.now))) retentionAllowed = true;
    else notes.push(`Retention counts need a person's authorisation: \`governance-mcp authorize --profile ${o.profileId} --check retention-counts --project <path>\`.`);
  }
  // 4. Credentials from the environment, registered for redaction
  const password = process.env[p.passwordEnv];
  if (password === undefined) return fail(`Environment variable ${p.passwordEnv} (the profile's passwordEnv) is not set.`);
  registerSecret(password);
  // 5. Resolve once and pin the address, so the name can't be re-pointed between check and connect
  let address: string;
  try { address = isIP(p.host) ? p.host : (await lookup(p.host)).address; }
  catch { return fail(`Host ${p.host} could not be resolved.`); }

  let ssl: Record<string, unknown> | undefined;
  if (!p.tls.allowInsecure) {
    ssl = { rejectUnauthorized: true, minVersion: "TLSv1.2" };
    if (p.tls.caFile) {
      try { ssl.ca = await readFile(p.tls.caFile, "utf8"); } catch { return fail(`The profile's CA file can't be read.`); }
    }
    // mysql2 checks the certificate's name only with verifyIdentity, and only against `host`. So `host` is the name
    // the certificate must carry, and the socket goes to the address resolved above (DNS pinned).
    ssl.verifyIdentity = true;
  }
  const identity = p.tls.servername ?? p.host;

  const obs: LiveObservations = { sourceId: o.sourceId, engine: p.engine, serverVersion: "", tls: null, privileges: null };
  let conn: Connection;
  try {
    conn = await mysql.createConnection({
      host: identity, port: p.port, user: p.user, password, database: p.database,
      stream: () => connect({ host: address, port: p.port }),
      ssl: ssl as never, connectTimeout: 10_000, multipleStatements: false, supportBigNumbers: true, bigNumberStrings: true, dateStrings: true,
    });
  } catch (err) {
    const msg = redact((err as Error).message);
    const tlsError = /certificate|self[- ]signed|SSL|TLS|altnames|alt name|Hostname\/IP|unable to verify/i.test(msg);
    if (tlsError) obs.tls = { encrypted: false, version: null, cipher: null, certificateVerified: false, error: msg };
    problems.push(`Connection to source "${o.sourceId}" failed: ${msg}`);
    return { model: null, observations: tlsError ? obs : null, problems, notes };
  }
  try {
    const [ver] = await conn.query<RowDataPacket[]>("SELECT VERSION() AS v");
    obs.serverVersion = String(ver[0]?.v ?? "");
    const mariadb = /mariadb/i.test(obs.serverVersion);
    obs.engine = mariadb ? "mariadb" : "mysql";
    const [st] = await conn.query<RowDataPacket[]>("SHOW SESSION STATUS WHERE Variable_name IN ('Ssl_version', 'Ssl_cipher')");
    const status = Object.fromEntries(st.map((r) => [String(r.Variable_name), String(r.Value ?? "")]));
    const encrypted = Boolean(status.Ssl_cipher);
    obs.tls = { encrypted, version: status.Ssl_version || null, cipher: status.Ssl_cipher || null, certificateVerified: encrypted && !p.tls.allowInsecure };

    // Least privilege first; stop before reading anything else if the account can write.
    const priv = await checkPrivileges(conn, mariadb);
    obs.privileges = { allowed: priv.allowed, refused: priv.refused, checked: priv.checked };
    if (!priv.allowed) {
      problems.push(`Source "${o.sourceId}": the account is not read-only (${[...priv.refused, ...priv.problems].join("; ")}); live checks stopped.`);
      return { model: null, observations: obs, problems, notes };
    }
    if (mariadb) await conn.query("SET SESSION max_statement_time = ?", [p.queryTimeoutMs / 1000]);
    else await conn.query("SET SESSION MAX_EXECUTION_TIME = ?", [p.queryTimeoutMs]);
    await conn.query("SET SESSION TRANSACTION READ ONLY");
    await conn.query("START TRANSACTION READ ONLY");

    const model = await introspect(conn, o.sourceId, p.database, obs.engine);
    if (retentionAllowed) obs.retentionCounts = await retentionCounts(conn, model, o.decisions, notes);
    await conn.query("COMMIT");
    return { model, observations: obs, problems, notes };
  } catch (err) {
    problems.push(`Source "${o.sourceId}": ${redact((err as Error).message)}`);
    return { model: null, observations: obs, problems, notes };
  } finally {
    await conn.end().catch(() => undefined);
  }
}

async function introspect(conn: Connection, sourceId: string, db: string, engine: string): Promise<DataModel> {
  const diagnostics: Diagnostic[] = [];
  const loc = (logical: string) => ({ sourceId, logical });
  const [tables] = await conn.query<RowDataPacket[]>(
    "SELECT TABLE_NAME AS name, TABLE_TYPE AS type, TABLE_COMMENT AS comment, TABLE_COLLATION AS coll FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME", [db]);
  const entities = new Map<string, Entity>();
  for (const t of tables) {
    const e = emptyEntity(String(t.name), String(t.type) === "VIEW" ? "view" : "table");
    e.comment = t.comment ? String(t.comment) : null;
    e.charset = t.coll ? String(t.coll).split("_")[0] ?? null : null;
    e.location = loc(`information_schema.TABLES ${e.name}`);
    entities.set(e.name, e);
  }
  const [cols] = await conn.query<RowDataPacket[]>(
    "SELECT TABLE_NAME AS t, COLUMN_NAME AS c, COLUMN_TYPE AS type, IS_NULLABLE AS n, COLUMN_COMMENT AS comment, EXTRA AS extra FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME, ORDINAL_POSITION", [db]);
  for (const c of cols) {
    const e = entities.get(String(c.t));
    if (!e) continue;
    e.fields.push({ name: String(c.c), type: String(c.type).toLowerCase(), nullable: String(c.n) === "YES", comment: c.comment ? String(c.comment) : null, generated: /GENERATED|PERSISTENT|VIRTUAL/i.test(String(c.extra ?? "")), location: loc(`information_schema.COLUMNS ${String(c.t)}.${String(c.c)}`) });
  }
  const [keys] = await conn.query<RowDataPacket[]>(
    `SELECT k.TABLE_NAME AS t, k.CONSTRAINT_NAME AS name, k.COLUMN_NAME AS c, k.REFERENCED_TABLE_NAME AS rt, k.REFERENCED_COLUMN_NAME AS rc, tc.CONSTRAINT_TYPE AS type
       FROM information_schema.KEY_COLUMN_USAGE k
       JOIN information_schema.TABLE_CONSTRAINTS tc ON tc.CONSTRAINT_SCHEMA = k.CONSTRAINT_SCHEMA AND tc.TABLE_NAME = k.TABLE_NAME AND tc.CONSTRAINT_NAME = k.CONSTRAINT_NAME
      WHERE k.TABLE_SCHEMA = ? ORDER BY k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION`, [db]);
  for (const k of keys) {
    const e = entities.get(String(k.t));
    if (!e) continue;
    if (k.type === "PRIMARY KEY") e.primaryKey.push(String(k.c));
    else if (k.type === "FOREIGN KEY") {
      let r = e.relations.find((x) => x.name === String(k.name));
      if (!r) { r = { name: String(k.name), fields: [], targetEntity: String(k.rt), targetFields: [], kind: "enforced" }; e.relations.push(r); }
      r.fields.push(String(k.c));
      r.targetFields.push(String(k.rc));
    }
  }
  const [idx] = await conn.query<RowDataPacket[]>(
    "SELECT TABLE_NAME AS t, INDEX_NAME AS name, NON_UNIQUE AS nu, COLUMN_NAME AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX", [db]);
  for (const i of idx) {
    const e = entities.get(String(i.t));
    if (!e || i.name === "PRIMARY") continue;
    let x = e.indexes.find((y) => y.name === String(i.name));
    if (!x) { x = { name: String(i.name), fields: [], unique: Number(i.nu) === 0 }; e.indexes.push(x); }
    x.fields.push(String(i.c));
  }
  if (!entities.size) diagnostics.push({ level: "error", code: "LIVE_NO_TABLES", message: `No tables are visible in ${db}. The account needs SELECT on the schema to see its structure.`, location: { sourceId } });
  diagnostics.push({ level: "warning", code: "LIVE_VISIBILITY", message: "Only tables the account has a privilege on are visible; triggers are not visible to a read-only account (use the migration files for trigger checks).", location: { sourceId } });
  return { sourceId, engine, layer: "deployed", capabilities: CAPS, entities: [...entities.values()], diagnostics };
}

const OPS: Record<RetentionFilter["op"], string> = { "is-null": "IS NULL", "is-not-null": "IS NOT NULL", "=": "=", "!=": "<>", "<": "<", "<=": "<=", ">": ">", ">=": ">=" };

/** COUNT(*) only. Identifiers must exist in the live catalog and are escaped; values are parameters. */
export function retentionQuery(model: DataModel, entityName: string, days: number, dateField: string, filters: RetentionFilter[]): { sql: string; params: unknown[] } | { error: string } {
  const e = findEntity(model, entityName);
  if (!e) return { error: `entity ${entityName} not found live` };
  const df = findField(e, dateField);
  if (!df) return { error: `${entityName}.${dateField} not found live` };
  if (!DATE_TYPE.test(df.type)) return { error: `${entityName}.${dateField} is not a date` };
  if (!Number.isInteger(days) || days <= 0) return { error: "invalid days" };
  let sql = `SELECT COUNT(*) AS n FROM ${mysql.escapeId(e.name)} WHERE ${mysql.escapeId(df.name)} < (UTC_TIMESTAMP() - INTERVAL ? DAY)`;
  const params: unknown[] = [days];
  for (const f of filters) {
    const ff = findField(e, f.field);
    if (!ff) return { error: `${entityName}.${f.field} not found live` };
    const op = OPS[f.op];
    if (!op) return { error: "invalid operator" };
    if (f.op === "is-null" || f.op === "is-not-null") sql += ` AND ${mysql.escapeId(ff.name)} ${op}`;
    else {
      if (f.value === undefined || (typeof f.value === "object")) return { error: "filter value missing" };
      sql += ` AND ${mysql.escapeId(ff.name)} ${op} ?`;
      params.push(f.value);
    }
  }
  return { sql, params };
}

async function retentionCounts(conn: Connection, model: DataModel, d: ProjectDecisions, notes: string[]) {
  const out: { entity: string; overdue: number; dateField: string; days: number }[] = [];
  for (const e of model.entities.slice(0, MAX_RETENTION_ENTITIES)) {
    const r = decisionsFor(d, e.name).retention;
    if (!r) continue;
    const q = retentionQuery(model, e.name, r.days, r.dateField, r.filters);
    if ("error" in q) { notes.push(`Retention count skipped: ${q.error}.`); continue; }
    const [rows] = await conn.query<RowDataPacket[]>(q.sql, q.params);
    out.push({ entity: e.name, overdue: Number(rows[0]?.n ?? 0), dateField: r.dateField, days: r.days });
  }
  return out;
}
