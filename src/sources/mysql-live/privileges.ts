// Effective-privilege check for MySQL 8 and MariaDB. Fails closed: if any role's privileges can't be
// read, the account is treated as not read-only. Only privilege NAMES leave this module, never grant lines (MariaDB
// grant lines can contain password hashes).
import mysql, { type Connection, type RowDataPacket } from "mysql2/promise";

/** Privileges that can't change data, structure or the server. Everything else is refused. */
export const READ_ONLY = new Set(["SELECT", "SHOW VIEW", "USAGE", "SHOW DATABASES", "SHOW_ROUTINE"]);

export type ParsedGrant = { kind: "privileges"; privileges: string[] } | { kind: "roles"; roles: string[] } | { kind: "proxy" } | { kind: "unknown" };

function splitTop(s: string): string[] {
  const out: string[] = [];
  let depth = 0, cur = "";
  for (const ch of s) {
    if (ch === "(") depth++;
    if (ch === ")") depth--;
    if (ch === "," && depth === 0) { out.push(cur.trim()); cur = ""; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

export function parseGrantLine(line: string): ParsedGrant {
  const l = line.trim();
  if (/^GRANT\s+PROXY\s+ON\b/i.test(l)) return { kind: "proxy" };
  const withOn = /^GRANT\s+(.+?)\s+ON\s+(?:(?:TABLE|FUNCTION|PROCEDURE|PACKAGE(?:\s+BODY)?)\s+)?\S+\s+TO\s+/is.exec(l);
  if (withOn) {
    const privileges = splitTop(withOn[1]!).map((p) => p.replace(/\s*\(.*\)\s*$/s, "").replace(/\s+/g, " ").trim().toUpperCase());
    if (/\bWITH\s+GRANT\s+OPTION\b/i.test(l) || /\bWITH\s+ADMIN\s+OPTION\b/i.test(l)) privileges.push("GRANT OPTION");
    return { kind: "privileges", privileges };
  }
  const role = /^GRANT\s+(.+?)\s+TO\s+/is.exec(l);
  if (role) {
    const roles = splitTop(role[1]!).map((r) => r.trim());
    const admin = /\bWITH\s+ADMIN\s+OPTION\b/i.test(l);
    return admin ? { kind: "privileges", privileges: ["ROLE ADMIN OPTION"] } : { kind: "roles", roles };
  }
  return { kind: "unknown" };
}

/** `writer`@`%` or 'writer'@'%' or `writer` → { name, host } */
export function parseRole(r: string): { name: string; host: string | null } {
  const m = /^[`'"]?([^`'"@]+)[`'"]?(?:@[`'"]?([^`'"]*)[`'"]?)?$/.exec(r.trim());
  return m ? { name: m[1]!, host: m[2] ?? null } : { name: r, host: null };
}

export type PrivilegeReport = { allowed: boolean; refused: string[]; checked: string[]; problems: string[] };

async function grantsOf(conn: Connection, sql: string, params: unknown[]): Promise<string[]> {
  const [rows] = await conn.query<RowDataPacket[]>(sql, params);
  return rows.map((r) => String(Object.values(r)[0]));
}

/**
 * MariaDB only shows a role's grants to a user while that role is active. Activating a granted role changes session
 * state only (no data, no writes); the previous role is restored, and failure to restore throws (fail closed).
 */
async function mariadbInactiveRole(conn: Connection, role: string): Promise<string[]> {
  const [cur] = await conn.query<RowDataPacket[]>("SELECT CURRENT_ROLE() AS r");
  const previous = cur[0]?.r === null || cur[0]?.r === undefined ? null : String(cur[0].r);
  await conn.query(`SET ROLE ${mysql.escapeId(role)}`);
  try {
    return await grantsOf(conn, "SHOW GRANTS FOR ?", [role]);
  } finally {
    await conn.query(previous === null ? "SET ROLE NONE" : `SET ROLE ${mysql.escapeId(previous)}`);
  }
}

export async function checkPrivileges(conn: Connection, mariadb: boolean): Promise<PrivilegeReport> {
  const problems: string[] = [];
  const seen = new Set<string>();
  const privileges = new Set<string>();
  const queue: string[][] = [];
  const consume = (lines: string[]) => {
    for (const line of lines) {
      const g = parseGrantLine(line);
      if (g.kind === "privileges") g.privileges.forEach((p) => privileges.add(p));
      else if (g.kind === "proxy") privileges.add("PROXY");
      else if (g.kind === "roles") queue.push(g.roles);
      else privileges.add("UNRECOGNISED GRANT");
    }
  };
  consume(await grantsOf(conn, "SHOW GRANTS", []));

  // Every role that applies to the user, active or not: a role that could be activated counts (fail closed).
  const roles: { name: string; host: string | null }[] = [];
  try {
    const [rows] = await conn.query<RowDataPacket[]>(mariadb
      ? "SELECT ROLE_NAME AS name, NULL AS host FROM information_schema.APPLICABLE_ROLES"
      : "SELECT ROLE_NAME AS name, ROLE_HOST AS host FROM information_schema.APPLICABLE_ROLES");
    for (const r of rows) roles.push({ name: String(r.name), host: r.host === null ? null : String(r.host) });
  } catch {
    problems.push("The list of applicable roles couldn't be read.");
  }
  if (!mariadb) {
    try {
      const [rows] = await conn.query<RowDataPacket[]>("SELECT @@GLOBAL.mandatory_roles AS m");
      const m = String(rows[0]?.m ?? "");
      if (m.trim()) for (const r of splitTop(m)) roles.push(parseRole(r));
    } catch { problems.push("mandatory_roles couldn't be read."); }
  }
  for (const list of queue.splice(0)) for (const r of list) roles.push(parseRole(r));

  const pending = [...roles];
  let guard = 0;
  while (pending.length && guard++ < 50) {
    const r = pending.shift()!;
    const key = `${r.name}@${r.host ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    try {
      const lines = mariadb
        ? await grantsOf(conn, "SHOW GRANTS FOR ?", [r.name]).catch(() => mariadbInactiveRole(conn, r.name))
        : await grantsOf(conn, "SHOW GRANTS FOR CURRENT_USER() USING ?@?", [r.name, r.host ?? "%"]).catch(() => grantsOf(conn, "SHOW GRANTS FOR ?@?", [r.name, r.host ?? "%"]));
      consume(lines);
      for (const list of queue.splice(0)) for (const x of list) pending.push(parseRole(x));
    } catch {
      problems.push(`The privileges of role ${r.name} couldn't be read; treated as not read-only.`);
      privileges.add("UNREADABLE ROLE");
    }
  }
  if (pending.length) { problems.push("Too many nested roles to check."); privileges.add("UNREADABLE ROLE"); }

  const refused = [...privileges].filter((p) => !READ_ONLY.has(p)).sort();
  const checked = [...privileges].filter((p) => READ_ONLY.has(p)).sort();
  return { allowed: refused.length === 0 && problems.length === 0, refused, checked, problems };
}
