// Effective privileges, including those inherited through roles, must be read-only.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Connection } from "mysql2/promise";
import { checkPrivileges } from "../../src/sources/mysql-live/privileges.js";

type Grants = Record<string, string[]>;

function fakeConn(o: { self: string[]; roles?: Grants; applicable?: { name: string; host: string }[]; mandatory?: string; failApplicable?: boolean }): Connection {
  const rows = (lines: string[]) => [lines.map((l) => ({ g: l }))];
  return {
    async query(sql: string, params: unknown[] = []) {
      if (sql === "SHOW GRANTS") return rows(o.self);
      if (sql.includes("APPLICABLE_ROLES")) { if (o.failApplicable) throw new Error("denied"); return [o.applicable ?? []]; }
      if (sql.includes("mandatory_roles")) return [[{ m: o.mandatory ?? "" }]];
      if (sql.startsWith("SHOW GRANTS FOR")) {
        const name = String(params[0]);
        const g = o.roles?.[name];
        if (!g) throw new Error("no such role");
        return rows(g);
      }
      throw new Error(`unexpected query ${sql}`);
    },
  } as unknown as Connection;
}

const BASE = ["GRANT USAGE ON *.* TO `gov`@`%`", "GRANT SELECT, SHOW VIEW ON `app`.* TO `gov`@`%`"];

test("a plain read-only account passes", async () => {
  const r = await checkPrivileges(fakeConn({ self: BASE }), false);
  assert.equal(r.allowed, true, r.problems.join());
});

test("direct write privilege is refused", async () => {
  const r = await checkPrivileges(fakeConn({ self: [...BASE, "GRANT INSERT ON `app`.`t` TO `gov`@`%`"] }), false);
  assert.equal(r.allowed, false);
  assert.deepEqual(r.refused, ["INSERT"]);
});

test("write inherited through a granted (even inactive) role is refused", async () => {
  const r = await checkPrivileges(fakeConn({ self: [...BASE, "GRANT `reporting`@`%` TO `gov`@`%`"], roles: { reporting: ["GRANT SELECT ON `app`.* TO `reporting`@`%`", "GRANT `writer`@`%` TO `reporting`@`%`"], writer: ["GRANT UPDATE, DELETE ON `app`.* TO `writer`@`%`"] } }), false);
  assert.equal(r.allowed, false);
  assert.deepEqual(r.refused, ["DELETE", "UPDATE"]);
});

test("write through a mandatory role is refused", async () => {
  const r = await checkPrivileges(fakeConn({ self: BASE, mandatory: "`ops`@`%`", roles: { ops: ["GRANT ALL PRIVILEGES ON *.* TO `ops`@`%`"] } }), false);
  assert.equal(r.allowed, false);
  assert.ok(r.refused.includes("ALL PRIVILEGES"));
});

test("unreadable roles or role list fail closed", async () => {
  assert.equal((await checkPrivileges(fakeConn({ self: BASE, applicable: [{ name: "hidden", host: "%" }] }), false)).allowed, false);
  assert.equal((await checkPrivileges(fakeConn({ self: BASE, failApplicable: true }), false)).allowed, false);
  assert.equal((await checkPrivileges(fakeConn({ self: [...BASE, "GRANT something odd"] }), false)).allowed, false);
});

test("role cycles terminate", async () => {
  const r = await checkPrivileges(fakeConn({ self: [...BASE, "GRANT `a` TO `gov`@`%`"], roles: { a: ["GRANT `b` TO `a`"], b: ["GRANT `a` TO `b`"] } }), true);
  assert.equal(r.allowed, true, r.problems.join());
});

test("MariaDB: an inactive role is read by activating it briefly, then the previous role is restored", async () => {
  let active: string | null = "reader";
  const log: string[] = [];
  const grants: Grants = { reader: ["GRANT SELECT ON `app`.* TO `reader`"], writer: ["GRANT INSERT ON `app`.* TO `writer`"] };
  const conn = {
    async query(sql: string, params: unknown[] = []) {
      log.push(sql);
      if (sql === "SHOW GRANTS") return [[{ g: "GRANT USAGE ON *.* TO `gov`@`%`" }, { g: "GRANT `reader` TO `gov`@`%`" }, { g: "GRANT `writer` TO `gov`@`%`" }]];
      if (sql.includes("APPLICABLE_ROLES")) return [[]];
      if (sql.startsWith("SELECT CURRENT_ROLE()")) return [[{ r: active }]];
      if (sql.startsWith("SET ROLE")) { active = sql === "SET ROLE NONE" ? null : sql.slice(9).replace(/`/g, ""); return [[]]; }
      if (sql === "SHOW GRANTS FOR ?") {
        const name = String(params[0]);
        if (name !== active) throw new Error("Access denied for user 'gov'@'%' to database 'mysql'");
        return [grants[name]!.map((g) => ({ g }))];
      }
      throw new Error(`unexpected ${sql}`);
    },
  } as unknown as Connection;
  const r = await checkPrivileges(conn, true);
  assert.equal(r.allowed, false);
  assert.deepEqual(r.refused, ["INSERT"]);
  assert.equal(active, "reader", "previous role restored");
  assert.ok(log.includes("SET ROLE `writer`"));
});
