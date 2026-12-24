// Identifiers must match discovered names exactly; values are parameters; operators allowlisted.
import { test } from "node:test";
import assert from "node:assert/strict";
import { retentionQuery } from "../../src/sources/mysql-live/adapter.js";
import { parseGrantLine } from "../../src/sources/mysql-live/privileges.js";
import { modelOf } from "../helpers/engine.js";
import type { RetentionFilter } from "../../src/core/decisions.js";

const live = modelOf("CREATE TABLE `Users` (id INT NOT NULL, createdAt DATETIME NOT NULL, status VARCHAR(10), `we``ird` INT, PRIMARY KEY (id));", "deployed", "live");

test("valid query: identifiers escaped, value and days are parameters", () => {
  const q = retentionQuery(live, "users", 30, "createdAt", [{ field: "status", op: "=", value: "closed' OR '1'='1" }]);
  assert.ok("sql" in q);
  assert.equal(q.sql, "SELECT COUNT(*) AS n FROM `Users` WHERE `createdAt` < (UTC_TIMESTAMP() - INTERVAL ? DAY) AND `status` = ?");
  assert.deepEqual(q.params, [30, "closed' OR '1'='1"]);
});

test("identifiers not in the live catalog are refused", () => {
  for (const [entity, date, field] of [
    ["Users; DROP TABLE Users", "createdAt", "status"],
    ["Users", "createdAt) OR 1=1 --", "status"],
    ["Users", "createdAt", "status` = 1 OR `1"],
    ["Other", "createdAt", "status"],
  ]) {
    const q = retentionQuery(live, entity!, 30, date!, [{ field: field!, op: "is-null" }]);
    assert.ok("error" in q, `${entity} ${date} ${field}`);
  }
});

test("names with backticks found in the catalog are escaped, not trusted", () => {
  const q = retentionQuery(live, "Users", 30, "createdAt", [{ field: "we`ird", op: "is-not-null" }]);
  assert.ok("sql" in q);
  assert.match(q.sql, /`we``ird` IS NOT NULL/);
});

test("operator and value shape are enforced; a non-date field is refused", () => {
  assert.ok("error" in retentionQuery(live, "Users", 30, "createdAt", [{ field: "status", op: "; DELETE" as RetentionFilter["op"], value: 1 }]));
  assert.ok("error" in retentionQuery(live, "Users", 30, "createdAt", [{ field: "status", op: "=", value: { $ne: 1 } as unknown as string }]));
  assert.ok("error" in retentionQuery(live, "Users", 30, "status", []));
  assert.ok("error" in retentionQuery(live, "Users", -1, "createdAt", []));
  assert.ok("error" in retentionQuery(live, "Users", 1.5, "createdAt", []));
});

test("grant parsing fails closed", () => {
  assert.deepEqual(parseGrantLine("GRANT SELECT, SHOW VIEW ON `app`.* TO `r`@`%`"), { kind: "privileges", privileges: ["SELECT", "SHOW VIEW"] });
  assert.deepEqual(parseGrantLine("GRANT SELECT (a, b), UPDATE (c) ON `app`.`t` TO `r`@`%`"), { kind: "privileges", privileges: ["SELECT", "UPDATE"] });
  assert.ok((parseGrantLine("GRANT SELECT ON *.* TO `r`@`%` WITH GRANT OPTION") as { privileges: string[] }).privileges.includes("GRANT OPTION"));
  assert.deepEqual(parseGrantLine("GRANT `writer`@`%`,`other` TO `r`@`%`"), { kind: "roles", roles: ["`writer`@`%`", "`other`"] });
  assert.equal(parseGrantLine("GRANT PROXY ON ''@'' TO 'r'@'%'").kind, "proxy");
  assert.equal(parseGrantLine("something unexpected").kind, "unknown");
});
