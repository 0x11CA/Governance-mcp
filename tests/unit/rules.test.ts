import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { ALL_IN_SCOPE, find, modelOf, NOW, one, run } from "../helpers/engine.js";
import type { LiveObservations } from "../../src/core/model.js";
import type { EntityDecisions } from "../../src/core/decisions.js";

const ent = (e: Partial<EntityDecisions>): EntityDecisions => ({ fields: {}, ...e });
const USERS = "CREATE TABLE Users (id INT NOT NULL, email VARCHAR(320) NOT NULL COMMENT 'Login email', passwordHash VARCHAR(255) NOT NULL COMMENT 'Argon2id', PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4 COMMENT='People who sign in';";

describe("governance rules", () => {
  test("GOV-001 owner: FAIL without, PASS (declared) with", () => {
    assert.equal(one(run({ sql: USERS, trust: ALL_IN_SCOPE }), "GOV-001", "Users").status, "FAIL");
    const r = one(run({ sql: USERS, trust: ALL_IN_SCOPE, d: { defaults: { owner: "Data Owner" } } }), "GOV-001", "Users");
    assert.equal(r.status, "PASS");
    assert.ok(r.evidence.some((e) => e.basis === "declared"));
  });

  test("GOV-004 purpose and legal basis for personal data only", () => {
    const a = run({ sql: USERS + "CREATE TABLE Countries (code CHAR(2) NOT NULL, label VARCHAR(50), PRIMARY KEY (code)) COMMENT='Lookup';", trust: ALL_IN_SCOPE });
    assert.equal(one(a, "GOV-004", "Users").status, "FAIL");
    assert.equal(find(a, "GOV-004", "Countries").length, 0);
    const b = run({ sql: USERS, trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ purpose: "Sign in", legalBasis: "contract" }) } } });
    assert.equal(one(b, "GOV-004", "Users").status, "PASS");
  });

  test("GOV-005 retention: none → FAIL; configured → WARNING; attested → PASS; overdue counts → FAIL", () => {
    assert.equal(one(run({ sql: USERS, trust: ALL_IN_SCOPE }), "GOV-005", "Users").status, "FAIL");
    const retention = { days: 365, dateField: "createdAt", filters: [], basis: "1 year" };
    const sql = USERS.replace("PRIMARY KEY", "createdAt DATETIME NOT NULL, PRIMARY KEY");
    const configured = run({ sql, trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ retention }) } } });
    assert.equal(one(configured, "GOV-005", "Users").status, "WARNING", "a configured policy is not proof of deletion");
    const attested = run({ sql, trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ retention }) }, attestations: [{ rule: "GOV-005", target: "Users", statement: "Purge job run log reviewed", evidence: "Ticket OPS-1", date: "2026-12-01" }] } });
    assert.equal(one(attested, "GOV-005", "Users").status, "PASS");
    const live: LiveObservations = { sourceId: "live", engine: "mysql", serverVersion: "8.4", tls: { encrypted: true, version: "TLSv1.3", cipher: "x", certificateVerified: true }, privileges: { allowed: true, refused: [], checked: ["SELECT"] }, retentionCounts: [{ entity: "Users", overdue: 12, dateField: "createdAt", days: 365 }] };
    const overdue = run({ sql, live: [live], trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ retention }) } } });
    assert.notEqual(one(overdue, "GOV-005", "Users").status, "PASS");
    assert.equal(one(overdue, "RET-001", "Users").status, "FAIL");
    assert.match(one(overdue, "RET-001", "Users").message, /12/);
  });

  test("GOV-006 retention date field must exist and be a date", () => {
    const a = run({ sql: USERS, trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ retention: { days: 30, dateField: "email", filters: [], basis: "x" } }) } } });
    assert.equal(one(a, "GOV-006", "Users").status, "FAIL");
  });
});

describe("protection rules: inferred evidence never passes", () => {
  test("SEC-001 password hash inferred from name → WARNING, never PASS", () => {
    const r = one(run({ sql: USERS, trust: ALL_IN_SCOPE }), "SEC-001", "Users.passwordHash");
    assert.equal(r.status, "WARNING");
    assert.ok(r.mandatory);
  });

  test("SEC-001 plaintext password → FAIL, mandatory", () => {
    const r = one(run({ sql: "CREATE TABLE Users (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id));", trust: ALL_IN_SCOPE }), "SEC-001", "Users.password");
    assert.equal(r.status, "FAIL");
    assert.equal(r.mandatory, true);
  });

  test("project declaring protection on a mandatory check stays WARNING with untrustedClaim", () => {
    const r = one(run({ sql: "CREATE TABLE Users (id INT NOT NULL, apiToken VARCHAR(64), PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ fields: { apiToken: { protection: "hashed", evidence: "trust me" } } }) } } }), "SEC-001", "Users.apiToken");
    assert.equal(r.status, "WARNING");
    assert.equal(r.untrustedClaim, true);
  });

  test("trusted field approval makes the mandatory check PASS", () => {
    const r = one(run({ sql: "CREATE TABLE Users (id INT NOT NULL, apiToken VARCHAR(64), PRIMARY KEY (id));", trust: { ...ALL_IN_SCOPE, fieldApprovals: [{ entity: "Users", field: "apiToken", protection: "hashed", evidence: "Code review CR-9", approvedBy: "Security Lead", date: "2026-12-01" }] } }), "SEC-001", "Users.apiToken");
    assert.equal(r.status, "PASS");
  });

  test("project can't remove a mandatory category without trusted approval", () => {
    const a = run({ sql: "CREATE TABLE Users (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ fields: { password: { categories: [] } } }) } } });
    const r = find(a, "SEC-001", "Users.password");
    assert.equal(r.length, 1, "still checked");
    assert.notEqual(r[0]!.status, "PASS");
    assert.ok(r[0]!.status === "FAIL" || r[0]!.untrustedClaim);
    assert.equal(a.summary.mandatoryFailures >= 1, true);
  });

  test("project can't 'ignore' a credential field to dodge SEC-001", () => {
    const a = run({ sql: "CREATE TABLE Users (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { Users: ent({ fields: { password: "ignore" } }) } } });
    assert.ok(a.summary.mandatoryFailures >= 1);
  });

  test("PRIV-001 restricted data: inferred encryption → WARNING; declared → PASS (low); declared none → FAIL", () => {
    const sql = "CREATE TABLE Customers (id INT NOT NULL, passportNumberEnc VARBINARY(256), iban VARCHAR(34), PRIMARY KEY (id));";
    const a = run({ sql, trust: ALL_IN_SCOPE });
    assert.equal(one(a, "PRIV-001", "Customers.passportNumberEnc").status, "WARNING");
    assert.equal(one(a, "PRIV-001", "Customers.iban").status, "FAIL");
    const b = run({ sql, trust: ALL_IN_SCOPE, d: { entities: { Customers: ent({ fields: { passportNumberEnc: { protection: "encrypted", evidence: "KMS design" }, iban: { protection: "none" } } }) } } });
    assert.equal(one(b, "PRIV-001", "Customers.passportNumberEnc").status, "PASS");
    assert.equal(one(b, "PRIV-001", "Customers.passportNumberEnc").confidence, "low");
    assert.equal(one(b, "PRIV-001", "Customers.iban").status, "FAIL");
  });

  test("CON-004: declared protection contradicted by the type; a plausible type is fine", () => {
    const ok = run({ sql: "CREATE TABLE C (id INT NOT NULL, iban VARBINARY(256), dob DATE, PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { C: ent({ fields: { iban: { protection: "encrypted" } } }) } } });
    assert.equal(find(ok, "CON-004").filter((r) => r.status === "WARNING").length, 0);
    const dob = run({ sql: "CREATE TABLE C (id INT NOT NULL, dob DATE, PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { C: ent({ fields: { dob: { categories: ["PERSONAL"], protection: "encrypted" } } }) } } });
    assert.equal(one(dob, "CON-004", "C.dob").status, "WARNING");
    const a = run({ sql: "CREATE TABLE C (id INT NOT NULL, iban VARCHAR(34), PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { entities: { C: ent({ fields: { iban: { protection: "encrypted" } } }) } } });
    assert.ok(find(a, "CON-004").some((r) => r.status === "WARNING" || r.status === "FAIL"));
  });

  test("no PASS anywhere rests on inferred evidence alone", () => {
    const a = run({ sql: "CREATE TABLE Users (id INT NOT NULL, passwordHash VARCHAR(255), ssnEncrypted VARBINARY(64), panToken VARCHAR(64), PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { scope: { processesCardData: true, proposals: {} } } });
    for (const r of a.results.filter((x) => x.status === "PASS" && /^(SEC-001|PRIV-001|PCI-002)$/.test(x.ruleId))) {
      assert.fail(`${r.ruleId} ${r.target} passed on: ${r.evidence.map((e) => e.basis).join(",")}`);
    }
  });
});

describe("security, PCI and live rules", () => {
  test("PCI-001 card auth data is a mandatory FAIL", () => {
    const r = one(run({ sql: "CREATE TABLE Cards (id INT NOT NULL, cvv CHAR(4), PRIMARY KEY (id));", d: { scope: { processesCardData: true, proposals: {} } } }), "PCI-001", "Cards.cvv");
    assert.equal(r.status, "FAIL");
    assert.equal(r.mandatory, true);
  });

  test("SEC-002/003 audit entity and append-only triggers", () => {
    const noAudit = run({ sql: USERS, trust: ALL_IN_SCOPE, d: { auditEntity: "AuditLog" } });
    assert.equal(find(noAudit, "SEC-002")[0]!.status, "FAIL");
    const notSet = run({ sql: USERS, trust: ALL_IN_SCOPE });
    assert.notEqual(find(notSet, "SEC-002")[0]!.status, "PASS");
    const sql = `CREATE TABLE AuditLog (id INT NOT NULL, action VARCHAR(20), PRIMARY KEY (id));
DELIMITER ;;
CREATE TRIGGER a BEFORE UPDATE ON AuditLog FOR EACH ROW BEGIN SIGNAL SQLSTATE '45000'; END;;
CREATE TRIGGER b BEFORE DELETE ON AuditLog FOR EACH ROW BEGIN SIGNAL SQLSTATE '45000'; END;;
DELIMITER ;`;
    const withTriggers = run({ sql, trust: ALL_IN_SCOPE, d: { auditEntity: "AuditLog" } });
    assert.equal(find(withTriggers, "SEC-002")[0]!.status, "PASS");
    assert.equal(one(withTriggers, "SEC-003", "AuditLog").status, "WARNING", "configured, not proven");
    const onlyUpdate = run({ sql: sql.replace(/CREATE TRIGGER b[^\n]*\n/, ""), trust: ALL_IN_SCOPE, d: { auditEntity: "AuditLog" } });
    assert.equal(one(onlyUpdate, "SEC-003", "AuditLog").status, "FAIL");
  });

  test("SEC-004/005 tenant column and tenant-carrying foreign keys", () => {
    const sql = `CREATE TABLE Tenants (id INT NOT NULL, PRIMARY KEY (id));
CREATE TABLE Orders (id INT NOT NULL, tenantId INT NOT NULL, PRIMARY KEY (id));
CREATE TABLE Notes (id INT NOT NULL, orderId INT NOT NULL, PRIMARY KEY (id), CONSTRAINT f FOREIGN KEY (orderId) REFERENCES Orders (id));`;
    const a = run({ sql, trust: ALL_IN_SCOPE, d: { tenant: { field: "tenantId", rootEntity: "Tenants", exempt: [] } } });
    assert.equal(one(a, "SEC-004", "Orders").status, "PASS");
    assert.equal(one(a, "SEC-004", "Notes").status, "FAIL");
  });

  test("SEC-006/007 without a live source: not evaluated as PASS", () => {
    const a = run({ sql: USERS, trust: ALL_IN_SCOPE });
    for (const id of ["SEC-006", "SEC-007"]) for (const r of find(a, id)) assert.notEqual(r.status, "PASS");
  });

  test("SEC-006/007 with live observations", () => {
    const base: LiveObservations = { sourceId: "live", engine: "mysql", serverVersion: "8.4", tls: { encrypted: true, version: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384", certificateVerified: true }, privileges: { allowed: true, refused: [], checked: ["SELECT"] } };
    const ok = run({ models: [modelOf(USERS, "deployed", "live")], live: [base], trust: ALL_IN_SCOPE });
    assert.equal(find(ok, "SEC-006")[0]!.status, "PASS");
    assert.equal(find(ok, "SEC-007")[0]!.status, "PASS");
    const bad = run({ models: [modelOf(USERS, "deployed", "live")], live: [{ ...base, tls: { ...base.tls!, error: "self-signed certificate", certificateVerified: false, encrypted: false }, privileges: { allowed: false, refused: ["INSERT"], checked: ["SELECT", "INSERT"] } }], trust: ALL_IN_SCOPE });
    assert.equal(find(bad, "SEC-006")[0]!.status, "FAIL");
    assert.equal(find(bad, "SEC-007")[0]!.status, "FAIL");
    const none = run({ models: [modelOf(USERS, "deployed", "live")], live: [{ ...base, tls: null, privileges: null }], trust: ALL_IN_SCOPE });
    assert.equal(find(none, "SEC-006")[0]!.status, "UNKNOWN");
    assert.equal(find(none, "SEC-007")[0]!.status, "UNKNOWN");
  });
});

describe("audit trail guess", () => {
  test("prefers AuditLog over a lookup table like AuditActions", async () => {
    const { guessAuditEntity } = await import("../../src/core/rules/security.js");
    const names = (xs: string[]) => guessAuditEntity(xs.map((name) => ({ name })))?.name;
    assert.equal(names(["AuditActions", "AuditLog", "AuditChainHead"]), "AuditLog");
    assert.equal(names(["AuditActions", "AuditTypes"]), undefined);
    assert.equal(names(["Audit"]), "Audit");
    assert.equal(names(["Users"]), undefined);
    const a = run({ sql: "CREATE TABLE AuditActions (code VARCHAR(10) NOT NULL, PRIMARY KEY (code)); CREATE TABLE AuditLog (id INT NOT NULL, PRIMARY KEY (id));", trust: ALL_IN_SCOPE });
    assert.match(find(a, "SEC-002")[0]!.message, /^AuditLog looks like/);
  });
});

describe("data quality and conflicts", () => {
  test("DQ-001..004", () => {
    const a = run({ sql: `CREATE TABLE Customers (id INT NOT NULL, PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4;
CREATE TABLE NoKey (x INT) DEFAULT CHARSET=latin1;
CREATE TABLE Orders (id INT NOT NULL, customerId INT, price FLOAT, total DECIMAL(10,2), PRIMARY KEY (id)) DEFAULT CHARSET=utf8mb4;`, trust: ALL_IN_SCOPE });
    assert.equal(one(a, "DQ-001", "NoKey").status, "FAIL");
    assert.equal(one(a, "DQ-002", "Orders.customerId").status, "WARNING");
    assert.equal(one(a, "DQ-003", "Orders.price").status, "FAIL");
    assert.equal(find(a, "DQ-003", "Orders.total").filter((r) => r.status === "FAIL").length, 0);
    assert.equal(one(a, "DQ-004", "NoKey").status, "WARNING");
  });

  test("CON-001..003: design vs deployed differences are reported, never resolved", () => {
    const design = modelOf("CREATE TABLE A (id INT NOT NULL, x VARCHAR(10) NOT NULL, PRIMARY KEY (id)); CREATE TABLE OnlyDesign (id INT NOT NULL, PRIMARY KEY (id));");
    const live = modelOf("CREATE TABLE A (id INT NOT NULL, x VARCHAR(20) NULL, PRIMARY KEY (id)); CREATE TABLE OnlyLive (id INT NOT NULL, PRIMARY KEY (id));", "deployed", "live");
    const a = run({ models: [design, live], trust: ALL_IN_SCOPE });
    const con = a.results.filter((r) => r.ruleId.startsWith("CON-") && r.status !== "PASS");
    const targets = con.map((r) => r.target).join(" ");
    assert.match(targets, /OnlyDesign/);
    assert.match(targets, /OnlyLive/);
    assert.match(targets, /A\.x/);
    const ax = con.find((r) => r.target === "A.x")!;
    assert.ok(ax.evidence.some((e) => e.layer === "intended") && ax.evidence.some((e) => e.layer === "deployed"), "both evidence items");
  });
});

describe("scope, overrides and exceptions", () => {
  test("undetermined scope turns results UNKNOWN but keeps the underlying status", () => {
    const r = one(run({ sql: USERS }), "GOV-004", "Users");
    assert.equal(r.status, "UNKNOWN");
    assert.equal(r.underlyingStatus, "FAIL");
  });

  test("a law can't be proposed out of scope by the project; a framework can", () => {
    const a = run({ sql: USERS, d: { scope: { proposals: { gdpr: { decision: "not-applicable", reason: "no EU" }, dama: { decision: "not-applicable", reason: "n/a" } } } } });
    assert.equal(a.scope.find((s) => s.standard === "gdpr")!.decision, "undetermined");
    assert.equal(a.scope.find((s) => s.standard === "dama")!.decision, "not-applicable");
    const b = run({ sql: USERS, trust: { scopeApprovals: [{ standard: "gdpr", decision: "not-applicable", reason: "No EU processing", approvedBy: "DPO", date: "2026-12-01" }] } });
    assert.equal(b.scope.find((s) => s.standard === "gdpr")!.source, "trusted-approval");
  });

  test("mandatory checks ignore scope: SEC-001 FAIL stays FAIL with everything out of scope", () => {
    const allOut = ["pdpl", "pdpl-er", "gdpr", "pci-dss", "owasp-asvs", "iso27001", "dama"].map((standard) => ({ standard, decision: "not-applicable" as const, reason: "x", approvedBy: "x", date: "2026-12-01" }));
    const r = one(run({ sql: "CREATE TABLE U (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id));", trust: { scopeApprovals: allOut } }), "SEC-001", "U.password");
    assert.equal(r.status, "FAIL");
  });

  test("rule overrides: off and severity work for normal rules, are ignored for mandatory ones (CFG-001)", () => {
    const a = run({ sql: "CREATE TABLE U (id INT NOT NULL, password VARCHAR(64), price FLOAT, PRIMARY KEY (id));", trust: ALL_IN_SCOPE, d: { ruleOverrides: { "SEC-001": "off", "PCI-001": { severity: "info" }, "DQ-003": { severity: "low" }, "DQ-001": "off" } } });
    assert.equal(one(a, "SEC-001", "U.password").status, "FAIL");
    assert.equal(one(a, "SEC-001", "U.password").severity, "critical");
    assert.equal(one(a, "DQ-003", "U.price").severity, "low");
    assert.equal(find(a, "DQ-001")[0]!.status, "NOT_APPLICABLE");
    assert.ok(find(a, "CFG-001").some((r) => r.status === "WARNING" && /SEC-001/.test(r.target + r.message)));
  });

  test("admin policy can add mandatory rules", () => {
    const a = run({ sql: "CREATE TABLE U (id INT NOT NULL, price FLOAT, PRIMARY KEY (id));", trust: { ...ALL_IN_SCOPE, extraMandatoryRules: ["DQ-003"] }, d: { ruleOverrides: { "DQ-003": "off" } } });
    const r = one(a, "DQ-003", "U.price");
    assert.equal(r.mandatory, true);
    assert.equal(r.status, "FAIL");
  });

  test("exceptions: requested only → no effect; approved → EXCEPTION; expired → back to FAIL", () => {
    const sql = "CREATE TABLE P (id INT NOT NULL, fee DOUBLE, PRIMARY KEY (id));";
    const exceptions = [{ id: "EX-1", rule: "DQ-003", target: "P.fee", reason: "legacy" }];
    assert.equal(one(run({ sql, trust: ALL_IN_SCOPE, d: { exceptions } }), "DQ-003", "P.fee").status, "FAIL");
    const approval = { id: "EX-1", rule: "DQ-003", target: "P.fee", approvedBy: "Risk Owner", approvedOn: "2026-12-01", expires: "2027-01-31", reason: "legacy" };
    const ok = one(run({ sql, trust: { ...ALL_IN_SCOPE, exceptionApprovals: [approval] }, d: { exceptions } }), "DQ-003", "P.fee");
    assert.equal(ok.status, "EXCEPTION");
    assert.equal(ok.underlyingStatus, "FAIL");
    const later = run({ sql, now: new Date("2027-03-01T00:00:00Z"), trust: { ...ALL_IN_SCOPE, exceptionApprovals: [approval] }, d: { exceptions } });
    assert.equal(one(later, "DQ-003", "P.fee").status, "FAIL");
    assert.ok(find(later, "CFG-002").some((r) => r.status !== "PASS" && /expired/i.test(r.message)));
  });

  test("an approved exception never applies to a mandatory failure", () => {
    const sql = "CREATE TABLE U (id INT NOT NULL, password VARCHAR(64), PRIMARY KEY (id));";
    const a = run({ sql, trust: { ...ALL_IN_SCOPE, exceptionApprovals: [{ id: "EX-9", rule: "SEC-001", target: "U.password", approvedBy: "Someone", approvedOn: "2026-12-01", expires: null, reason: "please" }] }, d: { exceptions: [{ id: "EX-9", rule: "SEC-001", target: "U.password", reason: "please" }] } });
    assert.equal(one(a, "SEC-001", "U.password").status, "FAIL");
    assert.equal(a.summary.mandatoryFailures, 1);
  });
});

describe("completeness", () => {
  test("parse errors, no sources and no entities mark the run incomplete", () => {
    assert.equal(run({ sql: "CREATE TABLE A (id INT NOT NULL, ((( ;" }).complete, false);
    assert.equal(run({}).complete, false);
    assert.equal(run({ sql: "" }).complete, false);
    assert.equal(run({ sql: USERS }).complete, true);
    assert.equal(run({ sql: USERS, incomplete: ["live source refused"] }).complete, false);
  });

  test("coverage lists every control with a state", () => {
    const a = run({ sql: USERS, trust: ALL_IN_SCOPE });
    assert.ok(a.coverage.length > 20);
    for (const c of a.coverage) assert.ok(["verified", "declared-only", "unverified", "undetermined-scope", "out-of-scope"].includes(c.state));
    const b = run({ sql: USERS });
    assert.ok(b.coverage.some((c) => c.state === "undetermined-scope"));
  });

  test("generatedAt is the injected clock", () => {
    assert.equal(run({ sql: USERS }).generatedAt, NOW.toISOString());
  });
});

describe("fixes found on a large project", () => {
  test("credentials tied to a person count as personal data (GOV-004/005)", () => {
    const sql = [
      "CREATE TABLE Members (id INT NOT NULL, PRIMARY KEY (id));",
      "CREATE TABLE LoginSecrets (id INT NOT NULL, memberId INT NOT NULL, secretHash VARCHAR(255), PRIMARY KEY (id), CONSTRAINT fk1 FOREIGN KEY (memberId) REFERENCES Members (id));",
      "CREATE TABLE SignInTokens (id INT NOT NULL, userId INT NOT NULL, tokenHash VARCHAR(255), PRIMARY KEY (id));",
      "CREATE TABLE ServiceKeys (id INT NOT NULL, apiKeyHash VARCHAR(255), PRIMARY KEY (id));",
    ].join("\n");
    const a = run({ sql, trust: ALL_IN_SCOPE });
    assert.equal(one(a, "GOV-004", "LoginSecrets").status, "FAIL", "linked by foreign key");
    assert.equal(one(a, "GOV-005", "SignInTokens").status, "FAIL", "linked by a person key");
    assert.equal(find(a, "GOV-004", "ServiceKeys").length, 0, "a machine credential is not personal data");
  });

  test("GOV-010 asks what free-form fields hold, and passes once recorded", () => {
    const sql = "CREATE TABLE SupportTickets (id INT NOT NULL, notes TEXT, payload JSON, rulesConfig JSON, PRIMARY KEY (id));";
    const open = run({ sql, trust: ALL_IN_SCOPE });
    assert.equal(one(open, "GOV-010", "SupportTickets.notes").status, "WARNING");
    assert.equal(one(open, "GOV-010", "SupportTickets.payload").severity, "low");
    assert.equal(find(open, "GOV-010", "SupportTickets.rulesConfig").length, 0);
    const done = run({ sql, trust: ALL_IN_SCOPE, d: { entities: { SupportTickets: ent({ fields: { notes: { categories: ["PERSONAL"] } } }) } } });
    assert.equal(one(done, "GOV-010", "SupportTickets.notes").status, "PASS", "classified as personal");
    const none = run({ sql, trust: ALL_IN_SCOPE, d: { entities: { SupportTickets: ent({ fields: { payload: { categories: [] } } }) } } });
    assert.equal(one(none, "GOV-010", "SupportTickets.payload").status, "PASS");
  });
});
