// Privacy, security and PCI rules. SEC-001, SEC-006, SEC-007, PCI-001 and PCI-002 are mandatory: the project config
// can't turn them off, exceptions and baselines can't accept their failures.
import type { Category, Protection } from "../decisions.js";
import { findField } from "../model.js";
import { words, type FieldClass } from "../classify.js";
import type { Evidence } from "../types.js";
import {
  classOf, declared, entityEvidence, fieldTarget, inScope, inferred, mandatoryCategories,
  type Draft, type MergedEntity, type RuleContext, type RuleDef,
} from "./rule.js";

const RESTRICTED_NON_SECRET: Category[] = ["GOVERNMENT_ID", "FINANCIAL_ID", "SPECIAL_CATEGORY"];
const PASSWORD_WORDS = new Set(["password", "passwd", "pwd", "passphrase"]);
const LOG_ENTITY = /(log|audit|history|event|attempt|trail)/i;

type ProtectionCheck = {
  accept: Protection[];
  /** Mandatory checks: untrusted declarations alone don't pass; they are flagged. */
  mandatory: boolean;
  failSeverity: "critical" | "high";
  what: string;
};

/** Shared logic for "this sensitive field must be protected". */
function protectionDraft(ctx: RuleContext, e: MergedEntity, fc: FieldClass, check: ProtectionCheck, removedByProject: Category[]): Draft {
  const target = fieldTarget(e.name, fc.field);
  const f = findField(e, fc.field);
  const where = entityEvidence(e, `field ${fc.field} (${f?.type ?? "unknown type"})`, f?.location);
  const trusted = ctx.trust.fieldApprovals.find((a) => a.entity.toLowerCase() === e.name.toLowerCase() && a.field.toLowerCase() === fc.field.toLowerCase() && a.protection);
  if (trusted?.protection) {
    const ok = check.accept.includes(trusted.protection);
    return {
      target,
      status: ok ? "PASS" : "FAIL",
      severity: ok ? undefined : check.failSeverity,
      confidence: "medium",
      message: ok
        ? `${check.what}: protection "${trusted.protection}" approved by ${trusted.approvedBy} on ${trusted.date} (trusted policy). The tool can't observe application-level protection itself.`
        : `${check.what}: approved protection "${trusted.protection}" is not acceptable here (needs ${check.accept.join(" or ")}).`,
      evidence: [where, { layer: "intended", basis: "declared", detail: `trusted approval: ${trusted.protection} (evidence: ${trusted.evidence})` }],
    };
  }
  if (removedByProject.length) {
    return {
      target,
      status: "WARNING",
      severity: check.failSeverity,
      confidence: "low",
      untrustedClaim: check.mandatory,
      message: `${check.what}: the project config says this field is not ${removedByProject.join("/")}, but the name suggests it is. Mandatory checks accept that only from the trusted policy (approvals.fields).`,
      evidence: [where, inferred(fc.indicators.join("; ")), declared("project config removed the category (untrusted)")],
    };
  }
  const p = fc.protection;
  if (p?.basis === "declared") {
    if (p.value === "none") return { target, status: "FAIL", severity: check.failSeverity, confidence: "high", message: `${check.what}: declared as unprotected.`, evidence: [where, declared("protection: none")] };
    if (!check.accept.includes(p.value)) return { target, status: "FAIL", severity: check.failSeverity, confidence: "high", message: `${check.what}: declared "${p.value}", which is not acceptable here (needs ${check.accept.join(" or ")}).`, evidence: [where, declared(`protection: ${p.value}`)] };
    const corroborated = inferProtection(fc, f?.comment ?? null, f?.type ?? "") === p.value;
    if (check.mandatory && !corroborated) {
      return {
        target,
        status: "WARNING",
        severity: check.failSeverity,
        confidence: "low",
        untrustedClaim: true,
        message: `${check.what}: the project config declares "${p.value}", but nothing in the schema supports it. For a mandatory check, confirm it in the trusted policy (approvals.fields) with evidence.`,
        evidence: [where, declared(`protection: ${p.value} (project config, untrusted)`)],
      };
    }
    return {
      target,
      status: "PASS",
      severity: undefined,
      confidence: "low",
      message: `${check.what}: declared "${p.value}"${corroborated ? ", consistent with the schema" : ""}. This is a declaration; the tool can't verify application-level protection.`,
      evidence: [where, declared(`protection: ${p.value}${fc.declaredEvidence ? ` (evidence: ${fc.declaredEvidence})` : ""}`)],
    };
  }
  if (p?.basis === "inferred") {
    if (!check.accept.includes(p.value)) return { target, status: "FAIL", severity: check.failSeverity, confidence: "medium", message: `${check.what}: looks ${p.value}, which is not acceptable here (needs ${check.accept.join(" or ")}).`, evidence: [where, inferred(p.indicators.join("; "))] };
    return { target, status: "WARNING", confidence: "low", message: `${check.what}: looks ${p.value} (${p.indicators.join("; ")}), but names and types don't prove it. Declare the protection to confirm.`, evidence: [where, inferred(p.indicators.join("; "))] };
  }
  return { target, status: "FAIL", severity: check.failSeverity, confidence: "medium", message: `${check.what}: no protection is declared and nothing suggests one.`, evidence: [where, inferred(fc.indicators.join("; "))] };
}

/** Re-runs the name/comment protection hint for a field (used to see whether a declaration is corroborated). */
function inferProtection(fc: FieldClass, comment: string | null, type: string): Protection | null {
  const w = words(fc.field);
  if (w.some((x) => ["hash", "hashed", "digest", "fingerprint", "hmac", "sha256", "bcrypt", "argon2", "scrypt"].includes(x)) || /\b(hash(ed)?|argon2|bcrypt|scrypt|hmac|sha-?256)\b/i.test(comment ?? "")) return "hashed";
  if (w.some((x) => ["enc", "encrypted", "cipher", "ciphertext", "crypt", "sealed"].includes(x)) || /\bencrypt/i.test(comment ?? "") ) return "encrypted";
  if (w.some((x) => ["last4", "masked", "mask", "truncated", "suffix", "first6", "redacted"].includes(x))) return "masked";
  void type;
  return null;
}

function forEachMandatoryField(ctx: RuleContext, wanted: Category[], fn: (e: MergedEntity, fc: FieldClass, removed: Category[]) => Draft | null): Draft[] {
  const out: Draft[] = [];
  for (const e of ctx.entities) {
    for (const fc of classOf(ctx, e.name)?.fields ?? []) {
      const m = mandatoryCategories(ctx, e.name, fc.field);
      if (!m.categories.some((c) => wanted.includes(c))) continue;
      const removed = m.removedByProject.filter((c) => wanted.includes(c));
      const d = fn(e, fc, removed);
      if (d) {
        if (e.ignoredByProject) d.message += " (The project config asks to ignore this entity; mandatory checks still apply.)";
        out.push(d);
      }
    }
  }
  return out;
}

export const PRIV_001: RuleDef = {
  id: "PRIV-001",
  title: "Restricted personal data is protected",
  severity: "high",
  controls: ["owasp-asvs:14.1.2", "owasp-asvs:14.2.4", "gdpr:Art. 32", "gdpr:Art. 9", "pdpl-er:Art. 26", "pdpl:topic:sensitive-data", "iso27001:A.8.24", "iso27001:A.5.34", "dama:Data Security"],
  remediation: {
    summary: "Encrypt (or tokenise) government IDs, financial account numbers and special-category data at rest, and record it.",
    steps: [
      "Encrypt the value in the application (e.g. AES-256-GCM with keys in a key management service) or tokenise it.",
      "Store a keyed hash next to it if you need to search or detect duplicates.",
      "Record `protection:` and `evidence:` for the field in governance.yaml.",
    ],
    example: "entities:\n  Customers:\n    fields:\n      nationalIdEnc: { categories: [GOVERNMENT_ID], protection: encrypted, evidence: \"KMS design doc, section 3\" }",
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      for (const fc of classOf(ctx, e.name)?.fields ?? []) {
        if (!fc.categories.some((c) => RESTRICTED_NON_SECRET.includes(c))) continue;
        out.push(protectionDraft(ctx, e, fc, { accept: ["encrypted", "tokenized", "hashed", "masked"], mandatory: false, failSeverity: "high", what: "Restricted personal data" }, []));
      }
    }
    return out;
  },
};

export const PRIV_002: RuleDef = {
  id: "PRIV-002",
  title: "Logs and audit trails don't hold unnecessary personal data",
  severity: "medium",
  controls: ["owasp-asvs:16.2.5", "iso27001:A.8.15", "gdpr:Art. 5(1)(c)"],
  remediation: {
    summary: "Keep only the personal data the log needs, masked or hashed where possible.",
    steps: ["Replace raw values with ids, keyed hashes or masked forms.", "Set a retention period for the log."],
  },
  evaluate(ctx) {
    const out: Draft[] = [];
    for (const e of inScope(ctx)) {
      if (!LOG_ENTITY.test(e.name)) continue;
      const personal = (classOf(ctx, e.name)?.fields ?? []).filter((f) => f.categories.length && !(f.protection && f.protection.value !== "none"));
      if (personal.length) out.push({ target: e.name, status: "WARNING", confidence: "low", message: `A log-like entity holds unprotected personal data: ${personal.map((f) => f.field).join(", ")}.`, evidence: [entityEvidence(e, "log-like entity name"), inferred(personal.map((f) => `${f.field}: ${f.categories.join("/")}`).join("; "))] });
    }
    return out;
  },
};

export const SEC_001: RuleDef = {
  id: "SEC-001",
  title: "Credentials are never stored readable",
  severity: "critical",
  controls: ["owasp-asvs:11.4.2", "owasp-asvs:11.4.1", "owasp-asvs:13.3.1", "iso27001:A.5.17", "pci-dss:8.3.2"],
  remediation: {
    summary: "Hash passwords with a password hashing function; hash tokens; encrypt secrets that must be recovered.",
    steps: [
      "Passwords: Argon2id, scrypt or bcrypt with current parameters; never encryption.",
      "Session, reset and API tokens: store only a SHA-256 (or keyed) hash of a long random token.",
      "Secrets that must be read back (e.g. MFA seeds): encrypt with keys held outside the database.",
      "Confirm the protection in the trusted policy (approvals.fields) with evidence.",
    ],
    example: "passwordHash VARCHAR(255) NOT NULL COMMENT 'Argon2id encoded hash'",
  },
  evaluate(ctx) {
    return forEachMandatoryField(ctx, ["CREDENTIAL"], (e, fc, removed) => {
      const isPassword = words(fc.field).some((w) => PASSWORD_WORDS.has(w));
      return protectionDraft(ctx, e, fc, { accept: isPassword ? ["hashed"] : ["hashed", "encrypted"], mandatory: true, failSeverity: "critical", what: isPassword ? "Password" : "Credential or secret" }, removed);
    });
  },
};

export const PCI_001: RuleDef = {
  id: "PCI-001",
  title: "Sensitive authentication data is not stored",
  severity: "critical",
  controls: ["pci-dss:3.3.1"],
  remediation: {
    summary: "Don't store card verification codes, PINs or track data after authorisation; remove the field.",
    steps: ["Drop the field and purge existing values.", "Make sure no copy remains in logs, backups or other tables."],
  },
  evaluate(ctx) {
    return forEachMandatoryField(ctx, ["CARD_AUTH_DATA"], (e, fc, removed) => {
      const f = findField(e, fc.field);
      const where = entityEvidence(e, `field ${fc.field}`, f?.location);
      if (removed.length) return { target: fieldTarget(e.name, fc.field), status: "WARNING", severity: "critical", confidence: "low", untrustedClaim: true, message: "The name suggests sensitive authentication data; the project config says otherwise. Mandatory checks accept that only from the trusted policy.", evidence: [where, inferred(fc.indicators.join("; "))] };
      return { target: fieldTarget(e.name, fc.field), status: "FAIL", confidence: "medium", message: "A field that looks like card verification code, PIN or track data exists. It must not be stored after authorisation, even encrypted.", evidence: [where, inferred(fc.indicators.join("; "))] };
    });
  },
};

export const PCI_002: RuleDef = {
  id: "PCI-002",
  title: "Card numbers (PAN) are unreadable wherever stored",
  severity: "critical",
  controls: ["pci-dss:3.5.1"],
  remediation: {
    summary: "Store only a token, a truncated form, a keyed hash, or the PAN encrypted with strong cryptography.",
    steps: ["Prefer tokenisation through your payment provider.", "Confirm the protection in the trusted policy (approvals.fields) with evidence."],
  },
  evaluate(ctx) {
    return forEachMandatoryField(ctx, ["CARD_DATA"], (e, fc, removed) =>
      protectionDraft(ctx, e, fc, { accept: ["tokenized", "encrypted", "hashed", "masked"], mandatory: true, failSeverity: "critical", what: "Card number" }, removed),
    );
  },
};

/**
 * The most likely audit trail by name: "AuditLog", "AuditTrail", "AuditEvents" beat a plain "Audit…" table, and
 * lookup tables ("AuditActions", "AuditTypes") are never picked. Only a guess: the project should name it.
 */
export function guessAuditEntity<E extends { name: string }>(entities: E[]): E | undefined {
  const score = (n: string) => {
    if (!/audit/i.test(n) || /(action|type|code|categor|kind|status|setting|config|head|definition)s?$/i.test(n)) return 0;
    return /(log|logs|trail|events?|entries|records?|history)$/i.test(n) ? 2 : 1;
  };
  let best: E | undefined;
  for (const e of entities) if (score(e.name) > (best ? score(best.name) : 0)) best = e;
  return best;
}

export const SEC_002: RuleDef = {
  id: "SEC-002",
  title: "An audit trail exists",
  severity: "high",
  controls: ["owasp-asvs:16.1.1", "iso27001:A.8.15", "gdpr:Art. 5(2)"],
  remediation: {
    summary: "Keep an audit trail of who did what, and name it in governance.yaml.",
    steps: ["Create an append-only audit entity (who, what, when, outcome; no secrets).", "Set `auditEntity:` in governance.yaml."],
  },
  evaluate(ctx) {
    const name = ctx.decisions.auditEntity;
    if (name) {
      const e = ctx.entities.find((x) => x.name.toLowerCase() === name.toLowerCase());
      return [e
        ? { target: "project", status: "PASS", confidence: "high", message: `Audit entity ${e.name} exists.`, evidence: [declared(`auditEntity: ${name}`), entityEvidence(e, "entity exists")] }
        : { target: "project", status: "FAIL", confidence: "high", message: `auditEntity "${name}" is not in the schema.`, evidence: [declared(`auditEntity: ${name}`)] }];
    }
    const guess = guessAuditEntity(ctx.entities);
    if (guess) return [{ target: "project", status: "WARNING", confidence: "low", message: `${guess.name} looks like an audit trail. Name it with \`auditEntity:\` to confirm.`, evidence: [inferred(`entity name ${guess.name}`)] }];
    return [{ target: "project", status: "FAIL", confidence: "medium", message: "No audit trail entity was found or declared.", evidence: [inferred("no entity name contains 'audit' and no auditEntity declared")] }];
  },
};

function auditEntity(ctx: RuleContext): MergedEntity | undefined {
  const name = ctx.decisions.auditEntity;
  return name ? ctx.entities.find((x) => x.name.toLowerCase() === name.toLowerCase()) : guessAuditEntity(ctx.entities);
}

export const SEC_003: RuleDef = {
  id: "SEC-003",
  title: "The audit trail can't be changed or deleted",
  severity: "medium",
  controls: ["owasp-asvs:16.4.2", "iso27001:A.8.15", "pci-dss:10.3"],
  needs: ["triggers"],
  remediation: {
    summary: "Make the audit trail append-only and prove it.",
    steps: [
      "Add BEFORE UPDATE and BEFORE DELETE triggers that SIGNAL an error, and give the application's database user no UPDATE or DELETE right on it.",
      "Test that an UPDATE and a DELETE are refused, and record the result as an attestation.",
    ],
    example: "CREATE TRIGGER trg_audit_no_update BEFORE UPDATE ON AuditLog FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'append-only';",
  },
  evaluate(ctx) {
    const e = auditEntity(ctx);
    if (!e) return [];
    const upd = e.triggers.find((t) => t.timing === "BEFORE" && t.event === "UPDATE" && t.refuses);
    const del = e.triggers.find((t) => t.timing === "BEFORE" && t.event === "DELETE" && t.refuses);
    if (!e.triggerOrigin) return [{ target: e.name, status: "UNKNOWN", confidence: "low", message: "No source that can show triggers covers this entity.", evidence: [entityEvidence(e, "triggers not visible")] }];
    const ev: Evidence[] = [upd, del].filter((t) => t !== undefined).map((t) => ({ layer: e.triggerOrigin!.layer, basis: e.triggerOrigin!.basis, detail: `trigger ${t!.name} refuses ${t!.event}`, location: t!.location }));
    if (!upd || !del) {
      const missing = [!upd && "UPDATE", !del && "DELETE"].filter(Boolean).join(" and ");
      return [{ target: e.name, status: "FAIL", confidence: e.triggerOrigin.layer === "deployed" ? "high" : "medium", message: `Nothing refuses ${missing} on the audit trail.`, evidence: ev.length ? ev : [entityEvidence(e, "no refusing triggers")] }];
    }
    const att = ctx.decisions.attestations.find((a) => a.rule === "SEC-003" && a.target.toLowerCase() === e.name.toLowerCase());
    if (att) return [{ target: e.name, status: "PASS", confidence: "medium", message: `Refusing triggers exist; tested on ${att.date} (attestation).`, evidence: [...ev, declared(`attestation: ${att.statement} (evidence: ${att.evidence})`, "behaviour")] }];
    return [{ target: e.name, status: "WARNING", confidence: "medium", message: `Refusing triggers are ${e.triggerOrigin.layer === "deployed" ? "deployed" : "in the design"}, but nothing shows they work (a privileged user or a disabled trigger would bypass them). Configured is not the same as effective.`, evidence: ev }];
  },
};

function tenantEntities(ctx: RuleContext) {
  const t = ctx.decisions.tenant!;
  return inScope(ctx).filter((e) => !t.exempt.some((p) => globIn(p, e.name)) && e.name.toLowerCase() !== (t.rootEntity ?? "").toLowerCase());
}
function globIn(p: string, v: string) {
  return new RegExp(`^${p.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`, "i").test(v);
}

export const SEC_004: RuleDef = {
  id: "SEC-004",
  title: "Tenant-owned entities carry the tenant field",
  severity: "high",
  controls: ["owasp-asvs:8.4.1", "owasp-asvs:8.2.2", "iso27001:A.8.3"],
  remediation: { summary: "Add the tenant field to the entity, or list the entity as shared (exempt) if it really is.", steps: ["Add the tenant column (NOT NULL) with a foreign key to the tenant root.", "Or add the entity to `tenant.exempt` in governance.yaml."] },
  evaluate(ctx) {
    const t = ctx.decisions.tenant;
    if (!t) return [{ target: "project", status: "NOT_APPLICABLE", confidence: "low", message: "The project config declares no tenant field (single-tenant).", evidence: [declared("no tenant section")] }];
    return tenantEntities(ctx).map((e): Draft => {
      const f = findField(e, t.field);
      if (f && !f.nullable) return { target: e.name, status: "PASS", confidence: "high", message: `Has ${t.field} (NOT NULL).`, evidence: [entityEvidence(e, `${t.field} ${f.type} NOT NULL`, f.location)] };
      if (f) return { target: e.name, status: "FAIL", severity: "medium", confidence: "high", message: `${t.field} exists but allows NULL.`, evidence: [entityEvidence(e, `${t.field} nullable`, f.location)] };
      return { target: e.name, status: "FAIL", confidence: "high", message: `No ${t.field} field: rows can't be tied to a tenant.`, evidence: [entityEvidence(e, `${t.field} missing`)] };
    });
  },
};

export const SEC_005: RuleDef = {
  id: "SEC-005",
  title: "Links between tenant-owned entities include the tenant field",
  severity: "medium",
  controls: ["owasp-asvs:8.4.1", "dama:Data Modeling and Design"],
  needs: ["relations"],
  remediation: {
    summary: "Make the foreign key composite (tenant field + id), so the database refuses cross-tenant links.",
    steps: ["Add a UNIQUE (tenant, id) key on the parent.", "Point the child's foreign key at (tenant, parent id)."],
    example: "FOREIGN KEY (companyId, beneficiaryId) REFERENCES Beneficiaries (companyId, id)",
  },
  evaluate(ctx) {
    const t = ctx.decisions.tenant;
    if (!t) return [];
    const tenantNames = new Set(tenantEntities(ctx).map((e) => e.name.toLowerCase()));
    const out: Draft[] = [];
    for (const e of tenantEntities(ctx)) {
      for (const r of e.relations.filter((x) => x.kind === "enforced" && tenantNames.has(x.targetEntity.toLowerCase()))) {
        const target = `${e.name}->${r.targetEntity}(${r.fields.join(",")})`;
        if (r.fields.some((f) => f.toLowerCase() === t.field.toLowerCase())) out.push({ target, status: "PASS", confidence: "high", message: "The link includes the tenant field.", evidence: [entityEvidence(e, `foreign key (${r.fields.join(", ")})`)] });
        else out.push({ target, status: "WARNING", confidence: "high", message: `The link (${r.fields.join(", ")}) doesn't include ${t.field}: the database won't stop a cross-tenant link.`, evidence: [entityEvidence(e, `foreign key (${r.fields.join(", ")})`)] });
      }
    }
    return out;
  },
};

export const SEC_006: RuleDef = {
  id: "SEC-006",
  title: "Database connections use TLS with a verified certificate",
  severity: "critical",
  controls: ["owasp-asvs:12.3.1", "owasp-asvs:12.3.2", "iso27001:A.8.24"],
  needs: ["transport"],
  remediation: {
    summary: "Require TLS on the server and validate its certificate on every client.",
    steps: ["Server: require secure transport (e.g. require_secure_transport=ON) with a certificate from a trusted CA.", "Clients: verify the certificate and host name; give the CA file to the trusted connection profile."],
  },
  evaluate(ctx) {
    if (!ctx.live.length) return [{ target: "project", status: "NOT_APPLICABLE", confidence: "high", message: "No live connection in this assessment.", evidence: [declared("no live source")] }];
    return ctx.live.map((l): Draft => {
      if (!l.tls) return { target: `source:${l.sourceId}`, status: "UNKNOWN", confidence: "low", message: "No connection was attempted, so transport security couldn't be observed.", evidence: [declared("no connection")] };
      if (l.tls.error) return { target: `source:${l.sourceId}`, status: "FAIL", confidence: "high", message: `The connection was refused before any data was read: ${l.tls.error}`, evidence: [{ layer: "behaviour", basis: "observed", detail: l.tls.error, location: { sourceId: l.sourceId, logical: "TLS handshake" } }] };
      const ev: Evidence = { layer: "behaviour", basis: "observed", detail: `TLS ${l.tls.encrypted ? `${l.tls.version ?? "?"} ${l.tls.cipher ?? ""}`.trim() : "not used"}; certificate ${l.tls.certificateVerified ? "verified" : "not verified"}`, location: { sourceId: l.sourceId, logical: "session status" } };
      if (l.tls.encrypted && l.tls.certificateVerified) return { target: `source:${l.sourceId}`, status: "PASS", confidence: "high", message: "The connection used TLS and the server certificate was verified.", evidence: [ev] };
      return { target: `source:${l.sourceId}`, status: "FAIL", confidence: "high", message: l.tls.encrypted ? "TLS was used but the certificate was not verified." : "The connection was not encrypted.", evidence: [ev] };
    });
  },
};

export const SEC_007: RuleDef = {
  id: "SEC-007",
  title: "The assessment account is read-only (least privilege)",
  severity: "critical",
  controls: ["owasp-asvs:13.2.2", "iso27001:A.8.3"],
  needs: ["privileges"],
  remediation: {
    summary: "Use a dedicated account with SELECT only on the schema, and no roles that grant more.",
    steps: ["Revoke every write, DDL and admin privilege, including those inherited through roles (default, mandatory or grantable).", "Prefer a read replica."],
    example: "CREATE USER 'gov_reader'@'%' IDENTIFIED BY '...' REQUIRE SSL;\nGRANT SELECT ON shop.* TO 'gov_reader'@'%';",
  },
  evaluate(ctx) {
    if (!ctx.live.length) return [{ target: "project", status: "NOT_APPLICABLE", confidence: "high", message: "No live connection in this assessment.", evidence: [declared("no live source")] }];
    return ctx.live.map((l): Draft => {
      if (!l.privileges) return { target: `source:${l.sourceId}`, status: "UNKNOWN", confidence: "low", message: "The account's privileges couldn't be checked (no connection).", evidence: [declared("not checked")] };
      const ev: Evidence = { layer: "behaviour", basis: "observed", detail: l.privileges.allowed ? `only read privileges (${l.privileges.checked.join(", ") || "none listed"})` : `refused privileges: ${l.privileges.refused.join(", ")}`, location: { sourceId: l.sourceId, logical: "SHOW GRANTS" } };
      return l.privileges.allowed
        ? { target: `source:${l.sourceId}`, status: "PASS", confidence: "high", message: "The account has read privileges only, including through its roles.", evidence: [ev] }
        : { target: `source:${l.sourceId}`, status: "FAIL", confidence: "high", message: "The account can write or administer: the live check was stopped and the assessment is incomplete.", evidence: [ev] };
    });
  },
};

export const RET_001: RuleDef = {
  id: "RET-001",
  title: "No rows are kept past their retention period",
  severity: "high",
  controls: ["gdpr:Art. 5(1)(e)", "pdpl-er:Art. 27", "iso27001:A.8.10", "owasp-asvs:14.2.7"],
  needs: ["retentionCounts"],
  remediation: { summary: "Run (or fix) the deletion job, then check again.", steps: ["Delete or anonymise the overdue rows according to the policy.", "Schedule the job and alert when it fails."] },
  evaluate(ctx) {
    return ctx.live.flatMap((l) => (l.retentionCounts ?? []).map((r): Draft => {
      const ev: Evidence = { layer: "behaviour", basis: "observed", detail: `${r.overdue} row(s) with ${r.dateField} older than ${r.days} days (count only)`, location: { sourceId: l.sourceId, logical: "COUNT(*)" } };
      return r.overdue === 0
        ? { target: r.entity, status: "PASS", confidence: "high", message: "No rows past the retention period.", evidence: [ev] }
        : { target: r.entity, status: "FAIL", confidence: "high", message: `${r.overdue} row(s) past the retention period.`, evidence: [ev] };
    }));
  },
};

export const SECURITY_RULES = [PRIV_001, PRIV_002, SEC_001, SEC_002, SEC_003, SEC_004, SEC_005, SEC_006, SEC_007, PCI_001, PCI_002, RET_001];

