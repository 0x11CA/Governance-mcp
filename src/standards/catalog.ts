// The standards catalog. Data, not logic. Each reference records whether it has been checked against the official
// source. Only IDs and our own short paraphrases are stored; no standard text is copied.
import type { Obligation } from "../core/types.js";

export type StandardEntry = {
  id: string;
  name: string;
  version: string;
  obligation: Obligation;
  jurisdiction: string | null;
  sourceUrl: string;
  /** What was confirmed about the standard as a whole, and when. */
  verifiedNote: string;
};

export type ControlEntry = {
  /** Unique: `${standard}:${ref}`. */
  id: string;
  standard: string;
  ref: string;
  topic: string;
  verified: boolean;
  verifiedOn?: string;
  verifiedFrom?: string;
  /** Organisational or process controls the tool can't check from data stores; always reported as manual. */
  manual?: boolean;
};

export const STANDARDS: StandardEntry[] = [
  {
    id: "pdpl",
    name: "Oman Personal Data Protection Law",
    version: "Royal Decree 6/2022",
    obligation: "law",
    jurisdiction: "OM",
    sourceUrl: "https://mtcit.gov.om",
    verifiedNote: "Law number confirmed on mtcit.gov.om (2026-12-24). Article references of the law itself not yet checked.",
  },
  {
    id: "pdpl-er",
    name: "Executive Regulation of the Oman Personal Data Protection Law",
    version: "Ministerial Decision 34/2024 (issued 28 January 2024, Official Gazette 1531)",
    obligation: "regulation",
    jurisdiction: "OM",
    sourceUrl:
      "https://prod.mtcit.gov.om/itaportal/Data/English/DocLibrary/2024115131527120/Issuing%20the%20Executive%20Regulation%20of%20the%20Personal%20Data%20Protection%20Law.pdf",
    verifiedNote:
      "Decision number, date and article topics read from the official MTCIT PDF (2026-12-24). Entities have one year from entry into force to comply (Article II of the decision).",
  },
  {
    id: "gdpr",
    name: "General Data Protection Regulation",
    version: "Regulation (EU) 2016/679",
    obligation: "law",
    jurisdiction: "EU",
    sourceUrl: "https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/",
    verifiedNote:
      "Article numbers and headings checked on 2026-12-24 against the Official Journal text (OJ L 119, 4.5.2016) from the EU Publications Office (CELLAR, CELEX 32016R0679).",
  },
  {
    id: "pci-dss",
    name: "PCI Data Security Standard",
    version: "4.0.1",
    obligation: "industry-standard",
    jurisdiction: null,
    sourceUrl: "https://blog.pcisecuritystandards.org/just-published-pci-dss-v4-0-1",
    verifiedNote:
      "Release confirmed: published 11 June 2024 as a limited revision with no added or deleted requirements (PCI SSC blog, read 2026-12-24). Requirement numbers not yet checked against the standard document.",
  },
  {
    id: "owasp-asvs",
    name: "OWASP Application Security Verification Standard",
    version: "5.0.0",
    obligation: "framework",
    jurisdiction: null,
    sourceUrl: "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en",
    verifiedNote: "Release 5.0.0 (May 2025) and the requirement IDs used here read from the official v5.0.0 files (2026-12-24).",
  },
  {
    id: "iso27001",
    name: "ISO/IEC 27001 Annex A",
    version: "2022",
    obligation: "framework",
    jurisdiction: null,
    sourceUrl: "https://www.iso.org/standard/27001",
    verifiedNote: "Control titles checked against a secondary source only; the ISO text is not freely available.",
  },
  {
    id: "dama",
    name: "DAMA-DMBOK",
    version: "2nd edition",
    obligation: "framework",
    jurisdiction: null,
    sourceUrl: "https://www.dama.org/cpages/body-of-knowledge",
    verifiedNote: "Cited by knowledge area only.",
  },
];

const ASVS = { verified: true, verifiedOn: "2026-12-24", verifiedFrom: "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en" };
const ER = {
  verified: true,
  verifiedOn: "2026-12-24",
  verifiedFrom: STANDARDS.find((s) => s.id === "pdpl-er")!.sourceUrl,
};
const unverified = { verified: false };
const GDPR = { verified: true, verifiedOn: "2026-12-24", verifiedFrom: "http://publications.europa.eu/resource/celex/32016R0679" };

function c(standard: string, ref: string, topic: string, v: Partial<ControlEntry>): ControlEntry {
  return { id: `${standard}:${ref}`, standard, ref, topic, verified: false, ...v };
}

export const CONTROLS: ControlEntry[] = [
  // OWASP ASVS 5.0.0 (verified)
  c("owasp-asvs", "1.2.4", "Database queries use parameters or equivalent protection", ASVS),
  c("owasp-asvs", "8.2.2", "Data-specific access restricted to explicit permissions (IDOR/BOLA)", ASVS),
  c("owasp-asvs", "8.4.1", "Multi-tenant applications enforce cross-tenant controls", ASVS),
  c("owasp-asvs", "11.4.1", "Only approved hash functions are used", ASVS),
  c("owasp-asvs", "11.4.2", "Passwords stored with an approved password hashing function", ASVS),
  c("owasp-asvs", "12.3.1", "Encrypted transport for all connections, including databases, without plaintext fallback", ASVS),
  c("owasp-asvs", "12.3.2", "TLS clients validate server certificates", ASVS),
  c("owasp-asvs", "13.2.2", "Backend components run with least necessary privileges", ASVS),
  c("owasp-asvs", "13.3.1", "Secrets are managed by a secrets management solution, not stored in code", ASVS),
  c("owasp-asvs", "14.1.1", "Sensitive data identified and classified into protection levels", ASVS),
  c("owasp-asvs", "14.1.2", "Each protection level has documented requirements (encryption, retention, logging...)", ASVS),
  c("owasp-asvs", "14.2.4", "Controls for each data item implemented as its protection level requires", ASVS),
  c("owasp-asvs", "14.2.7", "Sensitive data has retention classification and outdated data is deleted", ASVS),
  c("owasp-asvs", "16.1.1", "Inventory of security logging exists", ASVS),
  c("owasp-asvs", "16.2.5", "Sensitive data in logs handled according to its protection level", ASVS),
  c("owasp-asvs", "16.4.2", "Logs protected from unauthorised access and modification", ASVS),

  // Oman PDPL Executive Regulation, MD 34/2024 (verified against the official PDF)
  c("pdpl-er", "Art. 4", "Explicit consent before processing", ER),
  c("pdpl-er", "Art. 5-10", "Authorisation from the Ministry (per Article 5 of the law)", ER),
  c("pdpl-er", "Art. 16-20", "Data subject rights: requests, deletion, copy, transfer", { ...ER, manual: true }),
  c("pdpl-er", "Art. 18", "Request to delete personal data", ER),
  c("pdpl-er", "Art. 26", "Controls preventing unauthorised access, alteration or misuse; recovery; testing", ER),
  c("pdpl-er", "Art. 27", "Retention based on legitimate reasons, with a defined period, stored securely", ER),
  c("pdpl-er", "Art. 28-29", "Register of processing activities, kept up to date", ER),
  c("pdpl-er", "Art. 30-33", "Breach notification (72 hours to the Competent Department), subject notice, breach records", { ...ER, manual: true }),
  c("pdpl-er", "Art. 34-36", "Personal data protection officer", { ...ER, manual: true }),
  c("pdpl-er", "Art. 37-40", "Transfer of personal data outside Oman", { ...ER, manual: true }),

  // Oman PDPL (the law): cited by topic until article references are checked
  c("pdpl", "topic:security", "Protection of personal data (law-level obligation)", unverified),
  c("pdpl", "topic:sensitive-data", "Special rules for sensitive personal data", unverified),

  // GDPR (verified against the Official Journal text, OJ L 119, 4.5.2016)
  c("gdpr", "Art. 5(1)(c)", "Data minimisation", GDPR),
  c("gdpr", "Art. 5(1)(e)", "Storage limitation", GDPR),
  c("gdpr", "Art. 5(2)", "Accountability", GDPR),
  c("gdpr", "Art. 6", "Lawfulness of processing", GDPR),
  c("gdpr", "Art. 9", "Special categories of personal data", GDPR),
  c("gdpr", "Art. 25", "Data protection by design and by default", GDPR),
  c("gdpr", "Art. 30", "Records of processing activities", GDPR),
  c("gdpr", "Art. 32", "Security of processing", GDPR),
  c("gdpr", "Art. 33", "Breach notification to the supervisory authority (within 72 hours where feasible)", { ...GDPR, manual: true }),
  c("gdpr", "Art. 35", "Data protection impact assessment", { ...GDPR, manual: true }),

  // PCI DSS 4.0.1 (requirement numbers unverified)
  c("pci-dss", "3.2.1", "Account data storage kept to a minimum with retention and disposal", unverified),
  c("pci-dss", "3.3.1", "Sensitive authentication data not retained after authorisation", unverified),
  c("pci-dss", "3.5.1", "PAN rendered unreadable wherever stored", unverified),
  c("pci-dss", "8.3.2", "Authentication factors unreadable in storage and transmission", unverified),
  c("pci-dss", "10.3", "Audit logs protected from destruction and unauthorised modification", unverified),

  // ISO/IEC 27001:2022 Annex A (titles from a secondary source)
  c("iso27001", "A.5.9", "Inventory of information and other associated assets", unverified),
  c("iso27001", "A.5.12", "Classification of information", unverified),
  c("iso27001", "A.5.17", "Authentication information", unverified),
  c("iso27001", "A.5.34", "Privacy and protection of PII", unverified),
  c("iso27001", "A.8.3", "Information access restriction", unverified),
  c("iso27001", "A.8.10", "Information deletion", unverified),
  c("iso27001", "A.8.15", "Logging", unverified),
  c("iso27001", "A.8.24", "Use of cryptography", unverified),

  // DAMA-DMBOK knowledge areas
  c("dama", "Data Governance", "Ownership and stewardship of data", unverified),
  c("dama", "Metadata Management", "Data is described and documented", unverified),
  c("dama", "Data Quality", "Data is accurate, consistent and has integrity", unverified),
  c("dama", "Data Security", "Data is protected according to its classification", unverified),
  c("dama", "Data Modeling and Design", "Structures enforce integrity", unverified),
];

export function standardById(id: string): StandardEntry | undefined {
  return STANDARDS.find((s) => s.id === id);
}

export function controlById(id: string): ControlEntry | undefined {
  return CONTROLS.find((c) => c.id === id);
}
