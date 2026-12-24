// Classification of fields: which ones look like personal or sensitive data, and whether there are hints that
// they're protected. Everything found from names, types and comments is an INDICATOR (basis "inferred"), never
// proof. A decision in governance.yaml (basis "declared") always wins over an indicator.
import type { Entity, Field } from "./model.js";
import { decisionsFor, fieldDecision, type Category, type Level, type ProjectDecisions, type Protection } from "./decisions.js";

type Term = { words: string[]; category: Category };

const T = (category: Category, ...phrases: string[]): Term[] => phrases.map((p) => ({ words: p.split(" "), category }));

const TERMS: Term[] = [
  ...T("CARD_AUTH_DATA", "cvv", "cvv2", "cvc", "cvc2", "card verification", "pin block", "track data", "track1", "track2", "magstripe"),
  ...T("CARD_DATA", "pan", "card number", "cardnumber", "cc number", "credit card", "primary account number"),
  ...T("CREDENTIAL", "password", "passwd", "pwd", "passphrase", "secret", "api key", "apikey", "access token", "refresh token", "token", "otp", "totp", "mfa secret", "private key", "pin", "security answer", "recovery code", "client secret"),
  ...T("FINANCIAL_ID", "iban", "account number", "accountnumber", "account no", "bank account", "routing number", "sort code", "account masked", "masked account", "account fingerprint", "account hash", "account last4"),
  ...T("GOVERNMENT_ID", "passport", "national id", "nationalid", "civil id", "civil number", "ssn", "social security", "tax number", "tax id", "tin", "id number", "identity number", "driver license", "driving licence", "driving license", "resident card", "residence permit", "nin"),
  ...T("SPECIAL_CATEGORY", "religion", "religious", "ethnicity", "ethnic", "race", "racial", "health", "medical", "diagnosis", "disability", "biometric", "biometrics", "face template", "genetic", "dna", "sexual orientation", "sex life", "political", "trade union", "criminal", "conviction"),
  ...T("PERSONAL", "email", "e mail", "phone", "mobile", "telephone", "msisdn", "first name", "last name", "given name", "family name", "middle name", "full name", "surname", "display name", "contact name", "date of birth", "dob", "birth date", "birthdate", "birth place", "place of birth", "nationality", "gender", "sex", "ip", "ip address", "user agent", "latitude", "longitude", "geolocation", "device id", "photo", "selfie", "signature", "username", "user name"),
];

/**
 * Names and address parts that are personal when they can describe a person, but are business data in a table about
 * an organisation (CompanyAddresses.city, CompanyBankAccounts.accountHolderName).
 */
const CONTEXT_TERMS: Term[] = T("PERSONAL",
  "legal name", "nickname", "nick name", "alias", "maiden name", "holder name", "account holder", "account name",
  "counterparty name", "payee name", "payer name", "beneficiary name", "recipient name", "sender name",
  "screened name", "matched name", "person name",
  "address", "street", "postcode", "postal code", "zip", "zipcode", "city", "town", "line1", "line2", "line3", "address line", "building no", "building number", "flat no", "flat number",
  "apartment", "house number", "landmark", "po box", "pobox", "district", "neighbourhood", "neighborhood", "state province");

const ORGANISATION_ENTITY = /(compan(y|ies)?|organi[sz]ation|business|merchant|vendor|supplier|platform|tenant|branch|corporate|employer|institution)/i;

/** Free-form fields can hold anything, including personal data; a person has to say what they hold. */
const FREE_FORM_LAST = new Set(["notes", "note", "remarks", "remark", "answer", "answers", "payload", "memo", "narrative", "freetext", "comments"]);
const FREE_FORM_PHRASES = [["free", "text"], ["value", "text"], ["value", "json"], ["value", "enc"], ["raw", "data"], ["extra", "data"], ["form", "data"]];
const FREE_FORM_TYPE = /^(json|longtext|mediumtext|longblob|mediumblob)\b/;
/** JSON or long text that describes configuration, not people: schemas, rules, templates, options. */
const CONFIG_WORDS = new Set(["schema", "schemas", "rule", "rules", "types", "config", "configuration", "settings", "options", "params", "parameters", "mapping", "definition", "definitions", "template", "html", "default", "defaults", "translations", "labels"]);

/** Words that, right after a match, say the field is ABOUT the data rather than the data itself. */
const METADATA_AFTER = new Set(["at", "on", "date", "time", "timestamp", "count", "status", "type", "verified", "confirmed", "enabled", "required", "id", "ids", "kind", "flag", "policy", "template", "length", "format", "rule", "label", "setting", "settings", "sent", "changed", "expires", "expiry", "expired", "attempts", "version", "algo", "algorithm", "provider", "channel", "country", "prefix", "mode", "level", "source", "updated", "created", "valid", "validated", "reset", "rotated"]);
/** Words that, before a match, say it's a flag or a number about the data. */
const METADATA_BEFORE = new Set(["is", "has", "can", "allow", "allows", "require", "requires", "max", "min", "num", "count", "total", "enable", "should", "needs", "must", "force", "forced", "change", "reset", "send", "no", "without"]);

const HASHED = new Set(["hash", "hashed", "digest", "fingerprint", "hmac", "sha256", "bcrypt", "argon2", "scrypt"]);
const ENCRYPTED = new Set(["enc", "encrypted", "cipher", "ciphertext", "crypt", "sealed"]);
const MASKED = new Set(["last4", "masked", "mask", "truncated", "suffix", "first6", "redacted"]);

const PERSON_ENTITY = /(^|[^a-z])(user|users|person|people|customer|customers|beneficiar|member|contact|employee|staff|owner|signator|director|shareholder|ubo|applicant|guardian|patient|student|individual|part(y|ies)|payee|payer|counterpart)/i;

/** Splits "dateOfBirthEnc", "date_of_birth_enc", "DOB2" into lower-case words. */
export function words(name: string): string[] {
  return name
    .replace(/\[\]/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

function indexOfSeq(hay: string[], needle: string[], from = 0): number {
  outer: for (let i = from; i <= hay.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

/** A field whose content can't be judged from its name or type (notes, answers, JSON, files). */
export function isFreeForm(field: Field): boolean {
  if (field.generated) return false;
  const w = words(field.name);
  // "notesEnc" and "answersJson" are notes and answers; the suffix only says how they're stored.
  const core = w.length > 1 && ["enc", "encrypted", "json", "text"].includes(w[w.length - 1]!) ? w.slice(0, -1) : w;
  if (FREE_FORM_LAST.has(core[core.length - 1] ?? "")) return true;
  if (FREE_FORM_PHRASES.some((p) => indexOfSeq(w, p) >= 0)) return true;
  return FREE_FORM_TYPE.test(field.type) && !w.some((x) => CONFIG_WORDS.has(x));
}

export type ProtectionHint = { value: Protection; basis: "declared" | "inferred"; indicators: string[] } | null;

export type FieldClass = {
  entity: string;
  field: string;
  categories: Category[];
  categoryBasis: "declared" | "inferred" | "none";
  /** What the name alone suggests, whatever the project declared (mandatory rules use it). */
  inferredCategories: Category[];
  level: Level;
  protection: ProtectionHint;
  /** Why it was classified: matched terms, for the report. */
  indicators: string[];
  /** A person has recorded a decision for this field in governance.yaml. */
  decided: boolean;
  /** Free text, JSON or files: may hold personal data that names can't reveal. */
  freeForm: boolean;
  declaredEvidence?: string;
};

export type EntityClass = {
  entity: string;
  level: Level;
  levelBasis: "declared" | "inferred";
  categories: Category[];
  fields: FieldClass[];
  holdsPersonalData: boolean;
};

const RESTRICTED: Category[] = ["SPECIAL_CATEGORY", "GOVERNMENT_ID", "FINANCIAL_ID", "CARD_DATA", "CARD_AUTH_DATA", "CREDENTIAL"];
const LEVELS: Level[] = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"];
export const levelRank = (l: Level) => LEVELS.indexOf(l);

export function levelOf(categories: Category[]): Level {
  if (categories.some((c) => RESTRICTED.includes(c))) return "RESTRICTED";
  if (categories.includes("PERSONAL")) return "CONFIDENTIAL";
  return "INTERNAL";
}

/** Name-based indicators for one field. Pure; no configuration involved. */
export function inferField(entityName: string, field: Field): { categories: Category[]; indicators: string[]; protection: ProtectionHint } {
  const w = words(field.name);
  const cats = new Set<Category>();
  const indicators: string[] = [];
  const consumed = new Set<number>();
  // Longest phrases first, so "pin block" wins over "pin".
  const organisation = ORGANISATION_ENTITY.test(entityName) && !PERSON_ENTITY.test(entityName.replace(ORGANISATION_ENTITY, " "));
  const sorted = [...TERMS, ...(organisation ? [] : CONTEXT_TERMS)].sort((a, b) => b.words.length - a.words.length);
  for (const term of sorted) {
    let at = indexOfSeq(w, term.words);
    while (at >= 0) {
      const span = [...term.words.keys()].map((k) => at + k);
      if (!span.some((i) => consumed.has(i))) {
        const before = w[at - 1];
        const after = w[at + term.words.length];
        // "…Id" at the end, after the match, points at another row (noPassportReasonCodeId), unless the term owns it (nationalId).
        const endsAt = at + term.words.length;
        const reference = endsAt < w.length && (w[w.length - 1] === "id" || w[w.length - 1] === "ids");
        const isMeta = reference || (before !== undefined && METADATA_BEFORE.has(before)) || (after !== undefined && METADATA_AFTER.has(after));
        if (!isMeta) {
          cats.add(term.category);
          indicators.push(`name contains "${term.words.join(" ")}"`);
        }
        span.forEach((i) => consumed.add(i));
      }
      at = indexOfSeq(w, term.words, at + 1);
    }
  }
  // A yes/no flag can't hold a password, card number or identifier, whatever it's called (mustResetPassword).
  if (cats.size && /^(tinyint\(1\)|bool|boolean|bit\(1\))(\s|$)/.test(field.type)) {
    return { categories: [], indicators: [`flag type ${field.type}: describes the data, doesn't hold it`], protection: null };
  }
  // A bare "name" is personal only in an entity that describes people.
  if ((w.length === 1 && w[0] === "name") && PERSON_ENTITY.test(entityName)) {
    cats.add("PERSONAL");
    indicators.push(`"name" in a person-like entity`);
  }

  let protection: ProtectionHint = null;
  if (cats.size) {
    const comment = field.comment ?? "";
    const hints: string[] = [];
    let value: Protection | null = null;
    if (w.some((x) => HASHED.has(x)) || /\b(hash(ed)?|argon2|bcrypt|scrypt|hmac|sha-?256)\b/i.test(comment)) {
      value = "hashed";
      hints.push("name or comment suggests a hash");
    } else if (w.some((x) => ENCRYPTED.has(x)) || /\bencrypt/i.test(comment)) {
      value = "encrypted";
      hints.push("name or comment suggests encryption");
    } else if (w.some((x) => MASKED.has(x)) || /\b(mask|truncat|last ?4)/i.test(comment)) {
      value = "masked";
      hints.push("name or comment suggests masking");
    }
    if (value === "encrypted" && /\b(varbinary|blob|binary)\b/.test(field.type)) hints.push(`binary type ${field.type}`);
    if (value) protection = { value, basis: "inferred", indicators: hints };
  }
  return { categories: [...cats], indicators, protection };
}

const PERSON_KEY = /^(user|person|customer|member|employee|account|contact|party|individual|subject|principal|staff)_?ids?$/i;

function linkedToPerson(e: Entity): boolean {
  return PERSON_ENTITY.test(e.name) ||
    e.relations.some((r) => PERSON_ENTITY.test(r.targetEntity)) ||
    e.fields.some((f) => PERSON_KEY.test(f.name));
}

export function classifyEntity(entity: Entity, d: ProjectDecisions): EntityClass {
  const dec = decisionsFor(d, entity.name);
  const fields: FieldClass[] = [];
  for (const f of entity.fields) {
    if (f.generated) continue;
    const inferred = inferField(entity.name, f);
    const decision = fieldDecision(dec, f.name);
    let categories = inferred.categories;
    let categoryBasis: FieldClass["categoryBasis"] = categories.length ? "inferred" : "none";
    let protection = inferred.protection;
    let declaredEvidence: string | undefined;
    if (decision === "ignore") {
      categories = [];
      categoryBasis = "declared";
      protection = null;
    } else if (decision) {
      if (decision.categories) {
        categories = decision.categories;
        categoryBasis = "declared";
      }
      if (decision.protection) protection = { value: decision.protection, basis: "declared", indicators: decision.evidence ? [decision.evidence] : [] };
      declaredEvidence = decision.evidence;
    }
    fields.push({
      entity: entity.name,
      field: f.name,
      categories,
      categoryBasis,
      inferredCategories: inferred.categories,
      level: levelOf(categories),
      protection,
      indicators: inferred.indicators,
      decided: decision !== undefined,
      freeForm: isFreeForm(f) && inferred.categories.length === 0,
      declaredEvidence,
    });
  }
  const categories = [...new Set(fields.flatMap((f) => f.categories))];
  const inferredLevel = fields.reduce<Level>((acc, f) => (levelRank(f.level) > levelRank(acc) ? f.level : acc), "INTERNAL");
  const level = dec.classification ?? inferredLevel;
  return {
    entity: entity.name,
    level,
    levelBasis: dec.classification ? "declared" : "inferred",
    categories,
    fields,
    // Passwords, tokens and MFA secrets belong to someone: linked to a person, they're personal data too.
    holdsPersonalData: categories.some((c) => c !== "CREDENTIAL") || (categories.includes("CREDENTIAL") && linkedToPerson(entity)),
  };
}
