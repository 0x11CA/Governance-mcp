// Credentials never appear in any output, error or log. Everything the tool prints passes through
// redact(). Secret values loaded at run time are registered so they are removed even if a driver echoes them.

const secrets = new Set<string>();

export function registerSecret(value: string | undefined | null): void {
  if (value && value.length >= 4) secrets.add(value);
}

/** For tests only. */
export function clearSecrets(): void {
  secrets.clear();
}

// An unquoted value stops at a quote. JSON output is redacted value by value (redactOutput), never as text.
const VALUE = String.raw`[^\s,;&"']`;
// In prose ("token: utils/secure-token.ts") a file path says where something is done; it is not a secret.
// key=value is always redacted, whatever the value looks like.
const NOT_A_PATH = String.raw`(?![\w.-]*\/[\w./-]*\.[A-Za-z]{1,5}\b)`;
const SECRET_KEY = "(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)";

const PATTERNS: [RegExp, string][] = [
  // scheme://user:password@host
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^\s:/@"'\\]+):([^\s@/"'\\]+)@/gi, "$1[redacted]@"],
  // key=value for secret-looking keys (connection strings, query strings, env dumps)
  [new RegExp(String.raw`\b${SECRET_KEY}\b(\s*=\s*)(\\?"[^"]*?\\?"|'[^']*'|${VALUE}+)`, "gi"), "$1$2[redacted]"],
  // key: value only when the value looks like a secret (no spaces, 6+ chars, not only letters), so prose survives
  [new RegExp(String.raw`\b${SECRET_KEY}\b(\s*:\s*)(\\?"[^"]+?\\?"|'[^']+'|${NOT_A_PATH}(?=${VALUE}*[^A-Za-z\s,;&"'])${VALUE}{6,})`, "gi"), "$1$2[redacted]"],
  [new RegExp(String.raw`\b(authorization)(\s*:\s*)(?!Bearer\b)(${VALUE}{6,})`, "gi"), "$1$2[redacted]"],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g, "Bearer [redacted]"],
  // MySQL/MariaDB errors that name the account and host
  [/(Access denied for user\s+)'[^']*'@'[^']*'/gi, "$1[redacted]"],
  [/(for user\s+)'[^']*'(@'[^']*')?/gi, "$1[redacted]"],
];

export function redact(text: string): string {
  let out = text;
  for (const s of secrets) out = out.split(s).join("[redacted]");
  for (const [re, rep] of PATTERNS) out = out.replace(re, rep);
  return out;
}

/**
 * For anything about to be printed: JSON is redacted value by value and serialised again, so it always stays valid
 * JSON; any other text goes through redact().
 */
export function redactOutput(text: string): string {
  const t = text.trimStart();
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      const end = text.endsWith("\n") ? "\n" : "";
      return JSON.stringify(redactDeep(JSON.parse(text)), null, 2) + end;
    } catch { /* not JSON: fall through */ }
  }
  return redact(text);
}

export function redactDeep<T>(value: T): T {
  if (typeof value === "string") return redact(value) as T;
  if (Array.isArray(value)) return value.map(redactDeep) as T;
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactDeep(v)])) as T;
  return value;
}
