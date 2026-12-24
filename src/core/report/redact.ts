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

const PATTERNS: [RegExp, string][] = [
  // scheme://user:password@host
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^\s:/@]+):([^\s@/]+)@/gi, "$1[redacted]@"],
  // key=value for secret-looking keys (connection strings, query strings, env dumps)
  [/\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\b(\s*=\s*)("[^"]*"|'[^']*'|[^\s,;&]+)/gi, "$1$2[redacted]"],
  // key: value only when the value looks like a secret (no spaces, 6+ chars, not only letters), so prose survives
  [/\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\b(\s*:\s*)("[^"]+"|'[^']+'|(?=[^\s,;&]*[^A-Za-z\s,;&])[^\s,;&]{6,})/gi, "$1$2[redacted]"],
  [/\b(authorization)(\s*:\s*)(?!Bearer\b)([^\s,;&]{6,})/gi, "$1$2[redacted]"],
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

export function redactDeep<T>(value: T): T {
  if (typeof value === "string") return redact(value) as T;
  if (Array.isArray(value)) return value.map(redactDeep) as T;
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactDeep(v)])) as T;
  return value;
}
