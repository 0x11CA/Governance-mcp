// Metadata from the assessed project (names, comments, rules files) is untrusted. Before it appears
// in any output it is stripped of control, ANSI, zero-width and bidi characters and cut to a safe length. Markdown
// output additionally escapes it, so it can't become links, headings or instructions-looking structure.

// eslint-disable-next-line no-control-regex
const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(\u0007|\u001b\\)|\u001b[@-_]/g;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;
const INVISIBLE = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad]/g;

export const MAX_METADATA = 200;

export function cleanText(value: string, max = MAX_METADATA): string {
  let s = value.replace(ANSI, "").replace(CONTROL, " ").replace(INVISIBLE, "").replace(/\s+/g, " ").trim();
  if (s.length > max) s = `${s.slice(0, max - 1)}…`;
  return s;
}

/** For Markdown: clean, then neutralise Markdown/HTML syntax. */
export function mdEscape(value: string, max = MAX_METADATA): string {
  return cleanText(value, max).replace(/([\\`*_{}[\]()#+!|<>~])/g, "\\$1");
}

/** Recursively cleans every string in a JSON-like value (used before JSON and SARIF output). */
export function cleanDeep<T>(value: T, max = 2000): T {
  if (typeof value === "string") return cleanText(value, max) as T;
  if (Array.isArray(value)) return value.map((v) => cleanDeep(v, max)) as T;
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cleanDeep(v, max)])) as T;
  return value;
}
