import { test } from "node:test";
import assert from "node:assert/strict";
import { clearSecrets, redact, redactDeep, redactOutput, registerSecret } from "../../src/core/report/redact.js";

test("URL credentials, key=value secrets, bearer tokens and driver errors are redacted", () => {
  const cases: [string, string][] = [
    ["mysql://admin:S3cr3t!@db.example.com:3306/app", "S3cr3t!"],
    ["password=hunter2;host=x", "hunter2"],
    ["PASSWORD = 'quoted secret'", "quoted secret"],
    ["api_key=abc123def456", "abc123def456"],
    ["token: eyJhbGciOiJIUzI1NiJ9.x.y", "eyJhbGciOiJIUzI1NiJ9"],
    ["Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"],
    ["Access denied for user 'gov_reader'@'10.0.0.5' (using password: YES)", "gov_reader"],
  ];
  for (const [input, secret] of cases) assert.ok(!redact(input).includes(secret), `${input} → ${redact(input)}`);
});

test("registered secrets are redacted wherever they appear, including nested objects", () => {
  clearSecrets();
  registerSecret("correct-horse-battery");
  const out = redactDeep({ a: ["error near correct-horse-battery"], b: { c: "x correct-horse-battery y" } });
  assert.ok(!JSON.stringify(out).includes("correct-horse-battery"));
  clearSecrets();
});

test("ordinary prose about passwords is kept readable", () => {
  const s = "Credential or secret: no protection is declared. Passwords: Argon2id, scrypt or bcrypt.";
  assert.equal(redact(s), s);
});

test("redaction keeps JSON valid and leaves file paths in prose alone", () => {
  assert.equal(redact("SHA-256 of a random token: utils/secure-token.ts"), "SHA-256 of a random token: utils/secure-token.ts");
  assert.equal(redact("pwd=a/b.c"), "pwd=[redacted]", "key=value is always redacted");
  assert.equal(redact('password="abc def"'), "password=[redacted]");
  assert.equal(redact("token: abc123XYZ"), "token: [redacted]");
  const json = JSON.stringify({ a: 'token: abc123"x', b: "password=\\\"s3cret\\\"", c: "random token: utils/secure-token.ts" }, null, 2) + "\n";
  const out = redactOutput(json);
  const parsed = JSON.parse(out);
  assert.equal(parsed.c, "random token: utils/secure-token.ts");
  assert.ok(!out.includes("abc123") && !out.includes("s3cret"));
  assert.ok(out.endsWith("\n"));
  assert.equal(redactOutput("# Report\ntoken: abc123XYZ"), "# Report\ntoken: [redacted]", "non-JSON text is redacted as text");
  assert.equal(redact("password=abc\\_def"), "password=[redacted]", "Markdown-escaped values are redacted whole");
});
