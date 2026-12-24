// JSON and SARIF 2.1.0 output. Both are sanitised (cleanDeep) and redacted (redactDeep).
import type { Assessment, Result } from "../types.js";
import { cleanDeep } from "./sanitize.js";
import { redactDeep } from "./redact.js";

export function toJson(a: Assessment): string {
  return JSON.stringify(redactDeep(cleanDeep(a)), null, 2);
}

/** SARIF for code-scanning tools. FAIL/WARNING/UNKNOWN results are reported; PASS and N/A are not. */
export function toSarif(a: Assessment): string {
  const shown = a.results.filter((r) => r.status === "FAIL" || r.status === "WARNING" || r.status === "UNKNOWN");
  const ruleIds = [...new Set(shown.map((r) => r.ruleId))];
  const rules = ruleIds.map((id) => {
    const r = shown.find((x) => x.ruleId === id)!;
    return {
      id,
      name: id.replace(/-/g, ""),
      shortDescription: { text: r.title },
      help: { text: [r.remediation.summary, ...r.remediation.steps].join("\n") },
      properties: { tags: r.standards.map((s) => `${s.standard}:${s.ref}${s.verified ? "" : ":unconfirmed"}`), mandatory: r.mandatory },
    };
  });
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "governance-mcp", version: a.tool.version, rules } },
        invocations: [{ executionSuccessful: a.complete, toolExecutionNotifications: a.incompleteReasons.map((t) => ({ level: "error", message: { text: t } })) }],
        results: shown.map((r) => toSarifResult(r, ruleIds.indexOf(r.ruleId))),
      },
    ],
  };
  return JSON.stringify(redactDeep(cleanDeep(sarif)), null, 2);
}

function level(r: Result): "error" | "warning" | "note" {
  if (r.status === "UNKNOWN") return "note";
  if (r.status === "WARNING") return "warning";
  return r.severity === "critical" || r.severity === "high" ? "error" : "warning";
}

function toSarifResult(r: Result, ruleIndex: number) {
  const loc = r.evidence.find((e) => e.location?.file)?.location;
  const locations = loc?.file
    ? [{ physicalLocation: { artifactLocation: { uri: loc.file }, ...(loc.line ? { region: { startLine: loc.line } } : {}) } }]
    : [{ logicalLocations: [{ fullyQualifiedName: r.target, kind: "member" }] }];
  return {
    ruleId: r.ruleId,
    ruleIndex,
    level: level(r),
    message: { text: `${r.status}: ${r.message}` },
    locations,
    partialFingerprints: { governanceFingerprint: r.fingerprint },
    properties: { status: r.status, severity: r.severity, confidence: r.confidence, mandatory: r.mandatory },
  };
}
