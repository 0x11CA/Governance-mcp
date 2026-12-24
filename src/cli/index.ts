// Command line. Thin wrapper over src/app: the same functions the MCP server uses.
import { mkdir, writeFile, access } from "node:fs/promises";
import { realpath } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { catalogSummary, proposeConfig, reviewChange, runAssessment, schemaDiff, SNAPSHOT_FILE } from "../app/index.js";
import { reviewJson, reviewMarkdown } from "../app/review-report.js";
import { VERSION } from "../app/version.js";
import { baselineIntact, gate, makeBaseline, type Baseline } from "../core/baseline.js";
import { toMarkdown, toSummaryMarkdown } from "../core/report/markdown.js";
import { filterAssessment } from "../core/filter.js";
import { toJson, toSarif } from "../core/report/formats.js";
import { toDpia, toRegister } from "../core/report/register.js";
import { redact, redactOutput } from "../core/report/redact.js";
import { cleanText } from "../core/report/sanitize.js";
import { SEVERITIES, type Severity } from "../core/types.js";
import { loadProjectConfig } from "../config/project.js";
import { loadPolicy, recordApproval, untrustedReason, writeGrant, type GrantCheck } from "../config/policy.js";
import { resolveProject } from "../config/paths.js";
import { BUILTIN_MANDATORY } from "../core/rules/rule.js";
import { readFile } from "node:fs/promises";

const HELP = `governance-mcp ${VERSION} — data-governance, privacy and security assessment from metadata.
It reports evidence; it does not certify compliance.

Usage: governance-mcp <command> [options]

Commands
  check            Assess the project (default format: markdown)
  classify         Show inferred and declared classification of fields
  review-change    Review proposed DDL before applying it: review-change <file inside the project>
  diff             Compare the design with the saved schema snapshot
  snapshot         Save the schema snapshot (.governance/schema-snapshot.json)
  gate             CI gate: exit 0 pass, 1 findings, 2 incomplete or configuration problem
  register         DRAFT record of processing (--dpia for the DPIA outline)
  init             Print a PROPOSED governance.yaml (--write saves it if none exists)
  rules            List standards, controls and rules
  authorize        A person authorises a live check (interactive terminal only)
  approve-exception  A person approves an exception request (interactive terminal only)
  serve            Run the MCP server over stdio

Common options
  --project <dir>        Project folder (default: current folder)
  --format <f>           markdown | summary | json | sarif (summary groups findings by rule)
  --rule <id>            Only this rule (repeatable), e.g. --rule GOV-005
  --target <glob>        Only these targets, e.g. --target "Company*" or --target "*.email"
  --min-severity <s>     critical | high | medium | low | info
  --live                 Use live sources (trusted profile + authorisation needed)
  --retention-counts     Counts-only retention check on live sources (needs authorisation)
  --policy <file>        Trusted policy (CI), outside the project
  --approvals <file>     Trusted approvals file (CI), outside the project
  --out <file>           Write the report to a file instead of stdout
Gate options
  --baseline <file>      Trusted baseline, outside the project
  --update-baseline      Write the baseline (interactive terminal only; never includes mandatory checks)
  --fail-on <s>          Lowest severity that fails (default: high)
  --fail-on-warning      Also fail on new WARNING results
  --allow-incomplete     Don't fail on an incomplete assessment
Serve options
  --allow-root <dir>     Folder the server may read (repeatable; default: current folder)
`;

function out(text: string) {
  process.stdout.write(redactOutput(text.endsWith("\n") ? text : `${text}\n`));
}
function err(text: string) {
  process.stderr.write(redact(`${text}\n`));
}

async function interactive(question: string): Promise<string> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error("This command needs a person at an interactive terminal; it can't run from scripts or AI agents.");
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try { return (await rl.question(question)).trim(); } finally { rl.close(); }
}

async function outsideProject(file: string, project: string): Promise<void> {
  const why = await untrustedReason(file, [project]);
  if (why) throw new Error(why);
}

/** For a file that may not exist yet: its real folder must be outside the project. */
async function targetOutsideProject(file: string, project: string): Promise<void> {
  let dir = dirname(file);
  const rest: string[] = [];
  for (;;) {
    try { dir = await realpath(dir); break; }
    catch { rest.unshift(basename(dir)); const up = dirname(dir); if (up === dir) break; dir = up; }
  }
  const real = join(dir, ...rest, basename(file));
  const rel = relative(project, real);
  if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))) throw new Error(`${file} is inside the project; a trusted baseline must live outside it.`);
}

export async function main(): Promise<number> {
  const { values: v, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      project: { type: "string" }, format: { type: "string" }, rule: { type: "string", multiple: true }, target: { type: "string" }, "min-severity": { type: "string" }, live: { type: "boolean" },
      "retention-counts": { type: "boolean" }, policy: { type: "string" }, approvals: { type: "string" }, out: { type: "string" },
      baseline: { type: "string" }, "update-baseline": { type: "boolean" }, "fail-on": { type: "string" }, "fail-on-warning": { type: "boolean" },
      "allow-incomplete": { type: "boolean" }, "allow-root": { type: "string", multiple: true }, profile: { type: "string" }, check: { type: "string" },
      ttl: { type: "string" }, dpia: { type: "boolean" }, write: { type: "boolean" }, "include-passes": { type: "boolean" }, help: { type: "boolean", short: "h" },
      version: { type: "boolean" },
    },
  });
  const cmd = positionals[0];
  if (v.version) { out(VERSION); return 0; }
  if (!cmd || v.help) { out(HELP); return cmd ? 0 : 2; }
  const project = resolve(v.project ?? ".");
  const base = { project, allowedRoots: [project], policyFile: v.policy, approvalsFile: v.approvals };
  const min = (v["min-severity"] ?? "info") as Severity;
  if (!SEVERITIES.includes(min)) throw new Error(`--min-severity must be one of ${SEVERITIES.join(", ")}`);
  const emit = async (text: string) => {
    if (v.out) { await writeFile(resolve(v.out), redactOutput(text)); err(`Written to ${v.out}`); } else out(text);
  };

  switch (cmd) {
    case "serve": {
      const { serveStdio } = await import("../mcp/server.js");
      await serveStdio({ allowedRoots: (v["allow-root"] ?? [process.cwd()]).map((r) => resolve(r)), policyFile: v.policy, approvalsFile: v.approvals });
      return -1; // keeps running
    }
    case "check": {
      const r = await runAssessment({ ...base, live: v.live, retentionCounts: v["retention-counts"] });
      for (const n of r.notes) err(`note: ${n}`);
      const f = v.format ?? "markdown";
      if (!["markdown", "summary", "json", "sarif"].includes(f)) throw new Error("--format must be markdown, summary, json or sarif");
      const a = filterAssessment(r.assessment, { rules: v.rule, target: v.target });
      await emit(f === "json" ? toJson(a) : f === "sarif" ? toSarif(a) : f === "summary" ? toSummaryMarkdown(a, { minSeverity: min }) : toMarkdown(a, { minSeverity: min, includePasses: v["include-passes"] }));
      return r.assessment.complete ? 0 : 2;
    }
    case "classify": {
      const r = await runAssessment(base);
      const rows = r.classes.flatMap((c) => c.fields.filter((f) => f.categories.length || f.inferredCategories.length).map((f) => ({ entity: c.entity, field: f.field, categories: f.categories, basis: f.categoryBasis, level: f.level, protection: f.protection ? `${f.protection.value} (${f.protection.basis})` : null })));
      if (v.format === "json") await emit(JSON.stringify(rows.map((x) => ({ ...x, entity: cleanText(x.entity), field: cleanText(x.field) })), null, 2));
      else await emit(["| Entity | Field | Categories | Basis | Level | Protection |", "|---|---|---|---|---|---|", ...rows.map((x) => `| ${cleanText(x.entity)} | ${cleanText(x.field)} | ${x.categories.join(", ") || "—"} | ${x.basis} | ${x.level} | ${x.protection ?? "—"} |`)].join("\n"));
      return 0;
    }
    case "review-change": {
      const file = positionals[1];
      if (!file) throw new Error("review-change <file inside the project>");
      const r = await reviewChange({ ...base, proposalFile: file });
      await emit(v.format === "json" ? JSON.stringify(reviewJson(r), null, 2) : reviewMarkdown(r));
      return r.blocking.length ? 1 : 0;
    }
    case "diff": {
      const d = await schemaDiff(base);
      if (!d.snapshotFound) { err("No snapshot yet: run `governance-mcp snapshot` first."); return 2; }
      await emit(v.format === "json" ? JSON.stringify(d.changes, null, 2) : d.changes.length ? d.changes.map((c) => `- ${c.kind} ${cleanText(c.entity)}${c.field ? `.${cleanText(c.field)}` : ""}${c.before ? ` (${c.before}` : ""}${c.after ? ` → ${c.after})` : c.before ? ")" : ""}`).join("\n") : "No schema changes since the snapshot.");
      return 0;
    }
    case "snapshot": {
      const d = await schemaDiff(base);
      const root = await resolveProject(project, [project]);
      const f = join(root, SNAPSHOT_FILE);
      await mkdir(dirname(f), { recursive: true });
      await writeFile(f, JSON.stringify(d.current, null, 2) + "\n");
      err(`Snapshot saved: ${SNAPSHOT_FILE} (${Object.keys(d.current.entities).length} entities).`);
      return 0;
    }
    case "gate": {
      const failOn = (v["fail-on"] ?? "high") as Severity;
      if (!SEVERITIES.includes(failOn)) throw new Error(`--fail-on must be one of ${SEVERITIES.join(", ")}`);
      const r = await runAssessment({ ...base, live: v.live, retentionCounts: v["retention-counts"] });
      const problems: string[] = [];
      let baseline: Baseline | null = null;
      if (v.baseline && !v["update-baseline"]) {
        const bfile = resolve(v.baseline);
        try {
          await outsideProject(bfile, r.root);
          baseline = JSON.parse(await readFile(bfile, "utf8")) as Baseline;
          if (!baselineIntact(baseline)) { problems.push("The baseline's content hash doesn't match; it was edited. Not used."); baseline = null; }
        } catch (e) { problems.push(`Baseline not used: ${(e as Error).message}`); baseline = null; }
      }
      if (v["update-baseline"]) {
        if (!v.baseline) throw new Error("--update-baseline needs --baseline <file outside the project>");
        const bfile = resolve(v.baseline);
        await targetOutsideProject(bfile, r.root);
        const answer = await interactive(`Write a baseline accepting ${r.assessment.results.filter((x) => !x.mandatory && (x.status === "FAIL" || x.status === "WARNING")).length} current non-mandatory findings to ${bfile}? Type "accept baseline": `);
        if (answer !== "accept baseline") { err("Not confirmed; nothing written."); return 2; }
        await mkdir(dirname(bfile), { recursive: true, mode: 0o700 });
        await writeFile(bfile, JSON.stringify(makeBaseline(r.assessment, new Date()), null, 2) + "\n", { mode: 0o600 });
        await outsideProject(bfile, r.root);
        err(`Baseline written: ${bfile}`);
        return 0;
      }
      const g = gate(r.assessment, baseline, { failOn, failOnWarning: v["fail-on-warning"] === true, allowIncomplete: v["allow-incomplete"] === true }, problems);
      if (v.format === "json") await emit(JSON.stringify({ pass: g.pass, exitCode: g.exitCode, reasons: g.reasons, newFindings: g.newFindings.map((x) => x.fingerprint), mandatoryFailures: g.mandatoryFailures.map((x) => x.fingerprint) }, null, 2));
      else if (v.format === "sarif") await emit(toSarif(r.assessment));
      else await emit(`Gate: ${g.pass ? "PASS" : "FAIL"}\n${g.reasons.map((x) => `- ${x}`).join("\n")}\n${[...g.mandatoryFailures, ...g.newFindings].slice(0, 50).map((x) => `  ${x.status} ${x.severity} ${x.ruleId} ${cleanText(x.target)}: ${cleanText(x.message, 200)}`).join("\n")}`);
      return g.exitCode;
    }
    case "register": {
      const r = await runAssessment(base);
      await emit(v.dpia ? toDpia(r.assessment, r.classes, r.decisions) : toRegister(r.assessment, r.classes, r.decisions));
      return 0;
    }
    case "init": {
      const text = await proposeConfig({ project, allowedRoots: [project] });
      if (v.write) {
        const f = join(project, "governance.yaml");
        try { await access(f); throw new Error("governance.yaml already exists; not overwritten."); } catch (e) { if ((e as Error).message.includes("already")) throw e; }
        await writeFile(f, text);
        err("Saved governance.yaml (a proposal: review every value).");
      } else await emit(text);
      return 0;
    }
    case "rules": {
      const c = catalogSummary();
      if (v.format === "json") await emit(JSON.stringify(c, null, 2));
      else await emit([
        "## Standards", ...c.standards.map((s) => `- ${s.id}: ${s.name} ${s.version} (${s.obligation}) — ${s.verifiedNote}`),
        "", "## Rules", ...c.rules.map((r) => `- ${r.id}${r.mandatory ? " (mandatory)" : ""} [${r.severity}] ${r.title}`),
      ].join("\n"));
      return 0;
    }
    case "authorize": {
      const profile = v.profile;
      const check = v.check as GrantCheck | undefined;
      if (!profile || (check !== "connect" && check !== "retention-counts")) throw new Error("authorize --profile <id> --check connect|retention-counts [--project <dir>] [--ttl 15m]");
      const ttlMin = Number(/^(\d+)m$/.exec(v.ttl ?? "15m")?.[1] ?? NaN);
      if (!Number.isFinite(ttlMin) || ttlMin < 1 || ttlMin > 480) throw new Error("--ttl must be between 1m and 480m");
      const root = await realpath(project);
      const phrase = `authorize ${profile} ${check}`;
      const answer = await interactive(`Allow "${check}" with profile "${profile}" for ${root} for ${ttlMin} minutes?\nType "${phrase}" to confirm: `);
      if (answer !== phrase) { err("Not confirmed; nothing recorded."); return 2; }
      const now = new Date();
      const f = await writeGrant({ profile, check, project: root, createdAt: now.toISOString(), expiresAt: new Date(now.getTime() + ttlMin * 60_000).toISOString(), via: "terminal" });
      err(`Authorised until ${new Date(now.getTime() + ttlMin * 60_000).toISOString()} (${f}).`);
      return 0;
    }
    case "approve-exception": {
      const id = positionals[1];
      if (!id) throw new Error("approve-exception <id> [--project <dir>]");
      const root = await resolveProject(project, [project]);
      const { decisions } = await loadProjectConfig(root);
      const req = decisions.exceptions.find((x) => x.id === id);
      if (!req) throw new Error(`No exception request "${id}" in governance.yaml.`);
      const pol = await loadPolicy({ projectRoots: [root], policyFile: v.policy });
      if ([...BUILTIN_MANDATORY, ...pol.trust.extraMandatoryRules].includes(req.rule)) {
        err(`${req.rule} is a mandatory check: it can't be excepted, only fixed. Nothing recorded.`);
        return 2;
      }
      out(`Exception ${id}: rule ${req.rule} on ${cleanText(req.target)}\nReason given: ${cleanText(req.reason, 500)}\nExpires: ${req.expires ?? "no date (an expiry is recommended)"}`);
      const who = await interactive("Your name and role (recorded as the approver): ");
      if (who.length < 2) { err("Approver required."); return 2; }
      const answer = await interactive(`Type "approve ${id}" to confirm: `);
      if (answer !== `approve ${id}`) { err("Not confirmed; nothing recorded."); return 2; }
      const f = await recordApproval("exceptions", { id, rule: req.rule, target: req.target, approvedBy: who, approvedOn: new Date().toISOString().slice(0, 10), expires: req.expires ?? null, reason: req.reason });
      err(`Approved and recorded in ${f}. Mandatory checks can never be excepted.`);
      return 0;
    }
    default:
      err(`Unknown command: ${cmd}\n`);
      out(HELP);
      return 2;
  }
}

