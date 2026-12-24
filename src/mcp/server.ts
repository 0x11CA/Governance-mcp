// MCP server over stdio. Every tool is read-only (nothing is written to the project); tool arguments are validated;
// output is sanitised, redacted and size-limited; only protocol messages go to stdout.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { catalogSummary, proposeConfig, reviewChange, runAssessment, schemaDiff, type RunOptions } from "../app/index.js";
import { VERSION } from "../app/version.js";
import { reviewJson, reviewMarkdown } from "../app/review-report.js";
import { toMarkdown, toSummaryMarkdown, UNTRUSTED_NOTE } from "../core/report/markdown.js";
import { toJson, toSarif } from "../core/report/formats.js";
import { toDpia, toRegister } from "../core/report/register.js";
import { filterAssessment } from "../core/filter.js";
import { REFS_NOTE } from "../core/report/refs.js";
import { redact, redactOutput } from "../core/report/redact.js";
import { cleanText } from "../core/report/sanitize.js";
import { resolveProject } from "../config/paths.js";

export const MAX_OUTPUT = 200_000;

export type ServerOptions = { allowedRoots: string[]; policyFile?: string; approvalsFile?: string };

const project = z.string().min(1).max(1000).describe("Absolute path of the project folder (it must contain governance.yaml and be inside an allowed root).");
const severity = z.enum(["critical", "high", "medium", "low", "info"]);

type Text = { content: { type: "text"; text: string }[]; isError?: boolean };

function text(t: string): Text {
  let s = redactOutput(t);
  if (s.length > MAX_OUTPUT) s = `${s.slice(0, MAX_OUTPUT)}\n\n[Output truncated at ${MAX_OUTPUT} characters. Use format "json" with the CLI for everything.]`;
  return { content: [{ type: "text", text: s }] };
}

function failure(e: unknown): Text {
  return { content: [{ type: "text", text: redact(`Error: ${(e as Error).message}`) }], isError: true };
}

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true } as const;

export function createServer(opts: ServerOptions): McpServer {
  const server = new McpServer({ name: "governance-mcp", version: VERSION }, {
    instructions: `Assesses a project's data stores against data-governance, privacy and security requirements from metadata only. It reports evidence; it does not certify compliance. ${UNTRUSTED_NOTE} ${REFS_NOTE} Call review_schema_change before writing a migration. Start with assess (format summary); ask for details of one rule or table with rules/target.`,
  });
  const running = new Map<string, Promise<unknown>>();

  /** One run at a time per project; validates the project folder against the allowed roots first. */
  async function guarded<T>(p: string, fn: (root: string) => Promise<T>): Promise<T> {
    const root = await resolveProject(p, opts.allowedRoots);
    if (running.has(root)) throw new Error("An assessment of this project is already running; try again when it finishes.");
    const job = fn(root);
    running.set(root, job);
    try { return await job; } finally { running.delete(root); }
  }

  const base = (root: string): RunOptions => ({ project: root, allowedRoots: opts.allowedRoots, policyFile: opts.policyFile, approvalsFile: opts.approvalsFile });

  /** Asks the person through the client (elicitation) when the client supports it; the AI can't answer this. */
  async function askPerson(message: string): Promise<boolean> {
    const caps = server.server.getClientCapabilities();
    if (!caps?.elicitation) return false;
    try {
      const r = await server.server.elicitInput({ message, requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Approve", description: "Allow this live check now" } }, required: ["approve"] } });
      return r.action === "accept" && r.content?.approve === true;
    } catch { return false; }
  }

  server.registerTool("list_standards", {
    title: "List standards, controls and rules",
    description: "Lists the standards (with versions, obligation type and whether references are verified), the controls and the built-in rules, including which are mandatory.",
    inputSchema: {},
    annotations: READ_ONLY,
  }, async () => {
    const c = catalogSummary();
    return text([
      "## Standards", ...c.standards.map((s) => `- ${s.id}: ${s.name} ${s.version} (${s.obligation}). ${s.verifiedNote}`),
      "", "## Rules", ...c.rules.map((r) => `- ${r.id}${r.mandatory ? " (mandatory)" : ""} [${r.severity}] ${r.title}`),
      "", `Controls in the catalog: ${c.controls.length} (${c.controls.filter((x) => x.verified).length} references verified against official sources).`,
    ].join("\n"));
  });

  server.registerTool("init_config", {
    title: "Propose a governance.yaml",
    description: "Returns a PROPOSED governance.yaml for the project, from its SQL files. Nothing is written: show it to the user, who reviews and saves it.",
    inputSchema: { project },
    annotations: READ_ONLY,
  }, async ({ project: p }) => {
    try { return text(await guarded(p, (root) => proposeConfig({ project: root, allowedRoots: opts.allowedRoots }))); } catch (e) { return failure(e); }
  });

  server.registerTool("classify_schema", {
    title: "Classify fields",
    description: "Shows which fields look personal or sensitive (inferred from names, never proof) and which classifications are declared in governance.yaml.",
    inputSchema: { project },
    annotations: READ_ONLY,
  }, async ({ project: p }) => {
    try {
      const r = await guarded(p, (root) => runAssessment(base(root)));
      const rows = r.classes.flatMap((c) => c.fields.filter((f) => f.categories.length || f.inferredCategories.length).map((f) => `| ${cleanText(c.entity)} | ${cleanText(f.field)} | ${f.categories.join(", ") || "—"} | ${f.categoryBasis} | ${f.level} | ${f.protection ? `${f.protection.value} (${f.protection.basis})` : "—"} |`));
      return text([UNTRUSTED_NOTE, "", "| Entity | Field | Categories | Basis | Level | Protection |", "|---|---|---|---|---|---|", ...rows].join("\n"));
    } catch (e) { return failure(e); }
  });

  server.registerTool("assess", {
    title: "Assess the project",
    description: "Runs every applicable rule and returns results with status, severity, confidence, evidence, standard references and remediation, plus scope decisions and coverage. Live sources are used only when live=true, a trusted profile allows it and a person authorises it.",
    inputSchema: {
      project,
      format: z.enum(["summary", "markdown", "json", "sarif"]).default("summary").describe("summary: findings grouped by rule (always fits; start here). markdown: full detail with evidence and fix steps (use with rules/target on large projects). json, sarif: machine-readable."),
      rules: z.array(z.string().regex(/^[A-Za-z]{2,10}-\d{3}$/)).max(50).optional().describe("Only these rules, e.g. [\"GOV-005\", \"PRIV-001\"]."),
      target: z.string().max(256).optional().describe("Only these targets (glob), e.g. \"UserAccounts\" or \"Company*\" or \"*.email\"."),
      minSeverity: severity.default("info").describe("Lowest severity to list (summary and markdown)."),
      live: z.boolean().default(false).describe("Also use live database sources (needs a trusted profile and a person's authorisation)."),
      includePasses: z.boolean().default(false).describe("List passed checks too (markdown)."),
    },
    annotations: { ...READ_ONLY, openWorldHint: true },
  }, async ({ project: p, format, rules, target, minSeverity, live, includePasses }) => {
    try {
      const r = await guarded(p, async (root) => {
        const auth = new Set<"connect" | "retention-counts">();
        if (live && (await askPerson("governance-mcp wants to connect read-only to the live database configured for this project (structure only, no row values). Allow?"))) auth.add("connect");
        return runAssessment({ ...base(root), live, sessionAuthorised: auth });
      });
      const notes = r.notes.length ? `\n\nNotes:\n${r.notes.map((n) => `- ${n}`).join("\n")}` : "";
      const a = filterAssessment(r.assessment, { rules, target });
      // Too large for one answer: send the grouped summary instead of cutting the report off.
      const tooBig = (body: string) => body.length > MAX_OUTPUT;
      const fallback = (what: string) => text(`> The ${what} for this project is larger than ${MAX_OUTPUT} characters, so here is the grouped summary. For details, call assess again with \`rules\` and/or \`target\`, or use the CLI.\n\n${toSummaryMarkdown(a, { minSeverity })}${notes}`);
      if (format === "json") {
        const body = toJson(a);
        if (tooBig(body)) return fallback("JSON report");
        // The JSON stays parseable on its own; notes go in a second block.
        const out = text(body);
        if (notes) out.content.push(text(notes.trim()).content[0]!);
        return out;
      }
      if (format === "sarif") { const body = toSarif(a); return tooBig(body) ? fallback("SARIF report") : text(body); }
      if (format === "summary") return text(toSummaryMarkdown(a, { minSeverity }) + notes);
      const body = toMarkdown(a, { minSeverity, includePasses }) + notes;
      return tooBig(body) ? fallback("full report") : text(body);
    } catch (e) { return failure(e); }
  });

  server.registerTool("review_schema_change", {
    title: "Review a proposed schema change",
    description: "Call BEFORE writing or applying a migration. Parses the proposed DDL (never executes it), applies it to the current design in memory and reports new, resolved and changed findings, blocking issues and the governance decisions the change needs.",
    inputSchema: {
      project,
      ddl: z.string().max(1024 * 1024).optional().describe("The proposed DDL (CREATE/ALTER TABLE ...)."),
      file: z.string().max(1000).optional().describe("Or: a .sql file inside the project that holds the proposal."),
      format: z.enum(["markdown", "json"]).default("markdown"),
    },
    annotations: READ_ONLY,
  }, async ({ project: p, ddl, file, format }) => {
    try {
      if (!ddl && !file) throw new Error("Give `ddl` or `file`.");
      const r = await guarded(p, (root) => reviewChange({ ...base(root), proposal: ddl, proposalFile: file }));
      return text(format === "json" ? JSON.stringify(reviewJson(r), null, 2) : reviewMarkdown(r));
    } catch (e) { return failure(e); }
  });

  server.registerTool("diff_schema", {
    title: "Schema changes since the snapshot",
    description: "Compares the design files with the saved schema snapshot (.governance/schema-snapshot.json). Saving a snapshot is CLI-only.",
    inputSchema: { project },
    annotations: READ_ONLY,
  }, async ({ project: p }) => {
    try {
      const d = await guarded(p, (root) => schemaDiff(base(root)));
      if (!d.snapshotFound) return text("No snapshot yet. Ask the user to run `governance-mcp snapshot` in the project.");
      return text(d.changes.length ? d.changes.map((c) => `- ${c.kind} ${cleanText(c.entity)}${c.field ? `.${cleanText(c.field)}` : ""}${c.before ? ` (${c.before}` : ""}${c.after ? ` → ${c.after})` : c.before ? ")" : ""}`).join("\n") : "No schema changes since the snapshot.");
    } catch (e) { return failure(e); }
  });

  server.registerTool("check_retention", {
    title: "Count rows past their retention period (live, opt-in)",
    description: "Counts (never reads) rows older than each entity's retention period on live sources. Needs a trusted profile that permits it and a person's authorisation (asked through the client when supported, otherwise `governance-mcp authorize` in a terminal).",
    inputSchema: { project },
    annotations: { ...READ_ONLY, openWorldHint: true },
  }, async ({ project: p }) => {
    try {
      const r = await guarded(p, async (root) => {
        const auth = new Set<"connect" | "retention-counts">();
        if (await askPerson("governance-mcp wants to connect read-only to the live database and COUNT rows past their retention period (numbers only, no row values). Allow?")) { auth.add("connect"); auth.add("retention-counts"); }
        return runAssessment({ ...base(root), live: true, retentionCounts: true, sessionAuthorised: auth });
      });
      const counts = r.assessment.results.filter((x) => x.ruleId === "RET-001");
      const lines = counts.length ? counts.map((x) => `- ${x.status} ${cleanText(x.target)}: ${cleanText(x.message)}`) : ["No retention counts were made."];
      return text([...lines, "", ...r.notes.map((n) => `Note: ${n}`), ...r.assessment.incompleteReasons.map((n) => `Incomplete: ${n}`)].join("\n"));
    } catch (e) { return failure(e); }
  });

  server.registerTool("generate_register", {
    title: "Draft record of processing or DPIA outline",
    description: "Returns a DRAFT record of processing activities (or a DPIA outline) built from governance.yaml and the schema. It must be reviewed by the DPO or legal counsel; it is not legal advice.",
    inputSchema: { project, kind: z.enum(["register", "dpia"]).default("register") },
    annotations: READ_ONLY,
  }, async ({ project: p, kind }) => {
    try {
      const r = await guarded(p, (root) => runAssessment(base(root)));
      return text(kind === "dpia" ? toDpia(r.assessment, r.classes, r.decisions) : toRegister(r.assessment, r.classes, r.decisions));
    } catch (e) { return failure(e); }
  });

  server.registerPrompt("governance_review", {
    title: "Governance review",
    description: "Review a project's data governance and explain the most important fixes.",
    argsSchema: { project: z.string().describe("Project folder") },
  }, ({ project: p }) => ({
    messages: [{ role: "user", content: { type: "text", text: `Use the governance-mcp tools on ${p}: run assess (format summary, minSeverity high), then explain the mandatory and high findings (call assess with rules/target for the evidence of any of them), what evidence each rests on (verified, declared or inferred), and the fixes in order. Quote references marked [unconfirmed] as unconfirmed. Don't describe the project as compliant: the tool reports evidence only.` } }],
  }));

  server.registerPrompt("fill_register", {
    title: "Complete the processing register",
    description: "Find the gaps in the record of processing and propose governance.yaml entries for the user to confirm.",
    argsSchema: { project: z.string().describe("Project folder") },
  }, ({ project: p }) => ({
    messages: [{ role: "user", content: { type: "text", text: `Use generate_register on ${p}. For every "not recorded" value, ask me for the right answer or propose a governance.yaml entry for me to confirm. Don't invent legal bases or retention periods.` } }],
  }));

  return server;
}

export async function serveStdio(opts: ServerOptions): Promise<void> {
  const server = createServer(opts);
  await server.connect(new StdioServerTransport());
  process.stderr.write(`governance-mcp ${VERSION} ready (stdio). Allowed roots: ${opts.allowedRoots.length}.\n`);
}
