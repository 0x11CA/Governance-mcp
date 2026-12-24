# Governance MCP

**Data-governance, privacy and security assessment of database designs, for AI coding assistants and CI.**

Governance MCP reads a project's database design (migration files, schema dumps or a live read-only connection) and
checks it against data-governance, privacy and security requirements. It runs as an
[MCP](https://modelcontextprotocol.io) server, so an AI assistant can check a schema before writing a migration. It
also runs as a CLI with a CI gate and SARIF output.

It works from **metadata only**: names, types, keys, comments, grants and TLS facts. It never reads, returns or
stores your data.

> **It reports evidence; it does not certify compliance and is not legal advice.** Every report says so. Generated
> registers and DPIAs are drafts that need review by your data protection officer or legal counsel.

**Status: 0.1.0 (early).**
- **Databases:** MySQL and MariaDB.
- **Transport:** stdio.
- **Works with:** Claude Code (verified). Other MCP clients use the same setup but haven't been verified yet.
- **Next:** PostgreSQL, Supabase and Prisma, then MongoDB and Firebase (see [Roadmap](#roadmap)).

---

## Contents

- [Why](#why)
- [What it checks](#what-it-checks)
- [How it decides](#how-it-decides)
- [Install](#install)
- [Quick start](#quick-start)
- [Use with AI assistants (MCP)](#use-with-ai-assistants-mcp)
- [CLI](#cli)
- [Configuration](#configuration)
- [Live database checks](#live-database-checks)
- [CI](#ci)
- [Security model](#security-model)
- [Standards](#standards)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Development](#development)
- [Contributing](#contributing)
- [Reporting a vulnerability](#reporting-a-vulnerability)
- [License](#license)

## Why

Schema decisions are made fast, often by an AI assistant, and governance questions come up later, if at all:
- Who owns this table?
- Why do we keep this column, and for how long?
- Is the password hashed?
- Is card data stored?
- Can tenants see each other's rows?

Governance MCP asks those questions at the moment a table or column is designed. It answers them honestly:
- **Verified** facts are separated from **declarations** and from **guesses**.
- A check it can't verify is never shown as passed.

## What it checks

| Area | Examples |
|---|---|
| Governance | Every table has an owner and a description. Personal data has a recorded purpose, a legal basis and a retention period, with proof that the period is enforced. Classifications are confirmed. |
| Privacy | Restricted personal data (government IDs, financial IDs, special categories) is protected. Logs don't hold unnecessary personal data. |
| Security | Credentials are never stored readable. An audit trail exists and is append-only. Tenant tables carry the tenant key. Live: TLS with a verified certificate and host name, and a read-only account (roles included). |
| PCI DSS | Card verification data is never stored. Card numbers are protected. |
| Data quality | Primary keys, foreign keys, exact types for money, full Unicode character sets. |
| Consistency | Design (migration files) against the deployed database: missing tables, type and nullability drift, declared protection that the field type contradicts. |
| Configuration integrity | Attempts to weaken mandatory checks, and exception requests that were never approved. |
| Your own rules | Declarative YAML rules ("restricted tables need a named steward"), with no code execution. |

The full list, with references and remediation, is in [docs/checks.md](docs/checks.md).

## How it decides

### Results

Every result has a **status**, **severity**, **confidence**, **evidence**, **standard references** and a
**remediation** (steps and an example). The statuses are:

| Status | Meaning |
|---|---|
| `PASS` | Supported by evidence that is strong enough for this check |
| `FAIL` | Evidence shows a problem |
| `WARNING` | Looks right but isn't proven, or a configured mechanism whose effect isn't verified |
| `UNKNOWN` | Not enough evidence, the source can't see it, or the standard's scope is undetermined |
| `NOT_APPLICABLE` | Out of scope by a recorded decision |
| `EXCEPTION` | An approved, unexpired exception covers it (never for mandatory checks) |

### Evidence

Each item of evidence states its **basis** and its **layer**:

- **Basis:**
  - *Verified*: read from DDL or the database catalog.
  - *Declared*: stated by a person in configuration.
  - *Inferred*: guessed from names, types or comments.
- **Layer:**
  - *Intended design*: migration files.
  - *Deployed configuration*: the live catalog.
  - *Verified behaviour*: an observed outcome, such as a TLS session or zero overdue rows.

Rules that follow from this:

- Inferred evidence **never** passes a check for encryption, hashing or masking. A column named `ssnEncrypted` gives a
  `WARNING` asking you to confirm.
- A configured mechanism (a retention policy, an audit trigger) is not proof that it works.
- When design and deployment disagree, both sides are reported. Neither wins silently.
- SQL the parser can't read, a missing source or an empty schema marks the whole run **incomplete**. It never passes
  quietly.

### What the project can't decide

`governance.yaml` lives in the repository. Anyone who can edit the repository, including an AI agent, can change it,
so it is **untrusted**.

It can:
- name its sources;
- record decisions (owner, purpose, retention, classification);
- *request* exceptions.

It **can't**:
- define database connections or credentials;
- approve its own exceptions;
- decide that a law doesn't apply;
- change the CI baseline;
- weaken a mandatory check.

Those live in a **trusted policy** outside the project (see [Configuration](#configuration)).

### Mandatory checks

`SEC-001` (credentials readable), `SEC-006` (TLS), `SEC-007` (read-only account), `PCI-001` (card verification data)
and `PCI-002` (card numbers).

- They ignore scope decisions, rule overrides, exceptions and baselines.
- A failing mandatory check always fails the gate until the problem is fixed.
- An administrator can add rules to the mandatory set, but never remove them.

## Install

Requirements: **Node.js 22.12 or later**. It's tested on Node 22 and Node 24.

The package is not on npm yet. Install from source:

```sh
git clone https://github.com/0x11CA/Governance-mcp.git
cd Governance-mcp
npm ci
npm run build
```

The CLI is then `node dist/cli/main.js`. To get a `governance-mcp` command on your `PATH`, also run `npm link`.

## Quick start

Try it on the example project in the repository:

```sh
node dist/cli/main.js check --project tests/fixtures/example-payments --min-severity high
```

On your own project:

```sh
# 1. Get a proposed governance.yaml (prints it; writes nothing). --write saves it only if none exists.
node dist/cli/main.js init --project ./my-app > governance.proposed.yaml

# 2. Review every value, save it as my-app/governance.yaml, then assess:
node dist/cli/main.js check --project ./my-app

# 3. Before applying a migration:
node dist/cli/main.js review-change db/migrations/V12__add_payments.sql --project ./my-app
```

## Use with AI assistants (MCP)

Start the server over stdio. It only reads projects inside the folders given with `--allow-root`:

```sh
node /path/to/Governance-mcp/dist/cli/main.js serve --allow-root /path/to/your/projects
```

### Claude Code (verified to work)

```sh
claude mcp add governance -- node /path/to/Governance-mcp/dist/cli/main.js serve --allow-root /path/to/your/projects
```

### Claude desktop app, Code tab (verified to work)

Add a `.mcp.json` file to the project folder:

```json
{
  "mcpServers": {
    "governance": {
      "command": "node",
      "args": ["/path/to/Governance-mcp/dist/cli/main.js", "serve", "--allow-root", "/path/to/your/project"]
    }
  }
}
```

Desktop apps don't always see your shell's `PATH`. If `node` isn't found, or is older than 22.12 (common with
nvm), use the full path from `which node` as the `command`.

### Other clients (not yet verified)

The Claude desktop app's chat, Cursor, Windsurf, VS Code, Gemini CLI, Codex and others use the same command in their MCP
configuration:

```json
{
  "mcpServers": {
    "governance": {
      "command": "node",
      "args": ["/path/to/Governance-mcp/dist/cli/main.js", "serve", "--allow-root", "/path/to/your/projects"]
    }
  }
}
```

Only clients we have actually run the server in are listed as verified. See [docs/compatibility.md](docs/compatibility.md) for exactly what
was verified with each.

### Tools

All tools are read-only and annotated as such. None of them writes files.

| Tool | What it does |
|---|---|
| `list_standards` | Standards, controls and rules, with verification status |
| `init_config` | Returns a *proposed* `governance.yaml` from the schema (writes nothing) |
| `classify_schema` | Inferred and declared classification of every field |
| `assess` | Assessment: results, scope decisions, coverage. `summary` (the default: findings grouped by rule, fits any project), `markdown` (full evidence and fix steps), `json` or `sarif`; filter with `rules` and `target` |
| `review_schema_change` | Reviews proposed DDL against the current design **before** it is written; lists blocking issues and decisions needed |
| `diff_schema` | Schema changes since the saved snapshot |
| `check_retention` | Live, opt-in: counts rows past their retention period (numbers only) |
| `generate_register` | DRAFT record of processing, or a DPIA outline |

Prompts: `governance_review` and `fill_register`.

A good instruction for your assistant: *"Before writing any migration, call `review_schema_change` and fix every
blocking issue."*

On a large project, start with the summary, then ask for the details of one rule or table, e.g. *"assess with
rules GOV-005 and target `Customer*`, as markdown"*. A full report too large for one answer (over 200,000
characters) is replaced by the summary, with a note, rather than cut off.

## CLI

```text
governance-mcp <command> [options]

  check              Assess the project (markdown | summary | json | sarif)
  classify           Inferred and declared classification of fields
  review-change <f>  Review proposed DDL in a file inside the project
  diff | snapshot    Compare with / save the schema snapshot (.governance/schema-snapshot.json)
  gate               CI gate: exit 0 pass, 1 findings, 2 incomplete or configuration problem
  register [--dpia]  DRAFT record of processing or DPIA outline
  init [--write]     Proposed governance.yaml (--write only if none exists)
  rules              Standards, controls and rules
  authorize          A person authorises a live check          (interactive terminal only)
  approve-exception  A person approves an exception request    (interactive terminal only)
  serve              MCP server over stdio
```

Common options:
- `--project <dir>`
- `--format <f>`
- `--rule <id>` (repeatable) and `--target <glob>`: only these rules or targets
- `--min-severity <s>`
- `--live`
- `--retention-counts`
- `--policy <file>`
- `--approvals <file>`
- `--out <file>`

Run `governance-mcp --help` for everything.

`authorize`, `approve-exception` and `gate --update-baseline` need a person at an interactive terminal and a typed
confirmation. They refuse to run from scripts or AI agents.

## Configuration

### Project file: `governance.yaml` (untrusted, in the repository)

| Key | Purpose |
|---|---|
| `sources` | `mysql-ddl` (paths to migration or dump files) and `mysql-live` (the *name* of a trusted profile) |
| `scope` | Jurisdictions, card data, EU residents, and proposed applicability per standard |
| `defaults`, `domains`, `entities` | Owner, purpose, legal basis, retention, classification and per-field decisions |
| `tenant`, `auditEntity`, `ignoreEntities` | Multi-tenancy key, audit table, tables to skip |
| `attestations` | Evidence a person recorded ("UPDATE on AuditLog refused in test run TR-42") |
| `exceptions` | Exception *requests*; they take effect only once approved in the trusted store |
| `rules`, `customRules`, `customRuleFiles` | Severity overrides (not for mandatory rules) and your own declarative rules |
| `controls` | Status of organisational controls the tool can't check (a DPO appointed, a subject-request process) |

A complete example: [examples/governance.example.yaml](examples/governance.example.yaml).

### Trusted policy (outside every project)

The tool looks for the policy in this order:
1. `/etc/governance-mcp/policy.yaml` (administrator; `locked: true` ignores the user policy);
2. `~/.config/governance-mcp/policy.yaml`, or `$GOVERNANCE_MCP_HOME/policy.yaml`;
3. `--policy <path>` (CI, from protected storage).

The policy holds:
- connection profiles (host allowlist, account, the *name* of the password environment variable, TLS CA, allowed
  projects, permitted checks);
- extra mandatory rules;
- approvals for exceptions, scope decisions and field protections.

A policy file is refused if it sits inside the project, is writable by group or others, or is owned by another user.

Example: [examples/policy.example.yaml](examples/policy.example.yaml).

## Live database checks

Live checks are optional and off by default. They run only when all of the following are true:

1. **A trusted profile** names the host (which must be on its allowlist) and the project (in `allowedProjects`).
2. **The account is read-only.** The tool reads the account's effective privileges and refuses to continue if any of
   them could write, change structure or administer. This covers default, mandatory and inactive roles. A dedicated
   account on a replica is recommended:

   ```sql
   CREATE USER 'gov_reader'@'%' IDENTIFIED BY '...' REQUIRE SSL;
   GRANT SELECT, SHOW VIEW ON app.* TO 'gov_reader'@'%';
   ```
3. **TLS verifies** both the certificate chain and the host name, with TLS 1.2 or later. You can turn verification
   off in the profile, but that is reported as a mandatory failure.
4. **A person authorises it:**
   - *In the AI client:* the server asks you through MCP elicitation, if the client supports it.
   - *In your own terminal:* `governance-mcp authorize --profile <id> --check connect` grants a short-lived permission.

   An AI saying "confirmed" is never enough.

The connection then runs every query in a read-only transaction, with statement timeouts.

**Retention counting** (`--retention-counts`, or the `check_retention` tool) runs `COUNT(*)` over rows past their
retention period. It needs the profile to permit it *and* a separate authorisation. It returns numbers only.

## CI

`gate` exits with:
- `0` when there are no new findings at or above `--fail-on` (default `high`);
- `1` for new findings or any mandatory failure;
- `2` for an incomplete assessment or a configuration problem.

A baseline accepts today's non-mandatory findings, so only new ones fail the gate. A baseline has these properties:
- It must live **outside** the repository.
- A content hash detects edits.
- It never includes mandatory checks.
- It can only be written by a person at a terminal (`gate --update-baseline`).

An example for GitHub Actions. It is a sketch and has not been run in CI yet:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-node@v4
  with: { node-version: 24 }
- run: |
    git clone --depth 1 https://github.com/0x11CA/Governance-mcp.git "$RUNNER_TEMP/gov"
    (cd "$RUNNER_TEMP/gov" && npm ci && npm run build)
    # Fetch the trusted policy and baseline from protected storage into $RUNNER_TEMP first.
    node "$RUNNER_TEMP/gov/dist/cli/main.js" gate --project . \
      --policy "$RUNNER_TEMP/policy.yaml" --baseline "$RUNNER_TEMP/baseline.json" \
      --format sarif --out governance.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: governance.sarif }
```

## Security model

What the tool **never** does:
- execute imported SQL (files are parsed; `INSERT` and other data statements are skipped unread);
- return, log or store row values;
- accept credentials from project files or tool arguments;
- send telemetry or contact anything but the configured database.

What it **always** does:
- **Paths:** resolves every path to its real location and refuses paths or symbolic links outside the project and the
  server's allowed roots.
- **Untrusted metadata:** treats names and comments from your schema as data. Control, ANSI, invisible and bidi
  characters are stripped, values are cut to a safe length, and Markdown is escaped, so a comment can't pose as an
  instruction, link or heading.
- **Credentials:** redacts URLs with credentials, `password=` pairs, bearer tokens, driver errors naming accounts, and
  the configured password itself from all output.
- **Live queries:** builds them from fixed, parameterised text. Table and column names must match the live catalog
  exactly and are escaped.
- **Limits:** enforces file size and count limits, query and connection timeouts, and output size limits.

The tests cover each of these, including live tests against MySQL 8.0 and 8.4 and MariaDB 10.11 and 11.4:
- read-only and write-capable roles;
- untrusted and mismatched certificates;
- malicious comments stored in the database;
- retention counts that run only when authorised.

## Standards

| Standard | Version | Kind |
|---|---|---|
| Oman Personal Data Protection Law | Royal Decree 6/2022 | Law |
| Executive Regulation of the PDPL | Ministerial Decision 34/2024 | Regulation |
| GDPR | Regulation (EU) 2016/679 | Law |
| PCI DSS | 4.0.1 | Industry standard |
| OWASP ASVS | 5.0.0 | Framework |
| ISO/IEC 27001 Annex A | 2022 | Framework |
| DAMA-DMBOK | 2nd edition | Framework |

- **Not yet checked:** references not yet confirmed against the official text carry an **[unconfirmed]** flag in front
  of each reference, in every report (SARIF tags end in `:unconfirmed`). This currently applies to PCI DSS requirement numbers, ISO control titles, DAMA knowledge areas and
  the two Oman PDPL topics cited at law level. OWASP ASVS, GDPR and the PDPL Executive Regulation references are
  confirmed against their official texts.
- **No standard text is copied:** only identifiers and short paraphrases are stored.
- **Scope:** each standard gets an applicability decision with a reason. A law or regulation can only be ruled out by
  a trusted approval.

## Limitations

- **What metadata can't show:**
  - Encryption or hashing done in the application can be declared or inferred, but not verified.
  - MySQL has no metadata-only privilege, so the scanning account needs `SELECT`. The tool doesn't read data, but the
    account could. Use a dedicated account on a replica.
  - Triggers are not read from live MySQL, because that needs a privilege the read-only check refuses. Add the
    migration files as a second source for audit checks.
- **Coverage:**
  - The parser covers common MySQL and MariaDB DDL. Stored procedure bodies are not analysed, and unsupported
    statements mark the run incomplete.
  - Classification term lists are English. Other languages need declarations in `governance.yaml`.
  - Organisational controls (DPO, training, contracts) can't be checked automatically; they appear as manual in the
    coverage report.
- **Clients and transport:**
  - Compatibility is confirmed only for the clients in [docs/compatibility.md](docs/compatibility.md).
  - Only stdio is available; remote HTTP is not available yet.

## Roadmap

- **Next:**
  - PostgreSQL DDL and live adapters;
  - Supabase (row-level security, policies, `anon`/`authenticated` roles);
  - Prisma schemas;
  - a declared model for databases without an adapter.
- **Then:** MongoDB (validators, `encryptedFields`, TTL indexes, privileges, opt-in sampling that keeps field names
  and types only).
- **Later:**
  - Firebase rules;
  - Streamable HTTP transport (off by default until its security tests pass);
  - more databases and ORMs;
  - checking for plaintext in columns declared encrypted (counts only).

## Development

```sh
npm ci
npm run typecheck && npm run lint && npm test   # unit, security and MCP tests
npm run test:integration                        # live MySQL 8.0/8.4 and MariaDB 10.11/11.4 (needs Docker)
npm run docs:checks                             # regenerate docs/checks.md
```

When Docker isn't available, the integration tests are reported as skipped ("NOT RUN"), never as passed.

Layout:

| Folder | Contents |
|---|---|
| `src/core` | The engine: model, classifier, rules, coverage, baseline, reports. It has no I/O, and a test enforces that. |
| `src/sources` | One adapter per database family |
| `src/config` | Project config, trusted policy and file access |
| `src/cli`, `src/mcp` | Thin entry points over the same core functions |
| `tests` | Unit, security, MCP, integration; fixtures use invented names only |

## Contributing

Contributions are welcome. Please open an issue first for anything larger than a fix. Changes should keep these
principles:

1. **Honest results:**
   - Inferred evidence never produces a `PASS` for protection.
   - Missing evidence is `UNKNOWN`.
   - The tool never claims to certify compliance.
2. **Metadata only:** no change may read, return or store database values.
3. **Untrusted project configuration:** it may never disable mandatory checks or approve its own exceptions.
4. **Standards references:** verified against the official source, or marked **[unconfirmed]**. Never invent
   requirement numbers, and never copy standard text.
5. **Tests:** every rule, parser and adapter change comes with tests, including false positives and security cases.
6. **Fixtures:** invented names and data only. Never real schemas, customer data or credentials.
7. **Core independence:** `src/core` stays free of I/O, MCP and CLI code. New databases are new adapters.

Before opening a pull request, run `npm run typecheck && npm run lint && npm test`.

## Reporting a vulnerability

Please don't open a public issue for security problems. Report them privately through GitHub's
**Security → Report a vulnerability** on this repository.

## License

[Apache License 2.0](LICENSE). See also [NOTICE](NOTICE).
