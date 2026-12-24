// Temporary projects and trust homes for tests. Everything lives under the OS temp folder and is removed after.
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after } from "node:test";

const made: string[] = [];
after(async () => { for (const d of made) await rm(d, { recursive: true, force: true }); });

export async function tempDir(prefix = "gov-test-"): Promise<string> {
  const d = await realpath(await mkdtemp(join(tmpdir(), prefix)));
  made.push(d);
  return d;
}

/** Writes files (path → content) into a new temp folder and returns its real path. */
export async function makeProject(files: Record<string, string>): Promise<string> {
  const root = await tempDir("gov-proj-");
  for (const [p, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, p)), { recursive: true });
    await writeFile(join(root, p), content);
  }
  return root;
}

/** A private trust home (0700) set as GOVERNANCE_MCP_HOME for this process. */
export async function useTrustHome(policy?: string): Promise<string> {
  const home = await tempDir("gov-home-");
  await chmod(home, 0o700);
  if (policy !== undefined) { await writeFile(join(home, "policy.yaml"), policy, { mode: 0o600 }); }
  process.env.GOVERNANCE_MCP_HOME = home;
  return home;
}

export const CONFIG = (extra = "") => `version: 1
project: Example Payments
sources:
  - id: design
    type: mysql-ddl
    paths: [db]
${extra}`;

export const SCHEMA = `CREATE TABLE Customers (
  id BIGINT NOT NULL,
  email VARCHAR(320) NOT NULL COMMENT 'Contact email',
  PRIMARY KEY (id)
) DEFAULT CHARSET=utf8mb4 COMMENT='Customers';
`;
