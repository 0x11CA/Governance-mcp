// Real paths only, inside the allowed root; symlinks leaving the root refused; limits apply.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { listSqlFiles, readSmallFile, resolveInside, resolveProject } from "../../src/config/paths.js";
import { runAssessment } from "../../src/app/index.js";
import { CONFIG, makeProject, SCHEMA, tempDir, useTrustHome } from "../helpers/project.js";

test("project outside the allowed roots is refused, including via .. and symlinks", async () => {
  const allowed = await tempDir();
  const outside = await tempDir();
  await assert.rejects(resolveProject(outside, [allowed]), /outside the roots/);
  await assert.rejects(resolveProject(join(allowed, "..", "..", "etc"), [allowed]));
  await symlink(outside, join(allowed, "link"));
  await assert.rejects(resolveProject(join(allowed, "link"), [allowed]), /outside the roots/);
  await mkdir(join(allowed, "inner"));
  assert.equal(await resolveProject(join(allowed, "inner"), [allowed]), join(allowed, "inner"));
});

test("config paths can't traverse out", async () => {
  const root = await makeProject({ "a.sql": SCHEMA });
  await assert.rejects(resolveInside(root, "../x"), /outside the project/);
  await assert.rejects(resolveInside(root, "/etc/passwd"), /outside the project/);
  await assert.rejects(readSmallFile(root, "../../../../etc/hosts"));
});

test("symbolic links that leave the project are not followed (file and folder)", async () => {
  const secret = await makeProject({ "secret.sql": "CREATE TABLE TopSecret (id INT);" });
  const root = await makeProject({ "db/1.sql": SCHEMA });
  await symlink(join(secret, "secret.sql"), join(root, "db", "2.sql"));
  await symlink(secret, join(root, "db", "linked"));
  const { files, problems } = await listSqlFiles(root, ["db"]);
  assert.deepEqual(files.map((f) => f.rel), ["db/1.sql"]);
  assert.equal(problems.filter((p) => /symbolic link leads outside/.test(p)).length, 2);
  await assert.rejects(readSmallFile(root, "db/2.sql"), /symbolic link/);
});

test("a symbolic link loop inside the project terminates", async () => {
  const root = await makeProject({ "db/1.sql": SCHEMA });
  await symlink(join(root, "db"), join(root, "db", "loop"));
  await symlink("..", join(root, "db", "up"));
  const { files } = await listSqlFiles(root, ["db"]);
  assert.equal(files.filter((f) => f.rel.endsWith("1.sql")).length, 1);
});

test("a source path outside the project makes the run incomplete, not silently empty", async () => {
  await useTrustHome();
  const root = await makeProject({ "governance.yaml": CONFIG().replace("paths: [db]", "paths: [../../etc]") });
  const r = await runAssessment({ project: root, allowedRoots: [root] });
  assert.equal(r.assessment.complete, false);
  assert.match(r.assessment.incompleteReasons.join(), /outside the project/);
});

test("an empty source folder makes the run incomplete", async () => {
  await useTrustHome();
  const root = await makeProject({ "governance.yaml": CONFIG(), "db/readme.txt": "nothing" });
  const r = await runAssessment({ project: root, allowedRoots: [root] });
  assert.equal(r.assessment.complete, false);
});

test("only .sql files are read; dot folders and node_modules are skipped", async () => {
  const root = await makeProject({ "db/1.sql": SCHEMA, "db/notes.md": "x", "db/.hidden/2.sql": "CREATE TABLE H (id INT);", "db/node_modules/3.sql": "CREATE TABLE N (id INT);", "db/V10.sql": "", "db/V2.sql": "" });
  const { files } = await listSqlFiles(root, ["db"]);
  assert.deepEqual(files.map((f) => f.rel), ["db/1.sql", "db/V2.sql", "db/V10.sql"]);
});

test("oversized config is refused before parsing", async () => {
  const root = await tempDir();
  await writeFile(join(root, "governance.yaml"), "x".repeat(2 * 1024 * 1024));
  await assert.rejects(readSmallFile(root, "governance.yaml"), /larger than/);
});
