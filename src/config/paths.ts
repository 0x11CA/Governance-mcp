// File access rules: real paths only, inside the allowed root, symlinks that leave the root refused,
// limits on size and count. Every file the tool reads goes through here.
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { isAbsolute, relative, resolve, sep } from "node:path";

export const LIMITS = { fileBytes: 20 * 1024 * 1024, totalBytes: 200 * 1024 * 1024, files: 5000, configBytes: 1024 * 1024 };

export class PathError extends Error {}

function inside(root: string, p: string): boolean {
  const rel = relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel) && !rel.startsWith(`..${sep}`));
}

/** The project folder, resolved to its real path, which must be inside one of the allowed roots. */
export async function resolveProject(project: string, allowedRoots: string[]): Promise<string> {
  let real: string;
  try { real = await realpath(resolve(project)); }
  catch { throw new PathError(`Project folder not found: ${project}`); }
  if (!(await stat(real)).isDirectory()) throw new PathError(`Not a folder: ${project}`);
  const roots = await Promise.all(allowedRoots.map(async (r) => { try { return await realpath(resolve(r)); } catch { return null; } }));
  if (!roots.some((r) => r !== null && inside(r, real))) throw new PathError("The project folder is outside the roots this server is allowed to read.");
  return real;
}

/** A path from configuration, resolved and checked to stay inside the project root (after following symlinks). */
export async function resolveInside(root: string, p: string): Promise<string> {
  const full = isAbsolute(p) ? resolve(p) : resolve(root, p);
  if (!inside(root, full)) throw new PathError(`${p} is outside the project folder.`);
  let real: string;
  try { real = await realpath(full); }
  catch { throw new PathError(`${p} was not found.`); }
  if (!inside(root, real)) throw new PathError(`${p} leads outside the project folder (symbolic link).`);
  return real;
}

export async function readSmallFile(root: string, p: string, max = LIMITS.configBytes): Promise<string> {
  const real = await resolveInside(root, p);
  const s = await stat(real);
  if (!s.isFile()) throw new PathError(`${p} is not a file.`);
  if (s.size > max) throw new PathError(`${p} is larger than ${max} bytes.`);
  return readFile(real, "utf8");
}

export type ListedFile = { real: string; rel: string; size: number };

/** .sql files under the given paths, in natural order (V2 before V10). Problems are returned, not thrown. */
export async function listSqlFiles(root: string, paths: string[]): Promise<{ files: ListedFile[]; problems: string[] }> {
  const files: ListedFile[] = [];
  const problems: string[] = [];
  let total = 0;
  const seenDirs = new Set<string>();
  const visit = async (real: string): Promise<void> => {
    if (files.length >= LIMITS.files) return;
    const info = await lstat(real);
    if (info.isSymbolicLink()) {
      let target: string;
      try { target = await realpath(real); } catch { problems.push(`${relative(root, real)}: broken symbolic link.`); return; }
      if (!inside(root, target)) { problems.push(`${relative(root, real)}: symbolic link leads outside the project; not read.`); return; }
      return visit(target);
    }
    if (info.isDirectory()) {
      if (seenDirs.has(real)) return; // a symbolic link loop, or the same folder named twice
      seenDirs.add(real);
      const entries = (await readdir(real)).sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
      for (const e of entries) {
        if (e === "node_modules" || e.startsWith(".")) continue;
        await visit(resolve(real, e));
      }
      return;
    }
    if (!info.isFile() || !real.toLowerCase().endsWith(".sql")) return;
    if (info.size > LIMITS.fileBytes) { problems.push(`${relative(root, real)}: larger than ${LIMITS.fileBytes} bytes; not read.`); return; }
    if (total + info.size > LIMITS.totalBytes) { problems.push(`Total size limit reached at ${relative(root, real)}; remaining files not read.`); return; }
    total += info.size;
    files.push({ real, rel: relative(root, real).split(sep).join("/"), size: info.size });
  };
  for (const p of paths) {
    try { await visit(await resolveInside(root, p)); }
    catch (err) { problems.push((err as Error).message); }
  }
  if (files.length >= LIMITS.files) problems.push(`More than ${LIMITS.files} files; the rest were not read.`);
  return { files, problems };
}
