// Reads YAML files named in the project config (custom rules), inside the project only.
import { readdir, stat } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";
import { readSmallFile, resolveInside } from "./paths.js";

export async function listYamlFiles(root: string, paths: string[]): Promise<{ rel: string; text: string }[]> {
  const out: { rel: string; text: string }[] = [];
  for (const p of paths) {
    const real = await resolveInside(root, p);
    const s = await stat(real);
    const files = s.isDirectory()
      ? (await readdir(real)).filter((f) => /\.ya?ml$/i.test(f)).sort().map((f) => resolve(real, f))
      : [real];
    for (const f of files.slice(0, 100)) {
      const rel = relative(root, f).split(sep).join("/");
      out.push({ rel, text: await readSmallFile(root, rel) });
    }
  }
  return out;
}
