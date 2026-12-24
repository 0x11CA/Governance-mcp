// File source for MySQL / MariaDB: migration folders and schema dumps.
import { readFile } from "node:fs/promises";
import type { Capability, DataModel } from "../../core/model.js";
import { listSqlFiles } from "../../config/paths.js";
import { registerFileAdapter, type FileAdapter } from "../adapter.js";
import { newState, parseFile } from "./parser.js";

const CAPS: Capability[] = ["fields", "comments", "primaryKeys", "relations", "indexes", "triggers", "charset"];

export const mysqlDdlAdapter: FileAdapter = {
  type: "mysql-ddl",
  kind: "files",
  engines: ["mysql", "mariadb"],
  capabilities: CAPS,
  async load(cfg, root) {
    const st = newState();
    const { files, problems } = await listSqlFiles(root, cfg.paths);
    for (const p of problems) st.diagnostics.push({ level: "error", code: "SOURCE_FILE", message: p, location: { sourceId: cfg.id } });
    if (!files.length && !problems.length) st.diagnostics.push({ level: "error", code: "SOURCE_EMPTY", message: `No .sql files found in ${cfg.paths.join(", ")}.`, location: { sourceId: cfg.id } });
    for (const f of files) parseFile(await readFile(f.real, "utf8"), f.rel, cfg.id, st);
    return { sourceId: cfg.id, engine: "mysql", layer: "intended", capabilities: CAPS, entities: st.entities, diagnostics: st.diagnostics };
  },
  applyProposal(base, text, label) {
    const st = newState();
    st.entities = structuredClone(base.entities);
    parseFile(text, label, `${base.sourceId}+proposal`, st);
    const model: DataModel = { ...base, entities: st.entities, diagnostics: [...base.diagnostics, ...st.diagnostics] };
    return model;
  },
};

registerFileAdapter(mysqlDdlAdapter);
