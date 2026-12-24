// The source adapter interface. Each database family maps its metadata into the common model and
// says what it can see. Adding a database means adding an adapter; the core never changes.
import type { Capability, DataModel, LiveObservations } from "../core/model.js";

export type SourceKind = "files" | "live";

export type FileSourceConfig = { id: string; type: string; paths: string[] };

export type FileAdapter = {
  type: string;
  kind: "files";
  engines: string[];
  capabilities: Capability[];
  /** Reads the files (already resolved inside the project) into a model. Never executes anything. */
  load(cfg: FileSourceConfig, root: string): Promise<DataModel>;
  /** Parses proposed DDL text into a copy of a model, for review_schema_change. */
  applyProposal?(base: DataModel, text: string, label: string): DataModel;
};

export type LiveResult = { model: DataModel | null; observations: LiveObservations | null; problems: string[] };

export const FILE_ADAPTERS = new Map<string, FileAdapter>();

export function registerFileAdapter(a: FileAdapter): void {
  FILE_ADAPTERS.set(a.type, a);
}
