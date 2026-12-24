// The common data model. Every source adapter (SQL or NoSQL, files or live) maps its metadata into these
// shapes, so rules are written once. Nothing here ever holds a value stored in a database: only structure.

/** Where a fact came from, so reports can point at it (SARIF uses file + line). */
export type SourceLocation = {
  sourceId: string;
  /** Path relative to the project root, for file sources. */
  file?: string;
  line?: number;
  /** For live sources, e.g. "information_schema.COLUMNS". */
  logical?: string;
};

export type Field = {
  /** Column name, or a dotted path for nested document fields ("address.city", "items[].iban"). */
  name: string;
  /** Type as the engine writes it, lower case, e.g. "varchar(255)", "decimal(20,6) unsigned". */
  type: string;
  nullable: boolean;
  comment: string | null;
  /** A value the database calculates (generated column). */
  generated: boolean;
  location?: SourceLocation;
};

export type Relation = {
  name: string | null;
  fields: string[];
  targetEntity: string;
  targetFields: string[];
  /** "enforced" = the database checks it (foreign key); "declared"/"inferred" = documentation or naming only. */
  kind: "enforced" | "declared" | "inferred";
};

export type Index = { name: string | null; fields: string[]; unique: boolean };

export type Trigger = {
  name: string;
  timing: "BEFORE" | "AFTER";
  event: "INSERT" | "UPDATE" | "DELETE";
  /** The body raises an error (SIGNAL), i.e. the trigger refuses the change. */
  refuses: boolean;
  location?: SourceLocation;
};

export type Entity = {
  name: string;
  kind: "table" | "view" | "collection" | "path";
  comment: string | null;
  fields: Field[];
  primaryKey: string[];
  relations: Relation[];
  indexes: Index[];
  triggers: Trigger[];
  /** Character set, when the source states it. */
  charset: string | null;
  location?: SourceLocation;
};

/** Facts a source can see. A rule that needs a capability the source lacks reports UNKNOWN, never PASS. */
export type Capability =
  | "fields"
  | "comments"
  | "primaryKeys"
  | "relations"
  | "indexes"
  | "triggers"
  | "charset"
  | "privileges"
  | "transport"
  | "retentionCounts";

export type Layer = "intended" | "deployed" | "behaviour";

export type Diagnostic = {
  /** "error" makes the assessment incomplete; "warning" is shown but doesn't. */
  level: "error" | "warning";
  code: string;
  message: string;
  location?: SourceLocation;
};

export type DataModel = {
  sourceId: string;
  engine: string;
  /** intended = design files; deployed = read from a running database. */
  layer: Exclude<Layer, "behaviour">;
  capabilities: Capability[];
  entities: Entity[];
  diagnostics: Diagnostic[];
};

/** Facts observed on a live connection (verified behaviour). */
export type LiveObservations = {
  sourceId: string;
  engine: string;
  serverVersion: string;
  /** null when no connection was made (nothing could be observed). */
  tls: { encrypted: boolean; version: string | null; cipher: string | null; certificateVerified: boolean; error?: string } | null;
  /** null when the privileges weren't checked (no connection). */
  privileges: { allowed: boolean; refused: string[]; checked: string[] } | null;
  /** Rows past their retention period, by entity. Only present when the check was authorised. */
  retentionCounts?: { entity: string; overdue: number; dateField: string; days: number }[];
};

export function findEntity(model: { entities: Entity[] }, name: string): Entity | undefined {
  const lower = name.toLowerCase();
  return model.entities.find((e) => e.name.toLowerCase() === lower);
}

export function findField(entity: Entity, name: string): Field | undefined {
  const lower = name.toLowerCase();
  return entity.fields.find((f) => f.name.toLowerCase() === lower);
}

export function emptyEntity(name: string, kind: Entity["kind"] = "table"): Entity {
  return { name, kind, comment: null, fields: [], primaryKey: [], relations: [], indexes: [], triggers: [], charset: null };
}
