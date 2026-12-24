// MySQL / MariaDB DDL reader. Understands CREATE / ALTER / DROP / RENAME TABLE, CREATE INDEX, CREATE VIEW and
// CREATE TRIGGER, which is what migration folders and schema dumps contain. The SQL is parsed, never executed
//. Data statements (INSERT, REPLACE, UPDATE, DELETE, LOAD DATA, ...) are skipped without being
// tokenised, so values in a dump never enter the tool. Anything it can't read becomes a diagnostic; an "error"
// diagnostic marks the assessment incomplete instead of passing silently.
import type { Diagnostic, Entity, Field, Trigger } from "../../core/model.js";
import { emptyEntity } from "../../core/model.js";

type Tok = { t: "id" | "qid" | "str" | "num" | "sym"; v: string; pos: number };
export type Statement = { text: string; map: number[]; start: number };

export type ParseState = { entities: Entity[]; views: string[]; diagnostics: Diagnostic[] };

export function newState(): ParseState {
  return { entities: [], views: [], diagnostics: [] };
}

/** Splits a script into statements; `map[i]` is the source offset of `text[i]`. */
export function splitStatements(sql: string): { statements: Statement[]; unterminated: number | null } {
  const statements: Statement[] = [];
  let delim = ";";
  let text = "";
  let map: number[] = [];
  let start = -1;
  let unterminated: number | null = null;
  let i = 0;
  let lineStart = true;
  const n = sql.length;
  const push = (s: string, at: number) => {
    if (start < 0 && s.trim()) start = at;
    for (let k = 0; k < s.length; k++) { text += s[k]; map.push(at + k); }
  };
  const flush = () => {
    if (text.trim()) statements.push({ text, map, start });
    text = ""; map = []; start = -1;
  };
  while (i < n) {
    if (lineStart) {
      const m = /^[ \t]*DELIMITER[ \t]+(\S+)[^\n]*(\n|$)/i.exec(sql.slice(i, i + 200));
      if (m) { flush(); delim = m[1]!; i += m[0].length; continue; }
    }
    const c = sql[i]!;
    lineStart = c === "\n";
    if ((c === "-" && sql[i + 1] === "-" && /\s/.test(sql[i + 2] ?? " ")) || c === "#") {
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      if (end === -1) { unterminated = i; break; }
      if (sql[i + 2] === "!") {
        let j = i + 3;
        while (j < end && /\d/.test(sql[j]!)) j++;
        push(" ", i);
        push(sql.slice(j, end), j);
        push(" ", end);
      } else push(" ", i);
      i = end + 2;
      continue;
    }
    if (c === "'" || c === '"' || c === "`") {
      let j = i + 1;
      let closed = false;
      while (j < n) {
        if (sql[j] === "\\" && c !== "`") { j += 2; continue; }
        if (sql[j] === c) { if (sql[j + 1] === c) { j += 2; continue; } closed = true; break; }
        j++;
      }
      if (!closed) { unterminated = i; break; }
      push(sql.slice(i, j + 1), i);
      i = j + 1;
      continue;
    }
    if (sql.startsWith(delim, i)) { flush(); i += delim.length; continue; }
    push(c, i);
    i++;
  }
  if (unterminated === null) flush();
  return { statements, unterminated };
}

export function tokenize(stmt: Statement): Tok[] {
  const s = stmt.text;
  const toks: Tok[] = [];
  let i = 0;
  const n = s.length;
  while (i < n) {
    const c = s[i]!;
    const pos = stmt.map[i] ?? stmt.start;
    if (/\s/.test(c)) { i++; continue; }
    if (c === "`" || c === '"') {
      let j = i + 1, v = "";
      while (j < n) { if (s[j] === c) { if (s[j + 1] === c) { v += c; j += 2; continue; } break; } v += s[j]; j++; }
      toks.push({ t: c === "`" ? "qid" : "str", v, pos });
      i = j + 1;
      continue;
    }
    if (c === "'") {
      let j = i + 1, v = "";
      while (j < n) {
        if (s[j] === "\\") { v += s[j + 1] ?? ""; j += 2; continue; }
        if (s[j] === "'") { if (s[j + 1] === "'") { v += "'"; j += 2; continue; } break; }
        v += s[j]; j++;
      }
      toks.push({ t: "str", v, pos });
      i = j + 1;
      continue;
    }
    if (/[0-9]/.test(c)) { const m = /^[0-9]+(\.[0-9]+)?/.exec(s.slice(i))!; toks.push({ t: "num", v: m[0], pos }); i += m[0].length; continue; }
    if (/[A-Za-z_$@]/.test(c)) { const m = /^[A-Za-z0-9_$@]+/.exec(s.slice(i))!; toks.push({ t: "id", v: m[0], pos }); i += m[0].length; continue; }
    toks.push({ t: "sym", v: c, pos });
    i++;
  }
  return toks;
}

class Cursor {
  i = 0;
  constructor(readonly toks: Tok[]) {}
  peek(k = 0) { return this.toks[this.i + k]; }
  next() { return this.toks[this.i++]; }
  done() { return this.i >= this.toks.length; }
  is(word: string, k = 0) { const t = this.peek(k); return !!t && t.t === "id" && t.v.toUpperCase() === word; }
  isSym(s: string, k = 0) { const t = this.peek(k); return !!t && t.t === "sym" && t.v === s; }
  accept(word: string) { if (this.is(word)) { this.i++; return true; } return false; }
  acceptSym(s: string) { if (this.isSym(s)) { this.i++; return true; } return false; }
  name(): string {
    let t = this.next();
    if (!t || (t.t !== "id" && t.t !== "qid" && t.t !== "str")) throw new Error("name expected");
    let v = t.v;
    while (this.isSym(".")) { this.i++; t = this.next(); if (t) v = t.v; }
    return v;
  }
  group(): Tok[] {
    const start = this.i;
    let depth = 0;
    do {
      const t = this.next();
      if (!t) throw new Error("unbalanced parentheses");
      if (t.t === "sym" && t.v === "(") depth++;
      if (t.t === "sym" && t.v === ")") depth--;
    } while (depth > 0);
    return this.toks.slice(start + 1, this.i - 1);
  }
  nameList(): string[] {
    const inner = this.group();
    const names: string[] = [];
    let depth = 0, expect = true;
    for (const t of inner) {
      if (t.t === "sym" && t.v === "(") depth++;
      else if (t.t === "sym" && t.v === ")") depth--;
      else if (depth === 0 && t.t === "sym" && t.v === ",") expect = true;
      else if (depth === 0 && expect && (t.t === "id" || t.t === "qid")) { names.push(t.v); expect = false; }
    }
    return names;
  }
}

const COLUMN_STOP = new Set(["NOT", "NULL", "DEFAULT", "COMMENT", "AUTO_INCREMENT", "PRIMARY", "UNIQUE", "KEY", "GENERATED", "AS", "CHARACTER", "CHARSET", "COLLATE", "CHECK", "REFERENCES", "ON", "INVISIBLE", "VISIBLE", "COLUMN_FORMAT", "STORAGE", "SRID", "CONSTRAINT", "FIRST", "AFTER"]);

function renderType(toks: Tok[]): string {
  let s = "";
  for (const t of toks) {
    const v = t.t === "str" ? `'${t.v}'` : t.v;
    if (t.t === "sym" && (t.v === "(" || t.v === ")" || t.v === ",")) s += v;
    else s += (s && !s.endsWith("(") && !s.endsWith(",") ? " " : "") + v;
  }
  return s.toLowerCase();
}

type Ctx = { file: string; sourceId: string; lineOf: (pos: number) => number };

function parseColumn(c: Cursor, e: Entity, ctx: Ctx): void {
  const first = c.peek();
  const name = c.name();
  const typeToks: Tok[] = [];
  while (!c.done() && !(c.peek()!.t === "id" && COLUMN_STOP.has(c.peek()!.v.toUpperCase()))) {
    if (c.isSym("(")) { typeToks.push({ t: "sym", v: "(", pos: 0 }, ...c.group(), { t: "sym", v: ")", pos: 0 }); continue; }
    typeToks.push(c.next()!);
  }
  if (!typeToks.length) throw new Error(`column ${name} has no type`);
  const f: Field = { name, type: renderType(typeToks), nullable: true, comment: null, generated: false, location: { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(first!.pos) } };
  while (!c.done()) {
    if (c.accept("NOT")) { if (c.accept("NULL")) f.nullable = false; continue; }
    if (c.accept("NULL")) continue;
    if (c.accept("COMMENT")) { const t = c.next(); if (t) f.comment = t.v; continue; }
    if (c.accept("PRIMARY")) { c.accept("KEY"); e.primaryKey = [name]; f.nullable = false; continue; }
    if (c.accept("UNIQUE")) { c.accept("KEY"); e.indexes.push({ name: null, fields: [name], unique: true }); continue; }
    if (c.accept("GENERATED")) { c.accept("ALWAYS"); continue; }
    if (c.accept("AS")) { f.generated = true; if (c.isSym("(")) c.group(); continue; }
    if (c.accept("REFERENCES")) {
      const targetEntity = c.name();
      const targetFields = c.isSym("(") ? c.nameList() : [];
      e.relations.push({ name: null, fields: [name], targetEntity, targetFields, kind: "enforced" });
      continue;
    }
    if (c.isSym("(")) { c.group(); continue; }
    c.next();
  }
  const existing = e.fields.findIndex((x) => x.name.toLowerCase() === name.toLowerCase());
  if (existing >= 0) e.fields[existing] = f; else e.fields.push(f);
}

function parseItem(c: Cursor, e: Entity, ctx: Ctx): void {
  let constraintName: string | null = null;
  if (c.accept("CONSTRAINT")) {
    if (!c.is("PRIMARY") && !c.is("UNIQUE") && !c.is("FOREIGN") && !c.is("CHECK")) constraintName = c.name();
  }
  if (c.accept("PRIMARY")) { c.accept("KEY"); if (c.accept("USING")) c.next(); e.primaryKey = c.nameList(); return; }
  if (c.is("UNIQUE") || c.is("KEY") || c.is("INDEX") || c.is("FULLTEXT") || c.is("SPATIAL")) {
    const unique = c.is("UNIQUE");
    c.next();
    if (!c.accept("KEY")) c.accept("INDEX");
    let name = constraintName;
    if (!c.isSym("(") && !c.is("USING")) name = c.name();
    if (c.accept("USING")) c.next();
    e.indexes.push({ name, fields: c.nameList(), unique });
    return;
  }
  if (c.accept("FOREIGN")) {
    c.accept("KEY");
    if (!c.isSym("(")) constraintName = c.name();
    const fields = c.nameList();
    if (!c.accept("REFERENCES")) throw new Error("REFERENCES expected");
    const targetEntity = c.name();
    const targetFields = c.isSym("(") ? c.nameList() : [];
    e.relations.push({ name: constraintName, fields, targetEntity, targetFields, kind: "enforced" });
    return;
  }
  if (c.accept("CHECK")) return;
  parseColumn(c, e, ctx);
}

function topLevelItems(inner: Tok[]): Tok[][] {
  const items: Tok[][] = [];
  let cur: Tok[] = [];
  let depth = 0;
  for (const t of inner) {
    if (t.t === "sym" && t.v === "(") depth++;
    if (t.t === "sym" && t.v === ")") depth--;
    if (depth === 0 && t.t === "sym" && t.v === ",") { items.push(cur); cur = []; continue; }
    cur.push(t);
  }
  if (cur.length) items.push(cur);
  return items;
}

const find = (st: ParseState, name: string) => st.entities.find((x) => x.name.toLowerCase() === name.toLowerCase());

function createTable(c: Cursor, st: ParseState, ctx: Ctx, pos: number): void {
  c.accept("IF"); c.accept("NOT"); c.accept("EXISTS");
  const name = c.name();
  if (c.accept("LIKE") || c.isSym("(") === false) {
    st.diagnostics.push({ level: "error", code: "DDL_TABLE_NO_COLUMNS", message: `CREATE TABLE ${name} has no column list (LIKE / AS SELECT); its columns can't be read.`, location: { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(pos) } });
    return;
  }
  const e = emptyEntity(name);
  e.location = { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(pos) };
  for (const item of topLevelItems(c.group())) {
    if (!item.length) continue;
    try { parseItem(new Cursor(item), e, ctx); }
    catch (err) {
      st.diagnostics.push({ level: "error", code: "DDL_ITEM_UNREADABLE", message: `A definition in ${name} couldn't be read (${(err as Error).message}).`, location: { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(item[0]!.pos) } });
    }
  }
  while (!c.done()) {
    if (c.accept("COMMENT")) { c.acceptSym("="); e.comment = c.next()?.v ?? null; continue; }
    if (c.is("DEFAULT") && (c.is("CHARSET", 1) || c.is("CHARACTER", 1))) { c.next(); continue; }
    if (c.accept("CHARSET") || (c.accept("CHARACTER") && c.accept("SET"))) { c.acceptSym("="); e.charset = c.next()?.v.toLowerCase() ?? null; continue; }
    if (c.accept("COLLATE")) { c.acceptSym("="); const v = c.next()?.v.toLowerCase(); if (v && !e.charset) e.charset = v.split("_")[0] ?? null; continue; }
    if (c.accept("PARTITION")) break;
    c.next();
  }
  if (!e.fields.length) st.diagnostics.push({ level: "error", code: "DDL_TABLE_EMPTY", message: `No columns could be read for ${name}.`, location: e.location });
  const i = st.entities.findIndex((x) => x.name.toLowerCase() === name.toLowerCase());
  if (i >= 0) st.entities[i] = e; else st.entities.push(e);
}

function alterTable(c: Cursor, st: ParseState, ctx: Ctx, pos: number): void {
  c.accept("TABLE");
  const name = c.name();
  const e = find(st, name);
  if (!e) {
    st.diagnostics.push({ level: "warning", code: "DDL_ALTER_UNKNOWN_TABLE", message: `ALTER TABLE ${name}: the table wasn't created earlier in the sources.`, location: { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(pos) } });
    return;
  }
  for (const item of topLevelItems(c.toks.slice(c.i))) {
    const ic = new Cursor(item);
    try {
      if (ic.accept("ADD")) {
        if (ic.accept("COLUMN")) { if (ic.isSym("(")) { for (const it of topLevelItems(ic.group())) parseColumn(new Cursor(it), e, ctx); } else parseColumn(ic, e, ctx); continue; }
        parseItem(ic, e, ctx);
        continue;
      }
      if (ic.accept("MODIFY")) { ic.accept("COLUMN"); parseColumn(ic, e, ctx); continue; }
      if (ic.accept("CHANGE")) {
        ic.accept("COLUMN");
        const old = ic.name();
        const before = e.fields.findIndex((x) => x.name.toLowerCase() === old.toLowerCase());
        parseColumn(ic, e, ctx);
        const added = e.fields[e.fields.length - 1]!;
        if (before >= 0 && added.name.toLowerCase() !== old.toLowerCase()) { e.fields.splice(before, 1, added); e.fields.pop(); }
        continue;
      }
      if (ic.accept("RENAME")) {
        if (ic.accept("COLUMN")) { const a = ic.name(); ic.accept("TO"); const b = ic.name(); const f = e.fields.find((x) => x.name.toLowerCase() === a.toLowerCase()); if (f) f.name = b; continue; }
        ic.accept("TO"); ic.accept("AS"); e.name = ic.name(); continue;
      }
      if (ic.accept("DROP")) {
        if (ic.accept("FOREIGN")) { ic.accept("KEY"); const fk = ic.name(); e.relations = e.relations.filter((r) => r.name?.toLowerCase() !== fk.toLowerCase()); continue; }
        if (ic.accept("PRIMARY")) { e.primaryKey = []; continue; }
        if (ic.accept("INDEX") || ic.accept("KEY")) { const ix = ic.name(); e.indexes = e.indexes.filter((x) => x.name?.toLowerCase() !== ix.toLowerCase()); continue; }
        if (ic.is("CONSTRAINT") || ic.is("CHECK")) continue;
        ic.accept("COLUMN");
        const col = ic.name();
        e.fields = e.fields.filter((x) => x.name.toLowerCase() !== col.toLowerCase());
        continue;
      }
      if (ic.accept("COMMENT")) { ic.acceptSym("="); e.comment = ic.next()?.v ?? e.comment; continue; }
      if (ic.accept("CONVERT")) { ic.accept("TO"); if (ic.accept("CHARACTER")) ic.accept("SET"); else ic.accept("CHARSET"); e.charset = ic.next()?.v.toLowerCase() ?? e.charset; continue; }
    } catch (err) {
      st.diagnostics.push({ level: "error", code: "DDL_ALTER_UNREADABLE", message: `Part of ALTER TABLE ${name} couldn't be read (${(err as Error).message}).`, location: { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(item[0]?.pos ?? pos) } });
    }
  }
}

function createTrigger(c: Cursor, st: ParseState, ctx: Ctx, pos: number): void {
  c.accept("IF"); c.accept("NOT"); c.accept("EXISTS");
  const name = c.name();
  const timing = c.next()?.v.toUpperCase();
  const event = c.next()?.v.toUpperCase();
  if (!c.accept("ON")) throw new Error("ON expected in CREATE TRIGGER");
  const table = c.name();
  if ((timing !== "BEFORE" && timing !== "AFTER") || (event !== "INSERT" && event !== "UPDATE" && event !== "DELETE")) throw new Error("unsupported trigger timing or event");
  const refuses = c.toks.slice(c.i).some((t) => t.t === "id" && t.v.toUpperCase() === "SIGNAL");
  const e = find(st, table);
  const trig: Trigger = { name, timing, event, refuses, location: { sourceId: ctx.sourceId, file: ctx.file, line: ctx.lineOf(pos) } };
  if (!e) { st.diagnostics.push({ level: "warning", code: "DDL_TRIGGER_UNKNOWN_TABLE", message: `Trigger ${name} is on ${table}, which wasn't created in the sources.`, location: trig.location }); return; }
  e.triggers = e.triggers.filter((t) => t.name !== name);
  e.triggers.push(trig);
}

function skipDefiner(c: Cursor): void {
  // ALGORITHM=..., DEFINER=`u`@`h` / DEFINER=CURRENT_USER, SQL SECURITY ...
  for (;;) {
    if (c.accept("ALGORITHM")) { c.acceptSym("="); c.next(); continue; }
    if (c.accept("DEFINER")) {
      c.acceptSym("=");
      c.next();
      if (c.isSym("(")) c.group();
      if (c.peek()?.v.startsWith("@") || c.isSym("@")) { if (c.isSym("@")) c.next(); else { const t = c.next()!; if (t.v === "@") c.next(); } if (c.peek()?.t === "qid" || c.peek()?.t === "str") c.next(); }
      continue;
    }
    if (c.is("SQL") && c.is("SECURITY", 1)) { c.next(); c.next(); c.next(); continue; }
    return;
  }
}

const DATA_STATEMENT = /^\s*(INSERT|REPLACE|UPDATE|DELETE|LOAD|COPY|SELECT|WITH|CALL|HANDLER|VALUES|TABLE)\b/i;
const IGNORED = /^\s*(SET|USE|LOCK|UNLOCK|START|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|GRANT|REVOKE|FLUSH|ANALYZE|OPTIMIZE|SHOW|DESCRIBE|EXPLAIN|DO|PREPARE|EXECUTE|DEALLOCATE)\b/i;

export function parseFile(sql: string, file: string, sourceId: string, st: ParseState): void {
  const lineStarts = [0];
  for (let i = 0; i < sql.length; i++) if (sql[i] === "\n") lineStarts.push(i + 1);
  const lineOf = (pos: number) => {
    let lo = 0, hi = lineStarts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (lineStarts[mid]! <= pos) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };
  const ctx: Ctx = { file, sourceId, lineOf };
  const { statements, unterminated } = splitStatements(sql);
  if (unterminated !== null) st.diagnostics.push({ level: "error", code: "DDL_UNTERMINATED", message: "Unterminated quote or comment; the rest of the file couldn't be read.", location: { sourceId, file, line: lineOf(unterminated) } });
  for (const s of statements) {
    if (DATA_STATEMENT.test(s.text) || IGNORED.test(s.text)) continue; // never tokenised
    const toks = tokenize(s);
    const c = new Cursor(toks);
    const pos = s.start;
    try {
      if (c.accept("CREATE")) {
        c.accept("OR"); c.accept("REPLACE"); c.accept("TEMPORARY");
        skipDefiner(c);
        if (c.accept("TABLE")) createTable(c, st, ctx, pos);
        else if (c.accept("VIEW")) { c.accept("IF"); c.accept("NOT"); c.accept("EXISTS"); const v = c.name(); if (!st.views.includes(v)) st.views.push(v); }
        else if (c.accept("TRIGGER")) createTrigger(c, st, ctx, pos);
        else if (c.is("UNIQUE") || c.is("INDEX") || c.is("FULLTEXT") || c.is("SPATIAL")) {
          const unique = c.accept("UNIQUE");
          c.accept("FULLTEXT"); c.accept("SPATIAL"); c.accept("INDEX");
          const name = c.name();
          if (c.accept("USING")) c.next();
          if (!c.accept("ON")) throw new Error("ON expected in CREATE INDEX");
          const e = find(st, c.name());
          const fields = c.nameList();
          if (e) e.indexes.push({ name, fields, unique });
        } else if (c.is("DATABASE") || c.is("SCHEMA") || c.is("USER") || c.is("ROLE")) {
          // not about tables
        } else {
          st.diagnostics.push({ level: "warning", code: "DDL_NOT_ANALYSED", message: `CREATE ${c.peek()?.v ?? "?"} is not analysed (procedures, functions and events are out of scope).`, location: { sourceId, file, line: lineOf(pos) } });
        }
      } else if (c.accept("ALTER")) {
        c.accept("ONLINE"); c.accept("IGNORE");
        if (c.is("TABLE")) alterTable(c, st, ctx, pos);
      } else if (c.accept("DROP")) {
        c.accept("TEMPORARY");
        if (c.accept("TABLE")) {
          c.accept("IF"); c.accept("EXISTS");
          const names: string[] = [];
          do { names.push(c.name().toLowerCase()); } while (c.acceptSym(","));
          st.entities = st.entities.filter((t) => !names.includes(t.name.toLowerCase()));
        } else if (c.accept("TRIGGER")) {
          c.accept("IF"); c.accept("EXISTS");
          const n = c.name();
          for (const e of st.entities) e.triggers = e.triggers.filter((t) => t.name !== n);
        } else if (c.accept("VIEW")) {
          c.accept("IF"); c.accept("EXISTS");
          const n = c.name();
          st.views = st.views.filter((v) => v !== n);
        }
      } else if (c.accept("RENAME")) {
        c.accept("TABLE");
        do { const a = c.name(); c.accept("TO"); const b = c.name(); const e = find(st, a); if (e) e.name = b; } while (c.acceptSym(","));
      } else {
        st.diagnostics.push({ level: "warning", code: "DDL_STATEMENT_SKIPPED", message: `Statement starting with "${(toks[0]?.v ?? "").slice(0, 20)}" was not analysed.`, location: { sourceId, file, line: lineOf(pos) } });
      }
    } catch (err) {
      const head = /^\s*(CREATE|ALTER)\b/i.test(s.text);
      st.diagnostics.push({ level: head ? "error" : "warning", code: "DDL_UNREADABLE", message: `A statement couldn't be read (${(err as Error).message}).`, location: { sourceId, file, line: lineOf(pos) } });
    }
  }
}
