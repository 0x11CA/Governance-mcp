import { test } from "node:test";
import assert from "node:assert/strict";
import { newState, parseFile, splitStatements } from "../../src/sources/mysql-ddl/parser.js";

const parse = (sql: string) => {
  const st = newState();
  parseFile(sql, "f.sql", "src", st);
  return st;
};

test("CREATE TABLE: columns, types, nullability, comments, keys, relations, charset, line numbers", () => {
  const st = parse(`-- header
CREATE TABLE IF NOT EXISTS \`shop\`.\`Orders\` (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  customerId BIGINT UNSIGNED NOT NULL COMMENT 'Who ordered',
  total DECIMAL(20,6) NOT NULL DEFAULT 0,
  status ENUM('a','b') NULL,
  note VARCHAR(100) GENERATED ALWAYS AS (concat(status, 'x')) VIRTUAL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_o (customerId, id),
  KEY ix_status (status(10) DESC),
  CONSTRAINT fk_o_c FOREIGN KEY (customerId) REFERENCES Customers (id) ON DELETE RESTRICT,
  CHECK (total >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='Orders placed';`);
  assert.equal(st.diagnostics.filter((d) => d.level === "error").length, 0);
  const e = st.entities[0]!;
  assert.equal(e.name, "Orders");
  assert.equal(e.comment, "Orders placed");
  assert.equal(e.charset, "utf8mb4");
  assert.deepEqual(e.primaryKey, ["id"]);
  assert.deepEqual(e.fields.map((f) => f.name), ["id", "customerId", "total", "status", "note"]);
  assert.equal(e.fields[2]!.type, "decimal(20,6)");
  assert.equal(e.fields[3]!.type, "enum('a','b')");
  assert.equal(e.fields[1]!.nullable, false);
  assert.equal(e.fields[3]!.nullable, true);
  assert.equal(e.fields[1]!.comment, "Who ordered");
  assert.equal(e.fields[4]!.generated, true);
  assert.equal(e.fields[1]!.location?.line, 4);
  assert.equal(e.location?.line, 2);
  assert.deepEqual(e.relations[0], { name: "fk_o_c", fields: ["customerId"], targetEntity: "Customers", targetFields: ["id"], kind: "enforced" });
  assert.deepEqual(e.indexes.map((i) => [i.name, i.fields, i.unique]), [["uq_o", ["customerId", "id"], true], ["ix_status", ["status"], false]]);
});

test("ALTER / RENAME / DROP / CREATE INDEX are applied in order", () => {
  const st = parse(`CREATE TABLE A (id INT NOT NULL, x INT, y INT, PRIMARY KEY (id));
ALTER TABLE A ADD COLUMN z VARCHAR(10) NOT NULL AFTER x, DROP COLUMN y, MODIFY x BIGINT NOT NULL, CHANGE z zz VARCHAR(20) NULL;
ALTER TABLE A ADD CONSTRAINT fk_a FOREIGN KEY (x) REFERENCES B (id);
CREATE UNIQUE INDEX uq_zz ON A (zz);
ALTER TABLE A RENAME COLUMN zz TO code, COMMENT = 'Table A', CONVERT TO CHARACTER SET latin1;
RENAME TABLE A TO Alpha;
CREATE TABLE Gone (id INT);
DROP TABLE IF EXISTS Gone;`);
  assert.deepEqual(st.entities.map((e) => e.name), ["Alpha"]);
  const a = st.entities[0]!;
  assert.deepEqual(a.fields.map((f) => `${f.name}:${f.type}:${f.nullable}`), ["id:int:false", "x:bigint:false", "code:varchar(20):true"]);
  assert.equal(a.comment, "Table A");
  assert.equal(a.charset, "latin1");
  assert.equal(a.relations[0]?.targetEntity, "B");
  assert.equal(a.indexes.find((i) => i.name === "uq_zz")?.unique, true);
});

test("triggers with DELIMITER and mysqldump executable comments", () => {
  const st = parse(`CREATE TABLE Log (id INT NOT NULL, PRIMARY KEY (id));
DELIMITER ;;
/*!50003 CREATE*/ /*!50017 DEFINER=\`root\`@\`localhost\`*/ /*!50003 TRIGGER no_upd BEFORE UPDATE ON Log FOR EACH ROW BEGIN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'x; still inside';
END */;;
CREATE TRIGGER note_ins AFTER INSERT ON Log FOR EACH ROW BEGIN SET @a = 1; END;;
DELIMITER ;
`);
  const t = st.entities[0]!.triggers;
  assert.deepEqual(t.map((x) => [x.name, x.timing, x.event, x.refuses]), [["no_upd", "BEFORE", "UPDATE", true], ["note_ins", "AFTER", "INSERT", false]]);
  assert.equal(st.diagnostics.filter((d) => d.level === "error").length, 0);
});

test("data statements are never tokenised: their values can't reach the model or diagnostics", () => {
  const st = parse(`CREATE TABLE T (id INT NOT NULL, PRIMARY KEY (id));
INSERT INTO T VALUES (1), ('secret-value-123' ((( unbalanced;
REPLACE INTO T VALUES (2);
UPDATE T SET id = 3 WHERE id = 'another-secret';
LOAD DATA INFILE '/etc/passwd' INTO TABLE T;`);
  const dump = JSON.stringify(st);
  assert.ok(!dump.includes("secret-value-123"));
  assert.ok(!dump.includes("another-secret"));
  assert.ok(!dump.includes("/etc/passwd"));
  assert.equal(st.diagnostics.length, 0);
});

test("malformed DDL produces error diagnostics, not silence", () => {
  const st = parse(`CREATE TABLE Ok (id INT NOT NULL);
CREATE TABLE Broken (id INT NOT NULL, CONSTRAINT fk FOREIGN KEY (a) x;
CREATE TABLE Copy LIKE Ok;
CREATE TABLE Empty ();
ALTER TABLE Missing ADD COLUMN x INT;
CREATE PROCEDURE p() SELECT 1;`);
  const codes = st.diagnostics.map((d) => `${d.level}:${d.code}`);
  const broken = st.diagnostics.find((d) => d.level === "error" && (d.code === "DDL_ITEM_UNREADABLE" || d.code === "DDL_UNREADABLE"));
  assert.ok(broken, codes.join());
  assert.equal(broken.location?.line, 2);
  assert.ok(codes.includes("error:DDL_TABLE_NO_COLUMNS"));
  assert.ok(codes.includes("error:DDL_TABLE_EMPTY"));
  assert.ok(codes.includes("warning:DDL_ALTER_UNKNOWN_TABLE"));
  assert.ok(codes.includes("warning:DDL_NOT_ANALYSED"));
});

test("unterminated quote is an error with its line", () => {
  const st = parse("CREATE TABLE A (id INT);\nCREATE TABLE B (c VARCHAR(10) COMMENT 'never closed);\n");
  const d = st.diagnostics.find((x) => x.code === "DDL_UNTERMINATED");
  assert.equal(d?.level, "error");
  assert.equal(d?.location?.line, 2);
  assert.equal(splitStatements("SELECT 'x").unterminated, 7);
});

test("quotes, escapes and comments don't split statements", () => {
  const { statements } = splitStatements("CREATE TABLE a (c VARCHAR(5) COMMENT 'it''s; fine \\' ok'); # x;\n/* ; */ CREATE TABLE b (d INT); -- ;");
  assert.equal(statements.length, 2);
});
