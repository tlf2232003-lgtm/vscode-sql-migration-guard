"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { auditSql, summarizeFindings, formatSummaryMarkdown, detectDialect } = require("../analyzer");

test("detects CREATE INDEX without CONCURRENTLY as critical", () => {
  const f = auditSql("CREATE INDEX idx_u_email ON users(email);", "postgres");
  assert.ok(f.some((x) => x.ruleId === "SQL001" && x.severity === "critical" && x.line === 1));
});

test("allows CREATE INDEX CONCURRENTLY with timeouts", () => {
  const sql = "SET lock_timeout = '2s';\nSET statement_timeout = '30s';\nCREATE INDEX CONCURRENTLY idx_u ON users(email);";
  assert.equal(auditSql(sql, "postgres").length, 0);
});

test("detects DROP INDEX without CONCURRENTLY", () => {
  const f = auditSql("DROP INDEX idx_old;", "postgres");
  assert.ok(f.some((x) => x.ruleId === "SQL002" && x.severity === "critical"));
});

test("detects ADD COLUMN NOT NULL without DEFAULT", () => {
  const f = auditSql("ALTER TABLE orders ADD COLUMN status TEXT NOT NULL;", "postgres");
  assert.ok(f.some((x) => x.ruleId === "SQL003" && x.severity === "critical"));
});

test("detects ALTER COLUMN TYPE and VARCHAR narrowing", () => {
  const f = auditSql("ALTER TABLE users ALTER COLUMN code TYPE VARCHAR(16);", "postgres");
  assert.ok(f.some((x) => x.ruleId === "SQL004"));
  assert.ok(f.some((x) => x.ruleId === "SQL017"));
});

test("detects DROP TABLE, DROP COLUMN, TRUNCATE", () => {
  assert.ok(auditSql("DROP TABLE old_logs;", "postgres").some((x) => x.ruleId === "SQL005"));
  assert.ok(auditSql("ALTER TABLE users DROP COLUMN legacy_id;", "postgres").some((x) => x.ruleId === "SQL006"));
  assert.ok(auditSql("TRUNCATE TABLE audit_events;", "postgres").some((x) => x.ruleId === "SQL007"));
});

test("detects FOREIGN KEY, CHECK without NOT VALID and UNIQUE without USING INDEX", () => {
  assert.ok(auditSql("ALTER TABLE o ADD CONSTRAINT fk FOREIGN KEY (u_id) REFERENCES u(id);", "postgres").some((x) => x.ruleId === "SQL008"));
  assert.ok(auditSql("ALTER TABLE o ADD CONSTRAINT chk CHECK (total >= 0);", "postgres").some((x) => x.ruleId === "SQL009"));
  assert.ok(auditSql("ALTER TABLE u ADD CONSTRAINT uq UNIQUE (email);", "postgres").some((x) => x.ruleId === "SQL010"));
});

test("detects RENAME, LOCK TABLE, VACUUM FULL, UPDATE/DELETE without WHERE, SET NOT NULL", () => {
  assert.ok(auditSql("ALTER TABLE u RENAME COLUMN a TO b;", "postgres").some((x) => x.ruleId === "SQL011"));
  assert.ok(auditSql("LOCK TABLE orders IN EXCLUSIVE MODE;", "postgres").some((x) => x.ruleId === "SQL012"));
  assert.ok(auditSql("VACUUM FULL orders;", "postgres").some((x) => x.ruleId === "SQL013"));
  assert.ok(auditSql("UPDATE orders SET paid = true;", "postgres").some((x) => x.ruleId === "SQL014"));
  assert.ok(auditSql("DELETE FROM sessions;", "postgres").some((x) => x.ruleId === "SQL015"));
  assert.ok(auditSql("ALTER TABLE u ALTER COLUMN email SET NOT NULL;", "postgres").some((x) => x.ruleId === "SQL016"));
});

test("ignores SQL comments and preserves exact line numbers", () => {
  const sql = "-- DROP TABLE ignored;\n/* TRUNCATE TABLE ignored; */\nSET lock_timeout = '2s';\nSET statement_timeout = '30s';\nDROP TABLE real_table;";
  const f = auditSql(sql, "postgres");
  assert.equal(f.length, 1);
  assert.equal(f[0].ruleId, "SQL005");
  assert.equal(f[0].line, 5);
});

test("auto-detects mysql dialect and formats markdown summary", () => {
  const sql = "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY) ENGINE=InnoDB; CREATE INDEX idx_t ON t(id);";
  assert.equal(detectDialect(sql), "mysql");
  const f = auditSql(sql, "auto");
  const counts = summarizeFindings(f);
  assert.equal(counts.high, 1);
  const md = formatSummaryMarkdown("V1__init.sql", f);
  assert.ok(md.includes("SQL001"));
});
