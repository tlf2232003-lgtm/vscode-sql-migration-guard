"use strict";

const SEVERITY_ORDER = { warn: 1, high: 2, critical: 3 };

function stripCommentsAndSplit(sql) {
  const statements = [];
  let buf = [];
  let stmtStartLine = null;
  let i = 0;
  const n = sql.length;
  let line = 1;
  let inSingle = false;
  let inDouble = false;
  let dollarTag = null;

  function flush() {
    const raw = buf.join("").trim();
    if (raw) {
      statements.push({ text: raw, line: stmtStartLine || 1 });
    }
    buf = [];
    stmtStartLine = null;
  }

  while (i < n) {
    const ch = sql[i];
    const nxt = i + 1 < n ? sql[i + 1] : "";

    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, i)) {
        buf.push(dollarTag);
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      if (ch === "\n") line += 1;
      buf.push(ch);
      i += 1;
      continue;
    }

    if (inSingle) {
      buf.push(ch);
      if (ch === "'" && nxt === "'") {
        buf.push(nxt);
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      else if (ch === "\n") line += 1;
      i += 1;
      continue;
    }

    if (inDouble) {
      buf.push(ch);
      if (ch === '"' && nxt === '"') {
        buf.push(nxt);
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      else if (ch === "\n") line += 1;
      i += 1;
      continue;
    }

    if ((ch === "-" && nxt === "-") || ch === "#") {
      while (i < n && sql[i] !== "\n") i += 1;
      continue;
    }

    if (ch === "/" && nxt === "*") {
      i += 2;
      while (i < n) {
        if (sql[i] === "\n") line += 1;
        if (sql[i] === "*" && i + 1 < n && sql[i + 1] === "/") {
          i += 2;
          break;
        }
        i += 1;
      }
      buf.push(" ");
      continue;
    }

    if (ch === "$") {
      const m = sql.slice(i).match(/^\$[A-Za-z0-9_]*\$/);
      if (m) {
        if (stmtStartLine === null) stmtStartLine = line;
        dollarTag = m[0];
        buf.push(dollarTag);
        i += dollarTag.length;
        continue;
      }
    }

    if (ch === "'") {
      if (stmtStartLine === null) stmtStartLine = line;
      inSingle = true;
      buf.push(ch);
      i += 1;
      continue;
    }

    if (ch === '"') {
      if (stmtStartLine === null) stmtStartLine = line;
      inDouble = true;
      buf.push(ch);
      i += 1;
      continue;
    }

    if (ch === ";") {
      flush();
      i += 1;
      continue;
    }

    if (ch === "\n") {
      line += 1;
      if (buf.length) buf.push(" ");
      i += 1;
      continue;
    }

    if (!/\s/.test(ch) && stmtStartLine === null) {
      stmtStartLine = line;
    }

    if (buf.length || !/\s/.test(ch)) {
      buf.push(ch);
    }
    i += 1;
  }

  flush();
  return statements;
}

function normalizeWs(text) {
  return text.replace(/\s+/g, " ").trim();
}

function makeSnippet(text, limit = 110) {
  const norm = normalizeWs(text);
  return norm.length <= limit ? norm : norm.slice(0, limit - 3) + "...";
}

function detectDialect(sql) {
  const low = sql.toLowerCase();
  const mysqlSignals = ["engine=innodb", "auto_increment", "modify column", "change column", "unsigned", "algorithm=inplace", "lock tables", "`"];
  const pgSignals = ["concurrently", "lock_timeout", "statement_timeout", "not valid", "using index", "serial", "timestamptz", "jsonb", "$$"];
  const mysqlScore = mysqlSignals.filter((s) => low.includes(s)).length;
  const pgScore = pgSignals.filter((s) => low.includes(s)).length;
  if (mysqlScore > pgScore && mysqlScore > 0) return "mysql";
  return "postgres";
}

function auditSql(sql, dialect = "auto") {
  const resolved = dialect === "auto" ? detectDialect(sql) : dialect.toLowerCase();
  const statements = stripCommentsAndSplit(sql);
  const findings = [];
  let hasLockTimeout = false;
  let hasStatementTimeout = false;
  let firstDdl = null;

  const ddlRe = /^(ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX|DROP\s+TABLE|TRUNCATE|RENAME\s+TABLE|LOCK\s+TABLE|VACUUM\s+FULL|CLUSTER)\b/i;

  for (const stmt of statements) {
    const norm = normalizeWs(stmt.text);
    const upper = norm.toUpperCase();
    const snippet = makeSnippet(norm);

    if (/\bSET\s+(?:LOCAL\s+)?LOCK_TIMEOUT\b/.test(upper)) hasLockTimeout = true;
    if (/\bSET\s+(?:LOCAL\s+)?STATEMENT_TIMEOUT\b/.test(upper)) hasStatementTimeout = true;
    if (!firstDdl && ddlRe.test(upper)) firstDdl = stmt;

    if (/^CREATE\s+(?:UNIQUE\s+)?INDEX\b/.test(upper)) {
      if (resolved === "postgres" && !/\bCONCURRENTLY\b/.test(upper)) {
        findings.push({
          line: stmt.line,
          ruleId: "SQL001",
          severity: "critical",
          title: "CREATE INDEX without CONCURRENTLY",
          lockImpact: "Acquires SHARE lock on the table, blocking all INSERT, UPDATE, and DELETE writes until index build finishes.",
          rewriteTip: "Use CREATE INDEX CONCURRENTLY (outside a transaction block) so writes continue uninterrupted.",
          snippet,
        });
      } else if (resolved === "mysql" && !upper.includes("ALGORITHM=INPLACE") && !upper.includes("LOCK=NONE")) {
        findings.push({
          line: stmt.line,
          ruleId: "SQL001",
          severity: "high",
          title: "MySQL CREATE INDEX without explicit online DDL clauses",
          lockImpact: "Without ALGORITHM=INPLACE, LOCK=NONE, MySQL may fall back to table copy or block writes.",
          rewriteTip: "Append ALGORITHM=INPLACE, LOCK=NONE to fail fast if online index creation is not supported.",
          snippet,
        });
      }
    }

    if (/^DROP\s+INDEX\b/.test(upper) && resolved === "postgres" && !/\bCONCURRENTLY\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL002",
        severity: "critical",
        title: "DROP INDEX without CONCURRENTLY",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock on the parent table, blocking all reads and writes.",
        rewriteTip: "Use DROP INDEX CONCURRENTLY IF EXISTS <index_name> outside a transaction block.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      /\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?!CONSTRAINT\b|PRIMARY\b|UNIQUE\b|FOREIGN\b|CHECK\b|INDEX\b|KEY\b)/.test(upper) &&
      /\bNOT\s+NULL\b/.test(upper) &&
      !/\bDEFAULT\b/.test(upper)
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL003",
        severity: "critical",
        title: "ADD COLUMN NOT NULL without DEFAULT",
        lockImpact: "Fails on non-empty tables or requires an ACCESS EXCLUSIVE lock to backfill before constraint enforcement.",
        rewriteTip: "Add as nullable first (or supply a constant DEFAULT in PG 11+), backfill in batches, then add CHECK (col IS NOT NULL) NOT VALID.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      /\bADD\s+(?:COLUMN\s+)?/.test(upper) &&
      /\bDEFAULT\s+(?:RANDOM|GEN_RANDOM_UUID|UUID_GENERATE_V4|CLOCK_TIMESTAMP|TIMEOFDAY|UUID)\s*\(/.test(upper)
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL019",
        severity: "high",
        title: "ADD COLUMN with volatile DEFAULT expression",
        lockImpact: "Volatile defaults trigger a full table rewrite under ACCESS EXCLUSIVE lock.",
        rewriteTip: "Add the column nullable without a volatile default, set DEFAULT later, and backfill in batches.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      (/\bALTER\s+(?:COLUMN\s+)?[A-Za-z0-9_"`]+\s+(?:SET\s+DATA\s+)?TYPE\b/.test(upper) ||
        /\b(?:MODIFY|CHANGE)\s+(?:COLUMN\s+)?/.test(upper))
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL004",
        severity: "critical",
        title: "ALTER COLUMN TYPE / MODIFY COLUMN causes full table rewrite",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock and rewrites the entire table and indexes.",
        rewriteTip: "Use expand-and-contract: add a new column, dual-write, backfill in batches, switch reads, then drop the old column later.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      /\b(?:TYPE|MODIFY\s+(?:COLUMN\s+)?[A-Za-z0-9_"`]+|CHANGE\s+(?:COLUMN\s+)?[A-Za-z0-9_"`]+\s+[A-Za-z0-9_"`]+)\s+(?:VAR)?CHAR(?:ACTER\s+VARYING)?\s*\(\s*\d+\s*\)/.test(upper)
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL017",
        severity: "high",
        title: "Bounded VARCHAR(n)/CHAR(n) column change risks rewrite or truncation",
        lockImpact: "Narrowing VARCHAR(n) scans/rewrites the table under an exclusive lock and fails on oversized values.",
        rewriteTip: "Use unconstrained TEXT with CHECK (char_length(col) <= N) NOT VALID, then VALIDATE CONSTRAINT online.",
        snippet,
      });
    }

    if (/^DROP\s+TABLE\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL005",
        severity: "critical",
        title: "DROP TABLE causes irreversible data loss",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock and immediately breaks running app instances referencing the table.",
        rewriteTip: "Stop reading/writing the table in app code first, archive data, wait a full release cycle, then drop it.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      /\bDROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?(?!CONSTRAINT\b|INDEX\b|KEY\b|FOREIGN\b|PRIMARY\b|CHECK\b)/.test(upper)
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL006",
        severity: "critical",
        title: "ALTER TABLE DROP COLUMN breaks running code and deletes data",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock; running app instances referencing the column will fail during rolling deploys.",
        rewriteTip: "Remove all app/ORM references and deploy first, then drop the column in a follow-up migration.",
        snippet,
      });
    }

    if (/^TRUNCATE\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL007",
        severity: "critical",
        title: "TRUNCATE causes immediate data loss and exclusive lock",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock and wipes all rows instantaneously.",
        rewriteTip: "Avoid TRUNCATE in production migrations; delete obsolete rows in bounded batches with WHERE clauses.",
        snippet,
      });
    }

    if (/^ALTER\s+TABLE\b/.test(upper) && /\bFOREIGN\s+KEY\b/.test(upper) && resolved === "postgres" && !/\bNOT\s+VALID\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL008",
        severity: "high",
        title: "ADD FOREIGN KEY without NOT VALID",
        lockImpact: "Acquires SHARE ROW EXCLUSIVE lock on both child and parent tables while scanning all rows.",
        rewriteTip: "Add with NOT VALID first, then run ALTER TABLE ... VALIDATE CONSTRAINT <name> in a separate statement.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      /\bADD\s+(?:CONSTRAINT\s+[A-Za-z0-9_"`]+\s+)?CHECK\s*\(/.test(upper) &&
      resolved === "postgres" &&
      !/\bNOT\s+VALID\b/.test(upper)
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL009",
        severity: "high",
        title: "ADD CHECK constraint without NOT VALID",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock while scanning the entire table.",
        rewriteTip: "Add with CHECK (...) NOT VALID, then run ALTER TABLE ... VALIDATE CONSTRAINT <name>.",
        snippet,
      });
    }

    if (
      /^ALTER\s+TABLE\b/.test(upper) &&
      /\bADD\s+(?:CONSTRAINT\s+[A-Za-z0-9_"`]+\s+)?UNIQUE\b/.test(upper) &&
      resolved === "postgres" &&
      !/\bUSING\s+INDEX\b/.test(upper)
    ) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL010",
        severity: "high",
        title: "ADD UNIQUE constraint without USING INDEX",
        lockImpact: "Builds the backing unique index inline under ACCESS EXCLUSIVE lock.",
        rewriteTip: "Create a UNIQUE INDEX CONCURRENTLY first, then attach via ADD CONSTRAINT ... UNIQUE USING INDEX <idx>.",
        snippet,
      });
    }

    if (/^RENAME\s+TABLE\b/.test(upper) || (/^ALTER\s+TABLE\b/.test(upper) && /\bRENAME\s+(?:COLUMN\s+|TO\s+)/.test(upper))) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL011",
        severity: "high",
        title: "RENAME TABLE / RENAME COLUMN breaks rolling deployments",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock and breaks in-flight queries from older app pods referencing the old name.",
        rewriteTip: "Use expand-and-contract: add a new column/table or compatibility VIEW, dual-write, cut over, then remove the old name.",
        snippet,
      });
    }

    if (/^LOCK\s+TABLES?\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL012",
        severity: "critical",
        title: "Explicit LOCK TABLE statement",
        lockImpact: "Blocks concurrent production traffic and can trigger connection pool exhaustion.",
        rewriteTip: "Remove explicit LOCK TABLE statements and use online DDL with strict lock_timeout guards.",
        snippet,
      });
    }

    if (/^(?:VACUUM\s+FULL|CLUSTER)\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL013",
        severity: "critical",
        title: "VACUUM FULL / CLUSTER blocks all table access",
        lockImpact: "Acquires ACCESS EXCLUSIVE lock for the entire table rewrite.",
        rewriteTip: "Use standard VACUUM or online repacking (e.g. pg_repack) outside migrations.",
        snippet,
      });
    }

    if (/^UPDATE\b/.test(upper) && !/\bWHERE\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL014",
        severity: "critical",
        title: "UPDATE statement without WHERE clause",
        lockImpact: "Locks and rewrites every row in the table in a single transaction.",
        rewriteTip: "Add a WHERE clause and backfill large tables in bounded primary-key batches.",
        snippet,
      });
    }

    if (/^DELETE\s+FROM\b/.test(upper) && !/\bWHERE\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL015",
        severity: "critical",
        title: "DELETE FROM statement without WHERE clause",
        lockImpact: "Deletes every row in one transaction, causing lock contention and bloat.",
        rewriteTip: "Add a WHERE filter and delete rows in small batched transactions.",
        snippet,
      });
    }

    if (/^ALTER\s+TABLE\b/.test(upper) && /\bSET\s+NOT\s+NULL\b/.test(upper)) {
      findings.push({
        line: stmt.line,
        ruleId: "SQL016",
        severity: "high",
        title: "ALTER COLUMN SET NOT NULL scans table under exclusive lock",
        lockImpact: "Scans all rows under ACCESS EXCLUSIVE lock unless backed by a validated CHECK (col IS NOT NULL) constraint.",
        rewriteTip: "Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT online, then SET NOT NULL.",
        snippet,
      });
    }
  }

  if (resolved === "postgres" && firstDdl && (!hasLockTimeout || !hasStatementTimeout)) {
    const missing = [];
    if (!hasLockTimeout) missing.push("lock_timeout");
    if (!hasStatementTimeout) missing.push("statement_timeout");
    findings.push({
      line: firstDdl.line,
      ruleId: "SQL018",
      severity: "warn",
      title: `Missing SET ${missing.join(" / ")} before DDL`,
      lockImpact: "Without lock_timeout, DDL waiting behind a long query queues up and blocks all subsequent table traffic.",
      rewriteTip: "Add SET lock_timeout = '2s'; and SET statement_timeout = '30s'; at the top of the migration.",
      snippet: makeSnippet(firstDdl.text),
    });
  }

  findings.sort((a, b) => a.line - b.line || (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0) || a.ruleId.localeCompare(b.ruleId));
  return findings;
}

function summarizeFindings(findings) {
  const counts = { critical: 0, high: 0, warn: 0, total: findings.length };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity] += 1;
  }
  return counts;
}

function formatSummaryMarkdown(fileName, findings) {
  const counts = summarizeFindings(findings);
  const status = counts.critical > 0 ? "CRITICAL RISK" : counts.high > 0 ? "HIGH RISK" : counts.warn > 0 ? "WARNINGS" : "SAFE";
  const lines = [
    `# SQL Migration Audit Summary — ${fileName}`,
    "",
    `**Status:** ${status} | **Critical:** ${counts.critical} | **High:** ${counts.high} | **Warn:** ${counts.warn}`,
    "",
  ];
  if (!findings.length) {
    lines.push("No zero-downtime or lock-risk hazards detected.");
    return lines.join("\n");
  }
  lines.push("| Line | Severity | Rule | Issue | Zero-Downtime Rewrite Tip |");
  lines.push("|---:|---|---|---|---|");
  for (const f of findings) {
    lines.push(`| ${f.line} | **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${f.title} | ${f.rewriteTip} |`);
  }
  return lines.join("\n");
}

module.exports = {
  stripCommentsAndSplit,
  detectDialect,
  auditSql,
  summarizeFindings,
  formatSummaryMarkdown,
};
