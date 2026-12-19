# SQL Migration Lock-Risk Guard

**100% offline** SQL migration lock-risk & zero-downtime auditor for PostgreSQL, MySQL, and SQLite directly inside VS Code and Cursor. Zero runtime dependencies, zero telemetry, zero network calls.

## Features

- **Inline Diagnostics on `.sql` files**: Highlights production lock hazards and destructive operations as you edit:
  - **Errors (CRITICAL)**: `CREATE INDEX` / `DROP INDEX` without `CONCURRENTLY`, `ADD COLUMN ... NOT NULL` without `DEFAULT`, `ALTER COLUMN ... TYPE` / `MODIFY COLUMN`, `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, `LOCK TABLE`, `VACUUM FULL` / `CLUSTER`, `UPDATE` / `DELETE` without `WHERE`.
  - **Warnings (HIGH / WARN)**: `ADD FOREIGN KEY` or `CHECK` without `NOT VALID`, `ADD UNIQUE` without `USING INDEX`, `RENAME TABLE` / `RENAME COLUMN`, `SET NOT NULL`, `VARCHAR(n)` sizing changes, volatile `DEFAULT` expressions, and missing `SET lock_timeout` / `SET statement_timeout`.
- **Status Bar Safety Badge**: Instant glanceable status (`SQL Guard: Safe`, `N Critical`, `N High`, or `N Warn`).
- **Commands**:
  - `SQL Migration Guard: Show Audit Summary` — Opens a formatted Markdown summary report of all findings and zero-downtime rewrite tips.
  - `SQL Migration Guard: Open Browser Checker` — Opens the free client-side [SQL Migration Lock-Risk Checker](https://tlf2232003-lgtm.github.io/dev-finance-tools/sql-migration-checker.html).

## Companion Tools

- **Free Browser Checker:** [SQL Migration Lock-Risk Checker](https://tlf2232003-lgtm.github.io/dev-finance-tools/sql-migration-checker.html)
- **CLI Tool:** [sql-migration-guard on GitHub](https://github.com/tlf2232003-lgtm/sql-migration-guard)
- **Pro CI Gate Toolkit:** [SQL Zero-Downtime Migration & CI Gate Pro v1.0](https://soldevtools.sell.app/product/sql-migration-ci-pro-v10)

## License

MIT
