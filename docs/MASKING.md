# Protected columns

Mark the columns that hold personal or secret data (a CPF, an e-mail, a card number) and the AI never receives their values. A value read straight from the column comes back as a **code**: the same value always gives the same code, so the AI can still count, group, compare and join on the column, but it cannot recover the value. Anything computed from protected data (an expression, a function, a whole row) comes back as the word `masked`.

```json
{
  "columns": [{"name": "id"}, {"name": "name"}, {"name": "cpf"}],
  "rows": [[1, "Ana", "masked:7f3a9c1b2d4e"], [2, "Bia", "masked:0c55e81aa9f3"]],
  "masked": ["cpf"]
}
```

Contents: [Setting it up](#setting-it-up) · [What the AI gets](#what-the-ai-gets) · [Two modes](#two-modes-depending-on-the-database) · [What is refused](#what-is-refused-on-a-connection-with-protected-columns) · [Limits](#limits) · [The real security boundary](#the-real-security-boundary) · [The code key](#the-code-key)

## Setting it up

1. Open the connection (**Edit**) and find **Protected data**.
2. **Choose columns…** opens a search over every table and view of the database. Columns whose names look sensitive (`cpf`, `email`, `phone`, `password`, `card_number`, `birth_date`…) are suggested first; **Select all suggested** takes them in one click.
3. If the database does not answer, or a column is not listed, type it as `table.column` or `schema.table.column`.
4. Save. The card shows **N protected**; the next AI call is already protected.

A protected column is matched by table and column name. Names are compared the way a lenient collation would: without case, accents or width (`CPF`, `çpf` and the full-width `ｃｐｆ` are all `cpf`). Without a schema (`users.cpf`) it matches the table in any schema; with a schema the database does not have (SQL Server calls it `dbo`, SQLite `main`), it also matches the table in any schema, so a wrong schema never switches the protection off. With a schema the database has, PostgreSQL tells the tables apart: with only `crm.contacts.tax_id` protected, `upper(tax_id)` over `public.contacts` comes back in clear. SQLite ignores schemas altogether.

Available for PostgreSQL, SQL Server / Azure SQL, SQLite, MySQL / MariaDB, Oracle and ClickHouse. MongoDB and Redis come in a later release.

## What the AI gets

- A value read straight from a protected column becomes `masked:` plus 12 hexadecimal characters (an HMAC-SHA256 of the value under a key only Comporta has). `NULL` stays `null`, so the AI can still tell an empty value from a filled one. The same holds through a view that passes the column on unchanged (`SELECT cpf AS doc`): it is still the stored value.
- Every other masked value is the word `masked`, `NULL` included: expressions (`upper(cpf)`, `SUBSTRING(cpf, 1, 3)`), functions that read the column, literals and set operations that land in a masked column, whole rows, generated columns and view columns computed from a protected one. A code of a computed value would let a query compare codes of its own guesses (a digit, a date) with codes of pieces of the stored value and rebuild it one character at a time.
- SQL Server reports some expressions that leave the value unchanged, such as `COALESCE(NULL, cpf)` or a cast to the same type, as the column itself; they come back with the column's code.
- `masked` in each result names the columns that came back masked, whether as codes or as `masked`.
- `list_connections` gives `masked_columns` (`schema.table.column`) and `mask_mode` for each connection, and `describe_schema` marks each column with `masked: true` or `false`, so the AI knows from the start and does not waste calls.
- The protection follows the value, not the column name: `SELECT cpf AS doc`, a CTE, a subquery and a view over the table come back as codes; `upper(cpf)`, `concat(name, cpf)` and a whole row as JSON (`row_to_json(u)`, `FOR JSON`) come back as `masked`.

## Two modes, depending on the database

| | PostgreSQL, SQL Server / Azure SQL, SQLite | MySQL / MariaDB, Oracle, ClickHouse |
|---|---|---|
| Mode | **origin** | **strict** |
| How | Before running a command, Comporta asks the database where each result column comes from, and follows views back to their tables. | The drivers do not say where a result column comes from (MySQL even reports the wrong origin when a subquery renames a column), so Comporta does not guess. |
| `SELECT *` | protected columns come back as codes | protected columns come back as codes; when another table of the command also has a column of that name (`SELECT * FROM orders, users`), both come back as `masked` |
| `SELECT name, cpf …` | runs; `cpf` comes back as a code | refused: the command names `cpf` |
| `SELECT cpf FROM orders` (a column with the same name in an unprotected table) | runs in clear | runs in clear |
| `WHERE cpf = ?` (finding the customer whose CPF the user gave) | allowed | refused |
| Expressions over a protected column | come back as `masked` | refused |
| Cost | one extra round trip to describe the command (under a millisecond on a local network) | none |

A protected name only counts in a command that reads its table (or a view, function or synonym over it): naming `cpf` in a query over `orders` is fine when only `users.cpf` is protected.

A refused command gets a message that starts with `MASKED:` and tells the AI how to rewrite it, for example: *users.cpf is masked, and MySQL does not report where result columns come from, so a command that names a masked column is refused… Remove cpf from the command; SELECT * still works and returns masked columns as masked:… codes.*

Connections without protected columns work exactly as before, with no extra cost.

## What is refused on a connection with protected columns

These would let the value escape where Comporta can no longer see it:

- **Copying a protected value**: a write or DDL that names a protected column, `INSERT … SELECT *` or `CREATE TABLE … AS SELECT *` from a table with protected columns, a write that stores a whole row or a value computed from protected data, and DDL that acts on such a table (`ALTER`, `RENAME`, `DROP`, `CREATE INDEX ON` it: renaming it would drop the protection). Creating a new table or view from its unprotected columns works (`CREATE TABLE t AS SELECT id, name FROM users`, `CREATE VIEW v AS SELECT id, name FROM users`, `SELECT id, name INTO #tmp FROM users`), and so do `SHOW CREATE TABLE` and `SHOW CREATE VIEW`.
- **Writing a value of the AI's choice into a protected column**: an `INSERT` into a protected table without a column list (its values would land in the protected column by position, and read back as a code of a stored value). Listing the columns works.
- **Writes that call a function returning protected data**, on every database (`INSERT … SELECT doc FROM f_users()`, `UPDATE … SET note = dbo.f_cpf(id)`): nothing shows what a function returns, and PostgreSQL may even replace the call of an `IMMUTABLE` function with its result before the plan is shown. Reads that call one come back as `masked`.
- **Names outside the connection's database**: SQL Server three- and four-part names (`otherdb.dbo.v`, linked servers) and Oracle database links (`users@link`). Views, functions and synonyms that read another database count as protected as a whole.
- **Changing the session**: `SET`, `RESET`, `USE`, `ALTER SESSION`, `SET ROLE`, PostgreSQL's `set_config()`, and the statements that change the settings new sessions start with (`ALTER DATABASE … SET`, `ALTER ROLE/USER … SET`, `ALTER SYSTEM`, SQL Server `ALTER DATABASE SCOPED CONFIGURATION`, MySQL `SET GLOBAL`/`SET PERSIST`, ClickHouse `ALTER USER … SETTINGS` and settings profiles). Pooled connections keep that state, and some of it changes how the server reads the next command (MySQL's `NO_BACKSLASH_ESCAPES` makes a backslash stop escaping a quote). For the same reason, before each command Comporta checks the server settings that change how commands are read (MySQL `sql_mode` without `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES`, PostgreSQL `standard_conforming_strings = on`, SQL Server `QUOTED_IDENTIFIER ON`, ClickHouse `dialect = 'clickhouse'`) and refuses to run when they differ.
- **Other sessions' commands**: views that show the text of commands other sessions ran, with the values they wrote: `pg_stat_activity`, `pg_stat_statements`; SQL Server `sys.dm_exec_sql_text`, input buffers, plans, Query Store text, extended events, traces, audit files and the transaction log; MySQL `performance_schema` statement tables, `threads`, the process list, `sys` statement views, the general and slow logs, binlog events, `SHOW ENGINE INNODB STATUS`; ClickHouse `system.query_log` and the other system logs, `system.processes`, `system.errors`, the query cache and mutations; Oracle `V$SQL*`, `V$SESSION`, `V$OPEN_CURSOR`, AWR SQL text and binds, LogMiner and audit trails.
- **Strict mode only**: `NATURAL JOIN` over a protected table (it joins on `cpf` without naming it), ClickHouse `* APPLY` and `* REPLACE`, and the hidden storage tables of materialized views (`.inner…`). `* EXCEPT (…)` works: the remaining columns keep their names, so protected ones still come back as codes.
- **Code the gateway cannot read**: procedures and dynamic SQL (`EXEC`, `CALL`, `PREPARE`, `sp_executesql`, `DO`, cursors), creating or changing functions, procedures, triggers and rules, and functions that run SQL given as text (`query_to_xml`, `dblink`, `DBMS_XMLGEN`, `XMLQUERY`, ClickHouse `remote()`, `url()`, `merge()`…).
- **Files and statistics**: `INTO OUTFILE`, `LOAD DATA`, `BULK INSERT`, `pg_read_file`, large objects, and catalog views that keep sample values (statistics, histograms).

When a command that touches protected data fails, the database's message is hidden (only its error code comes back), because messages such as *invalid input syntax for type integer: "123.456.789-00"* quote stored values. Only errors raised while the command is read, whose message cannot quote a stored value, keep it: syntax errors without detail, unknown or ambiguous columns, grouping errors, and (PostgreSQL) unknown tables and functions when the message points at the command's text. Everything else, including a value cast to a table or function name (`cpf::regclass`), comes back as the code alone.

## Limits

Know these before you rely on the feature:

- **Inference through filters.** In origin mode the AI may filter and sort on a protected column. The value never appears, but a determined client could guess it one question at a time (`WHERE cpf LIKE '1%'`, then `'12%'`…). Strict mode refuses those commands.
- **Names stay visible.** Table and column names are not hidden; only values are.
- **Copies made elsewhere.** Comporta follows views, generated (computed) columns and table inheritance, but not data copied by triggers, ETL jobs or reports into other tables. Mark those copies too.
- **Some commands are protected more than needed.** In a command that reads a protected table, a comment that mentions a protected column or a `*` inside parentheses can make it come back masked or refused when it would have been harmless; rewriting it without them fixes it. On SQL Server and SQLite, `count(*)` with a filter on a protected column comes back as `masked` (neither shows a plan to tell the count from the column); PostgreSQL returns it. `EXPLAIN` output comes back masked: plan text can carry values (filter constants, partition bounds, defaults).
- **Computed values cannot be joined.** Values computed from protected data all read `masked`, so they can no longer be compared or joined; codes are kept for values read straight from the column. Generated columns on SQLite and Oracle are masked whatever their expression, since it cannot be read there.
- **Database users with broad catalog rights.** Comporta reads view definitions to follow views. If the database user cannot read a view's definition (MySQL without `SHOW VIEW`, Oracle views longer than 4000 characters), that view is treated as protected as a whole.

## The real security boundary

Protected columns keep values out of the AI's answers. They are not a substitute for permissions in the database: a client that wants to extract a value, and has the time to try, should be stopped by the database itself. If that is your threat, give Comporta a database user that cannot read the column at all:

| Database | How |
|---|---|
| PostgreSQL | `GRANT SELECT (id, name, email) ON users TO comporta;` (column privileges), or a view without the column |
| SQL Server / Azure SQL | `DENY SELECT ON users(cpf) TO comporta;`, or [Dynamic Data Masking](https://learn.microsoft.com/sql/relational-databases/security/dynamic-data-masking) |
| MySQL / MariaDB | column privileges: `GRANT SELECT (id, name) ON shop.users TO 'comporta'@'%';` |
| Oracle | a view without the column, or Data Redaction (Advanced Security) |
| ClickHouse | `GRANT SELECT(id, name) ON shop.users TO comporta;` |

Both together are the best of each: the database guarantees, and Comporta keeps the AI informed of what it cannot see.

## The code key

Codes are computed with a key derived from Comporta's master key (`COMPORTA_SECRET_KEY`, or the generated `secret.key` in the data directory). There is nothing extra to keep. If the master key changes, every code changes: codes the AI saw earlier will no longer match.
