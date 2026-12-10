# Protected columns

Mark the columns that hold personal or secret data (a CPF, an e-mail, a card number) and the AI never receives their values. In every result it gets a **code** instead: the same value always gives the same code, so the AI can still count, group, compare and join on the column, but it cannot recover the value.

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

A protected column is matched by table and column name, case-insensitively. Without a schema (`users.cpf`) it matches the table in any schema.

Available for PostgreSQL, SQL Server / Azure SQL, SQLite, MySQL / MariaDB, Oracle and ClickHouse. MongoDB and Redis come in a later release.

## What the AI gets

- A protected value becomes `masked:` plus 12 hexadecimal characters (an HMAC-SHA256 of the value under a key only Comporta has). `NULL` stays `null`, so the AI can still tell an empty value from a filled one.
- `masked` in each result names the columns that came back as codes.
- `list_connections` gives `masked_columns` (`schema.table.column`) and `mask_mode` for each connection, and `describe_schema` marks each column with `masked: true` or `false`, so the AI knows from the start and does not waste calls.
- The protection follows the value, not the column name: `SELECT cpf AS doc`, `upper(cpf)`, `concat(name, cpf)`, a CTE, a subquery, a view over the table and a whole row as JSON (`row_to_json(u)`, `FOR JSON`) all come back as codes.

## Two modes, depending on the database

| | PostgreSQL, SQL Server / Azure SQL, SQLite | MySQL / MariaDB, Oracle, ClickHouse |
|---|---|---|
| Mode | **origin** | **strict** |
| How | Before running a command, Comporta asks the database where each result column comes from, and follows views back to their tables. | The drivers do not say where a result column comes from (MySQL even reports the wrong origin when a subquery renames a column), so Comporta does not guess. |
| `SELECT *` | protected columns come back as codes | protected columns come back as codes |
| `SELECT name, cpf …` | runs; `cpf` comes back as a code | refused: the command names `cpf` |
| `WHERE cpf = ?` (finding the customer whose CPF the user gave) | allowed | refused |
| Expressions over a protected column | come back as codes | refused |
| Cost | one extra round trip to describe the command (under a millisecond on a local network) | none |

A refused command gets a message that starts with `MASKED:` and tells the AI how to rewrite it, for example: *users.cpf is masked, and MySQL does not report where result columns come from, so a command that names a masked column is refused… Remove cpf from the command; SELECT * still works and returns masked columns as masked:… codes.*

Connections without protected columns work exactly as before, with no extra cost.

## What is refused on a connection with protected columns

These would let the value escape where Comporta can no longer see it:

- **Copying a protected value**: a write or DDL that names a protected column, `INSERT … SELECT *` or `CREATE TABLE … AS SELECT *` from a table with protected columns, a write that stores a whole row or a value computed from protected data, and DDL on such a table (renaming it would drop the protection).
- **Code the gateway cannot read**: procedures and dynamic SQL (`EXEC`, `CALL`, `PREPARE`, `sp_executesql`, `DO`, cursors), creating or changing functions, procedures, triggers and rules, and functions that run SQL given as text (`query_to_xml`, `dblink`, `DBMS_XMLGEN`, `XMLQUERY`, ClickHouse `remote()`, `url()`, `merge()`…).
- **Files and statistics**: `INTO OUTFILE`, `LOAD DATA`, `BULK INSERT`, `pg_read_file`, large objects, and catalog views that keep sample values (statistics, histograms).

When a command that touches protected data fails, the database's message is hidden (only its error code comes back), because messages such as *invalid input syntax for type integer: "123.456.789-00"* quote stored values. Syntax errors and unknown names keep their message, so the AI can still fix its query.

## Limits

Know these before you rely on the feature:

- **Inference through filters.** In origin mode the AI may filter and sort on a protected column. The value never appears, but a determined client could guess it one question at a time (`WHERE cpf LIKE '1%'`, then `'12%'`…). Strict mode refuses those commands.
- **Names stay visible.** Table and column names are not hidden; only values are.
- **Copies made elsewhere.** Comporta follows views and table inheritance, but not data copied by triggers, ETL jobs or reports into other tables. Mark those copies too.
- **Some commands are protected more than needed.** A comment that mentions a protected column, a `*` inside parentheses, or `count(*)` with a filter on a protected column can make a command come back masked or refused when it would have been harmless. Rewriting it without the mention fixes it.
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
