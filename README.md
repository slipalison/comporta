# Comporta

**English** · [Português](README.pt-BR.md)

**One MCP server for all your databases, where you decide what the AI may do in each one.**

Comporta (Portuguese for *sluice gate*) sits between your AI assistants (Claude Code, GitHub Copilot, Gemini…) and your databases: PostgreSQL, SQL Server, MySQL/MariaDB, Oracle, SQLite, ClickHouse, MongoDB and Redis. Reads always flow through; writes only flow where you open the gate.

## Quick start with Docker

You need Docker. Three steps, about two minutes.

**1. Create the settings file.** It holds the admin password and one token for your AI client:

```bash
cat > comporta.env <<EOF
COMPORTA_ADMIN_PASSWORD=$(openssl rand -hex 12)
COMPORTA_MCP_TOKENS=claude-code:$(openssl rand -hex 24)
EOF
cat comporta.env   # keep these two values: the password opens the admin UI, the token connects the AI
```

**2. Start Comporta:**

```bash
docker run -d --name comporta --restart unless-stopped \
  --env-file comporta.env \
  -p 127.0.0.1:7843:8080 \
  -v comporta-data:/data \
  slipalison/comporta:latest
```

The `-v comporta-data:/data` line is optional, and recommended: it keeps your connections and audit log when you update the image. See [Keeping your data](#keeping-your-data).

**3. Open <http://127.0.0.1:7843>**, sign in as `admin` with the password from step 1, and add your first connection. Then connect your AI client:

```bash
claude mcp add --transport http --scope user comporta http://127.0.0.1:7843/mcp \
  --header "Authorization: Bearer <the token after claude-code: in comporta.env>"
```

That's it. Ask your assistant something like *"list the tables in my database"*, then look at the **Audit log** tab.

> **Database on the same machine?** Inside Docker, `localhost` is the container itself. Use `host.docker.internal` in the connection string and add `--add-host host.docker.internal:host-gateway` to `docker run`.

The same image is also on GitHub: `ghcr.io/slipalison/comporta`. Every version is published to both registries with the same digest. Pin a version (`slipalison/comporta:0.1.0`) instead of `latest` in production.

### Keeping your data

Comporta stores its connections, encrypted connection strings and audit log in one SQLite file under `/data`. A volume is **optional**:

| How you run it | Restart (`docker restart`) | New image (remove and run again) |
|---|---|---|
| no volume | data kept | **data lost** |
| named volume: `-v comporta-data:/data` | data kept | data kept |
| host folder: `-v /srv/comporta:/data` | data kept | data kept |

Without a volume, Comporta works normally and says so: a warning in the log and a notice at the top of the admin UI.

**Updating the image** with a volume is just removing the old container and starting the new image with the same `-v`. On start, Comporta checks the version of the database file and, if the new image needs a newer layout, it first saves a copy next to it (`comporta.db.v<old version>.bak`) and then migrates it. The log shows it:

```
"msg":"database schema migrated","from":0,"to":2,"backup":"/data/comporta.db.v0.bak"
```

**Going back** to an older image after a migration is refused: the older image would not know the new layout. Start the newer image again, or restore the `.bak` file in place of `comporta.db`.

**A host folder** must be writable by the container's user (`65532`). If it is not, Comporta stops with the fix in the log:

```bash
sudo mkdir -p /srv/comporta && sudo chown -R 65532:65532 /srv/comporta
```

Named volumes need nothing: Docker gives them the right owner.

### With Docker Compose

The repository ships a `docker-compose.yml` that runs the container with a read-only filesystem, no Linux capabilities and the port bound to `127.0.0.1`:

```bash
git clone https://github.com/slipalison/comporta.git && cd comporta
cp .env.example .env        # set COMPORTA_ADMIN_PASSWORD and COMPORTA_MCP_TOKENS
docker compose up -d
```

## What you get

- **Per-connection permissions.** Turn `INSERT`, `UPDATE`, `DELETE` and `DDL/Admin` on or off for each database; changes apply to the next AI call. `SELECT` is always allowed.
- **An audit log of every call.** Which client, which connection, the command, its parameters, the result, rows and duration. Filter, open the details, export to CSV.
- **Many databases at once**, each with its own connection pool.
- **Protected columns.** Mark columns such as a CPF, an e-mail or a card number, and the AI only gets a code in their place (`masked:7f3a9c1b2d4e`), even when its query renames them. See [Protected columns](#protected-columns).
- **Microsoft Entra ID sign-in** for Azure SQL, PostgreSQL, MySQL and Redis, with a service principal instead of a password. See [Microsoft Entra ID](#microsoft-entra-id).
- **A small, locked-down image.** About 13 MB compressed: a static Go binary on distroless, no shell.
- **An admin UI in English and Portuguese**, accessible (WCAG 2.2 AA) and usable on a phone.

![Connections: each database with its risk level and the AI's permissions](docs/img/connections.png)

| Audit log | New connection, dark theme | Phone |
|---|---|---|
| ![Audit log with filters and the details of one call](docs/img/audit.png) | ![New connection form in the dark theme](docs/img/new-connection-dark.png) | ![Connections on a phone](docs/img/mobile.png) |

## Supported databases

| Database | Connection string | Also works with | Notes |
|---|---|---|---|
| PostgreSQL | `postgres://user:pass@host:5432/db?sslmode=require` | CockroachDB, YugabyteDB, TimescaleDB, Supabase, Neon, Aurora PostgreSQL, AlloyDB | reads in a `READ ONLY` transaction; Entra ID sign-in (Azure) |
| SQL Server | `sqlserver://user:pass@host:1433?database=db` | Azure SQL | reads in a transaction that is always rolled back; Entra ID sign-in |
| MySQL / MariaDB | `mysql://user:pass@host:3306/db` | TiDB, PlanetScale, Aurora MySQL | reads in a `READ ONLY` transaction; Entra ID sign-in (Azure) |
| Oracle Database | `oracle://user:pass@host:1521/service_name` | Oracle Autonomous Database | reads in a `SET TRANSACTION READ ONLY` transaction; tested with Oracle 23ai Free |
| SQLite | `/data/files/app.db` | | the file must be inside the container (mount it) |
| ClickHouse | `clickhouse://user:pass@host:9000/db` | ClickHouse Cloud | no transactions: reads run with `readonly=1`, and `dry_run` is not available |
| MongoDB | `mongodb://user:pass@host:27017/db?authSource=admin` | MongoDB Atlas | structured operations, Extended JSON |
| Redis / Valkey | `redis://user:pass@host:6379/0` (`rediss://` for TLS) | Valkey, KeyDB, Dragonfly, ElastiCache, Upstash | one command per call; see below; Entra ID sign-in (Azure) |

Every driver is pure Go, which keeps the image small and free of native libraries. That is also why some databases are not here yet: Snowflake and BigQuery would bring SDKs larger than the rest of the image, and IBM Db2 and DuckDB need C libraries. [Open an issue](https://github.com/slipalison/comporta/issues) if you need one of them.

### Microsoft Entra ID

PostgreSQL, SQL Server, MySQL and Redis on Azure can sign in with a **Microsoft Entra ID service principal** (an app registration with a client secret or a certificate) instead of a password. Choose *Microsoft Entra ID (service principal)* in the connection form and type the tenant ID, the client ID and the secret. Comporta gets short-lived tokens, renews them, and requires TLS with the server's certificate verified. The secret is encrypted like the connection strings and is never shown again. Setup for each database, troubleshooting and sovereign clouds: [docs/ENTRA.md](docs/ENTRA.md).

## Connecting AI clients

Comporta speaks MCP over Streamable HTTP at `http://127.0.0.1:7843/mcp`. Every request carries `Authorization: Bearer <token>`.

Each client should have its own token. Give each one a label in `COMPORTA_MCP_TOKENS`, separated by commas:

```
COMPORTA_MCP_TOKENS=claude-code:<token-1>,copilot:<token-2>
```

The label shows up in the audit log, so you know which assistant ran each command. The **Connect clients** tab in the UI has ready-to-copy snippets for Claude Code, VS Code / GitHub Copilot (`mcp.json`), Copilot CLI, Gemini CLI and other clients (`mcpServers`).

## Configuration

All settings are environment variables.

| Variable | Default | What it does |
|---|---|---|
| `COMPORTA_ADMIN_PASSWORD` | — (required) | Password of the admin UI (HTTP basic auth). Ten wrong passwords in 5 minutes block that address for 5 minutes. |
| `COMPORTA_ADMIN_USER` | `admin` | User name of the admin UI. |
| `COMPORTA_MCP_TOKENS` | — (required) | `label:token,...`; each token at least 16 characters. `COMPORTA_MCP_TOKEN` works for a single token. |
| `COMPORTA_SECRET_KEY` | random key in `/data/secret.key` | Passphrase that encrypts the stored connection strings (AES-256-GCM, key derived with Argon2id). Changing it later makes the stored connection strings unreadable, and the server refuses to start. |
| `COMPORTA_LOG_RETENTION_DAYS` | `30` | Audit records older than this are deleted every hour. |
| `COMPORTA_MAX_ROWS_CAP` | `1000` | Maximum rows any query may return; each connection sets its own limit below this. |
| `COMPORTA_ENTRA_DISABLE_INSTANCE_DISCOVERY` | unset | `true` skips the Entra ID metadata lookup for private clouds. Sovereign clouds use `AZURE_AUTHORITY_HOST`; see [docs/ENTRA.md](docs/ENTRA.md). |
| `COMPORTA_PORT` | `7843` | Host port, always on `127.0.0.1` (Docker Compose only). |

Keep `comporta.env` (or `.env`) out of the folders your AI agents can read: anyone with the admin password can change the permissions.

### Upgrading from db-mcp

Comporta was called db-mcp before. An existing volume keeps working: `DBMCP_*` variables are still read (the log asks you to rename them), and `dbmcp.db` is still used. On the first start, stored connection strings are re-encrypted in the new format.

Only if db-mcp ran **with** `DBMCP_SECRET_KEY`, start Comporta once with the old key in `COMPORTA_LEGACY_KEY`:

```bash
printf %s "$DBMCP_SECRET_KEY" | sha256sum | cut -c1-64   # this is COMPORTA_LEGACY_KEY
```

After that first start you can remove it. Without it, the server does not start and the log says why.

## What the AI sees

Tools are built from the **active** connections. Each tool's `connection` parameter lists only the connections that tool can use, with their type, SQL dialect, parameter style, description and permissions.

| Tool | Available when |
|---|---|
| `list_connections` | always: name, type, dialect, permissions and which tools to use |
| `describe_schema` | there is any connection: tables and columns (SQL), or collections, sampled fields and indexes (MongoDB) |
| `sql_query` | there is a SQL connection: one `SELECT`/`WITH`/`SHOW`/`EXPLAIN`, in a transaction that is always rolled back |
| `sql_execute` | some SQL connection allows writes; supports `dry_run` |
| `mongo_find`, `mongo_aggregate`, `mongo_count` | there is a MongoDB connection |
| `mongo_insert`, `mongo_update`, `mongo_delete` | a MongoDB connection allows that operation |
| `redis_query` | there is a Redis connection: one read command (`GET`, `HGETALL`, `LRANGE`, `SCAN`…) |
| `redis_execute` | some Redis connection allows writes |

**Write a good description for each connection.** It is how the AI picks the right database.

Clients that cache the tool list may need to reconnect after you change a connection. Permissions, however, are checked on every call.

## How permissions are enforced

For SQL databases, three layers, from the gateway down to the database:

1. **A SQL classifier per dialect** (`internal/guard`). It reads comments, strings, Postgres `$$` quotes, T-SQL `[ ]` and MySQL backticks the way each database does. Oracle's `q'[...]'` quotes and ClickHouse's `#` comments and backslash escapes are read the same way. It finds writes hidden in CTEs, `SELECT INTO`, `MERGE`, `EXEC`, `COPY`, `SET`, `OPENQUERY` and similar. One statement per call; anything it cannot prove is a read counts as DDL/Admin. In SQLite, `ATTACH` and `DETACH` are always refused, because they would open other files, including Comporta's own database.
2. **Read-only transactions.** Reads run in `READ ONLY` transactions (PostgreSQL, MySQL, Oracle), in a transaction that is always rolled back (SQL Server, SQLite), or with the server setting `readonly=1` (ClickHouse), so a function that writes inside a `SELECT` is stopped by the database itself.
3. **The database user.** The database server is still the last line of defense: use a user with only the grants it needs.

**Redis** commands are classified by name: `SADD`, `LPUSH` or `ZADD` need insert; `INCR`, `EXPIRE` or `RENAME` need update; `SET`, `HSET` or `MSET` need insert and update (they create or overwrite); `DEL`, `HDEL` or `LPOP` need delete; `FLUSHDB`, `CONFIG`, `EVAL` and any unknown command need DDL/Admin. A few are never available, because they block the server or change a shared connection: `KEYS` (use `SCAN`), `SELECT` (put the database number in the connection string), `MULTI`/`EXEC`, `SUBSCRIBE`, `MONITOR` and blocking commands such as `BLPOP`.

MongoDB operations are structured: `$merge` needs insert and update, `$out` needs insert, delete and DDL, and an update or delete with an empty filter needs `all_documents=true`.

**DDL/Admin is full power** (`DROP`, `EXEC`, `GRANT`, `SET ROLE`…). The UI asks for confirmation before turning on `DELETE` or `DDL`. Leave them off unless you need them.

**The admin UI** decides what the AI may do, so it sits behind a password, listens only on `127.0.0.1`, blocks cross-site requests (CSRF) and runs under a Content Security Policy without `unsafe-inline`.

## Protected columns

In the connection form, **Protected data** lets you choose columns whose values the AI must never see. Each value reaches the AI as a stable code (`masked:` plus 12 hex characters, an HMAC under a key only Comporta has): the same value always gives the same code, so the AI can still count, group and join on it. `NULL` stays `null`.

- **PostgreSQL, SQL Server and SQLite** report where each result column comes from, so the protection follows the value through aliases, expressions, CTEs, subqueries, views and whole rows as JSON, and the AI may filter on the column (`WHERE cpf = ?`).
- **MySQL/MariaDB, Oracle and ClickHouse** do not, so `SELECT *` comes back masked and a command that names a protected column is refused with a `MASKED:` message that explains how to rewrite it.
- Commands that could copy a protected value somewhere unprotected (writes, DDL, dynamic SQL, procedures, files) are refused, and database error messages that could quote a value are hidden.

It keeps values out of the AI's answers; it does not replace the database's own permissions. Details, limits and the database settings that complete it: [docs/MASKING.md](docs/MASKING.md). MongoDB and Redis come in a later release.

## The admin UI

- **Languages:** English and Portuguese. Comporta follows your browser's language, and you can switch with the selector at the top; the choice is remembered.
- **Safe by design:** confirmation before allowing destructive writes or deleting a connection, **Undo** after every permission change, and a warning before discarding an edited form.
- **Fast to use:** press `n` for a new connection and `/` to search. With two or more connections, filter them by name, description, database, host, database type, access (read-only, read and write, full) and whether the AI sees them. Filters live in the address (`#/connections?type=postgres`, `#/audit?status=denied`), so the back button and bookmarks work.
- **Accessible:** checked with axe-core (WCAG 2.2 AA, no violations at 320, 390 and 1440 px, light and dark themes), with keyboard navigation and screen-reader labels. Color contrast is verified by a test (`internal/web/contrast_test.go`).

It was designed with the [UX Laws kit](https://github.com/slipalison/leis-de-ux). The main decisions:

| Law | Where |
|---|---|
| Common region | each connection is a card, with identity, permissions and actions in separate bands |
| Similarity | every permission is the same toggle; "allowed" is a ✓ icon plus color, never color alone; `DELETE` and `DDL` turn red |
| Von Restorff | one primary action per screen ("New connection"); the connection's risk level stands out |
| Fitts | 40 px targets (44 px on touch screens); "Delete" kept away from "Test" and "Edit" |
| Postel | "Payments Prod" is accepted and shown as `payments_prod`; every error appears next to the field that caused it |
| Tesler | the system carries what it knows: a connection-string example for the chosen type, dates sent as absolute instants, 24-hour activity on each connection |

### Adding a language

All texts live in [`internal/web/static/i18n.js`](internal/web/static/i18n.js). Copy the `en` dictionary, translate it, and add the language to `DICTIONARIES` and `LANGUAGES`. A test (`internal/web/i18n_test.go`) fails if a key is missing in any language.

## Development

```bash
go test -race ./...
golangci-lint run ./...          # .golangci.yml: gosec, errorlint, noctx, revive…
go build -o comporta . && COMPORTA_ADMIN_PASSWORD=x COMPORTA_MCP_TOKEN=0123456789abcdef ./comporta
```

| Package | What it does |
|---|---|
| `internal/guard` | SQL classifier |
| `internal/db` | connection pools, SQL and MongoDB execution, schema |
| `internal/mcpsrv` | MCP tools |
| `internal/store` | SQLite store, encryption, audit log |
| `internal/web` | admin API and the embedded UI (no frontend build step) |

**Integration tests** run against real Oracle, ClickHouse and Redis servers in Docker; [docs/TESTING.md](docs/TESTING.md) shows how. Without them, the tests use SQLite and an in-memory Redis.

**Why Go:** every driver is pure Go (no CGO), so the result is one static binary with the UI embedded, and an image of about 13 MB. The same in Node or Python would be 180 to 400 MB, and SQL Server would need native ODBC libraries.

**CI** runs the shared pipeline from [`slipalison/github-workflows`](https://github.com/slipalison/github-workflows): lint, tests with a coverage floor, the image scanned by Trivy before it is published, Gitleaks, TruffleHog, Semgrep, SBOM, CodeQL, a SonarQube Cloud quality gate, and versions computed from [Conventional Commits](https://www.conventionalcommits.org/).

## License

[MIT](LICENSE)
