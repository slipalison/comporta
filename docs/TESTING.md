# Testing

`go test ./...` needs nothing installed: the SQL tests use SQLite files and the Redis tests use an in-memory server ([miniredis](https://github.com/alicebob/miniredis)).

The tests in `internal/mcpsrv/integration_test.go` talk to real Oracle, ClickHouse and Redis servers. Each one runs only when its connection string is set, so CI skips them. Here is how to run them on your machine with Docker.

## 1. Start the databases

```bash
docker run -d --name ct-redis -p 127.0.0.1:16379:6379 redis:8-alpine

docker run -d --name ct-clickhouse -p 127.0.0.1:19000:9000 \
  -e CLICKHOUSE_USER=app -e CLICKHOUSE_PASSWORD=pass -e CLICKHOUSE_DB=shop \
  clickhouse/clickhouse-server:25.8-alpine

# Oracle needs about 2 GB of memory and a minute or two to start.
docker run -d --name ct-oracle -p 127.0.0.1:11521:1521 \
  -e ORACLE_PASSWORD=adminpass -e APP_USER=app -e APP_USER_PASSWORD=apppass \
  gvenzl/oracle-free:23-slim-faststart
docker logs -f ct-oracle   # wait for "DATABASE IS READY TO USE!"
```

## 2. Load the test data

```bash
docker exec ct-redis redis-cli MSET user:1 ana user:2 bia
docker exec ct-redis redis-cli HSET session:42 user 1 ttl 30

docker exec ct-clickhouse clickhouse-client -u app --password pass -d shop --multiquery -q "
  CREATE TABLE orders (id UInt32, customer String, total Float64, tags Array(String), note Nullable(String))
    ENGINE = MergeTree ORDER BY id;
  INSERT INTO orders VALUES (1, 'ana', 10.5, ['vip'], NULL), (2, 'bia', 20, [], 'x');"

docker exec -i ct-oracle sqlplus -s app/apppass@localhost/FREEPDB1 <<'SQL'
CREATE TABLE orders (id NUMBER PRIMARY KEY, customer VARCHAR2(50), total NUMBER(10,2), created DATE DEFAULT SYSDATE);
INSERT INTO orders (id, customer, total) VALUES (1, 'ana', 10.5);
INSERT INTO orders (id, customer, total) VALUES (2, 'bia', 20);
COMMIT;
-- A function that writes, to prove a "read" cannot call it.
CREATE OR REPLACE FUNCTION sneaky RETURN NUMBER IS BEGIN DELETE FROM orders; RETURN 1; END;
/
SQL
```

## 3. Run the tests

```bash
COMPORTA_TEST_ORACLE='oracle://app:apppass@127.0.0.1:11521/FREEPDB1' \
COMPORTA_TEST_CLICKHOUSE='clickhouse://app:pass@127.0.0.1:19000/shop' \
COMPORTA_TEST_REDIS='redis://127.0.0.1:16379/0' \
go test ./internal/mcpsrv/ -run Live -v
```

What they check, besides the happy path:

- **Oracle:** `SELECT sneaky() FROM dual` fails inside the database (`ORA-14551`), so a function that writes cannot run from `sql_query`; `q'[...]'` quotes; `dry_run` rolls back.
- **ClickHouse:** a query that tries `SETTINGS readonly = 0` is refused by the server; `dry_run` is refused before reaching it; arrays and `Nullable` columns come back as JSON.
- **Redis:** a write sent to `redis_query` is denied; `describe_schema` samples keys with `SCAN`.

Remove the containers afterwards with `docker rm -f ct-redis ct-clickhouse ct-oracle`.

## Column masking, live

`internal/mcpsrv/mask_live_test.go` runs each engine's masking cases when
`COMPORTA_TEST_MASK_<DB>` holds a connection string (`POSTGRES`,
`SQLSERVER`, `MYSQL`, `MARIADB`, `CLICKHOUSE`, `ORACLE`; examples at the top
of the file). Each test creates and drops its own tables, views, routines
and synonyms, so point it at a scratch database, as a user that may create
them. It masks `users.cpf` and fails as soon as a stored value appears in
any response, besides checking which columns come back masked and which
commands are refused (`MASKED: ...`). Two databases at a time are enough;
SQL Server wants about 1.5 GB and Oracle about 2 GB.

```bash
COMPORTA_TEST_MASK_POSTGRES='postgres://postgres:pass@127.0.0.1:15434/postgres?sslmode=disable' \
go test ./internal/mcpsrv/ -run LiveMask -v
```

The QA matrix in `internal/mcpsrv/mask_qa_*_live_test.go` (SQL Server,
MySQL/MariaDB, ClickHouse) goes through the MCP tools and also searches every
response for reversible forms of the stored values (reversed, case, digits,
split, hex, base64). The SQL Server one expects the DSN to name a database
`qa`, with a second database `qa2` on the same server. Cases that document a
known gap are skipped; `COMPORTA_QA_RUN_GAPS=1` runs them, and
`COMPORTA_QA_VERBOSE=1` logs every response. The scanner-level counterpart,
without a database, is `internal/mask/qa_dialect_test.go`.

## Coverage, as CI measures it

The Sonar job of CI runs [`live-coverage.sh`](live-coverage.sh): `go test ./...` with
a throwaway PostgreSQL in Docker (127.0.0.1 only, removed on exit), so the
live PostgreSQL tests of protected columns count. The masking engine reads
each result column's origin from the server, and without one most of it
would go unmeasured. Run it the same way to get `coverage.out`:

```bash
docs/live-coverage.sh
go tool cover -func=coverage.out | tail -1
```

## Microsoft Entra ID, live

There is no Azure tenant in these tests. The Entra side is `internal/entramock`, a local TLS stand-in for the endpoints MSAL calls (`login.microsoftonline.com`): it checks the client credentials grant (tenant, client id, scope, secret or signed certificate assertion), answers with Entra's `AADSTS` errors, and issues whatever token the test chooses. Real servers in Docker accept that token as the password, over TLS with certificates signed by a throwaway CA that the client verifies.

[`live-entra.sh`](live-entra.sh) starts them and writes the variables the tests read:

```bash
docs/live-entra.sh up                 # PostgreSQL, MySQL, MariaDB, Redis (about 600 MB of memory)
docs/live-entra.sh up sqlserver       # optional: SQL Server needs about 2 GB
set -a; . ~/.cache/comporta-live-entra/env; set +a

go test ./internal/db/ . -run LiveEntra -v

docs/live-entra.sh down               # removes the containers and the directory
```

The env file holds `SSL_CERT_FILE` (the test CA: a Go process given it trusts that file instead of the system roots), random tokens, the role name and the Redis Object ID, and one `COMPORTA_TEST_ENTRA_<DB>` connection string per running server. Each test is skipped when its variable is not set. Ports are bound to `127.0.0.1`: PostgreSQL 15433, MySQL 13306, MariaDB 13307, Redis 16380, SQL Server 11433.

| Test | Server set-up | What it proves |
|---|---|---|
| `TestLiveEntraPostgres` | `postgres:17`, `ssl=on`; `pg_hba` asks for the password in clear text only over `hostssl` (as Azure does), plain TCP rejected; role `comporta-sp` whose password is a JWT-shaped token of about 1,050 characters | The Registry gets the token for `https://ossrdbms-aad.database.windows.net/.default`, signs in as the role with `sslmode=verify-full`, and queries; also with a certificate credential. A token the server does not know fails with PostgreSQL's own `password authentication failed`; an Entra refusal surfaces as one line, `Entra ID: could not get a token: AADSTS7000215: ...`; the mock refuses a scope without `/.default` (`AADSTS1002012`) or of another resource (`AADSTS500011`). |
| `TestLiveEntraMySQL` | `mysql:8.4`, `require_secure_transport`; `caching_sha2_password` user with the token as password | Sign-in with `tls=true` (certificate verified), the session is encrypted, queries work; a wrong token gets `Access denied`. |
| `TestLiveEntraMariaDBCleartext` | `mariadb:11.4` with the PAM plugin and `pam_use_cleartext_plugin`: the server asks the client for `mysql_clear_password`, and a PAM script accepts the token for the role | The cleartext path Azure Database for MySQL uses: Comporta answers the server's cleartext request over TLS. The same sign-in from a driver without `allowCleartextPasswords` fails with `ErrCleartextPassword`, so the server really asked for it. |
| `TestLiveEntraRedis` | `redis:8`, TLS only (`port 0`); ACL user named by an Object ID that accepts two tokens; `default` disabled | The pooled connection signs in with token 1 (`ACL WHOAMI` is the Object ID). Token 1 is then removed from the ACL; the mock's tokens live 20 s, so before expiry Comporta pushes token 2 and go-redis sends `AUTH` on the same connection: the server counts one `AUTH` more and no failed sign-in, the client id is unchanged and the connection keeps answering. A control step then pushes a token Redis does not know and the same counters show the refusal. A token not in the ACL fails the connection test with `WRONGPASS invalid username-password pair`. |
| `TestLiveEntraSQLServer` | `mssql/server:2022`, the test CA's certificate for TLS | Comporta asks Entra for `https://database.windows.net/.default`, connects with `encrypt=true` (certificate verified) and sends the token in the login; the server refuses it (error 18456: it cannot validate Entra tokens outside Azure) and the error is the server's, not a token failure. |
| `TestLiveEntraGateway` | the PostgreSQL, MySQL (MariaDB when set) and Redis servers above | A whole Comporta process (`run`, as `main` starts it) reaches the mock the way a private cloud is configured: `AZURE_AUTHORITY_HOST`, `SSL_CERT_FILE` and `COMPORTA_ENTRA_DISABLE_INSTANCE_DISCOVERY=true` (no request goes to instance discovery). Connections are created through the admin API (the secret never comes back), tested by id, and queried through `/mcp` with `sql_query` and `redis_query`; a write to Redis is still denied. With Entra refusing the secret, `POST /api/test` returns the one-line `AADSTS7000215` message. |

What these tests do **not** prove:

- **Azure validating a real token.** The databases compare the token with a stored password; Azure checks its signature, audience, issuer and expiry and maps it to the principal. That, and the real Entra endpoint (`login.microsoftonline.com`), can only be checked against a tenant; see [ENTRA.md](ENTRA.md).
- **SQL Server accepting the login.** Only Azure SQL (or a server enabled with Azure Arc) validates Entra tokens; here the login reaches the server and is refused.
- **Full-length tokens on MySQL.** MySQL keeps `caching_sha2_password` secrets up to 256 characters and PAM reads at most 511, so the MySQL family uses a 233-character token. PostgreSQL and Redis take a token of about 1 KB here (real ones are 1.5–2.5 KB); Azure Database for MySQL takes them through its own server plugin.
- **Azure dropping a Redis connection whose token expired.** Open-source Redis keeps a signed-in connection after its password is removed, so the re-auth is shown by the server's counters, not by a dropped connection. go-redis re-authenticates a connection when it is next used, so a connection idle past expiry would be dropped by Azure and replaced on the next command.
