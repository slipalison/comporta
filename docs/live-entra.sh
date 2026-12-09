#!/usr/bin/env bash
# Test bed for the live Microsoft Entra ID tests (see docs/TESTING.md).
#
# There is no Azure tenant here: the tests start internal/entramock, a local
# stand-in for login.microsoftonline.com, and these real servers accept the
# token the mock issues as the password, over TLS with certificates signed by
# a throwaway CA the client trusts (SSL_CERT_FILE, sslrootcert).
#
#   docs/live-entra.sh up [postgres mysql mariadb redis sqlserver]
#       start the containers (all but sqlserver when none is named) and
#       write the variables the tests read to $DIR/env
#   docs/live-entra.sh env     print them:  set -a; . "$DIR/env"; set +a
#   docs/live-entra.sh down    remove the containers and $DIR
#
# DIR is $COMPORTA_LIVE_DIR, by default ~/.cache/comporta-live-entra. The
# ports are bound to 127.0.0.1 only. The tokens are random per `up`.
set -euo pipefail

DIR=${COMPORTA_LIVE_DIR:-$HOME/.cache/comporta-live-entra}
PG_PORT=15433 MYSQL_PORT=13306 MARIADB_PORT=13307 REDIS_PORT=16380 MSSQL_PORT=11433
# The service principal as each database knows it: PostgreSQL and MySQL
# name the role after its display name, Redis after its Object ID.
ROLE=comporta-sp
OBJECT_ID=7d3c6b1e-5f0a-4c8e-9b2d-1a2b3c4d5e6f
NAMES=(ct-entra-postgres ct-entra-mysql ct-entra-mariadb ct-entra-redis ct-entra-sqlserver)

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# jwt prints a token shaped like an Entra access token (header, claims,
# 256-byte RS256-sized signature): about 1,050 characters, as real ones
# are long. Nothing validates it; the databases take it as a password.
jwt() {
	local aud=$1 now h p s
	now=$(date +%s)
	h=$(printf '{"typ":"JWT","alg":"RS256","x5t":"entramock","kid":"entramock"}' | b64url)
	p=$(printf '{"aud":"%s","iss":"https://sts.windows.net/00000000-0000-0000-0000-000000000000/","iat":%d,"nbf":%d,"exp":%d,"appid":"11111111-2222-3333-4444-555555555555","appidacr":"1","idp":"https://sts.windows.net/00000000-0000-0000-0000-000000000000/","oid":"%s","sub":"%s","tid":"00000000-0000-0000-0000-000000000000","uti":"%s","ver":"1.0"}' \
		"$aud" "$now" "$now" $((now + 3600)) "$OBJECT_ID" "$OBJECT_ID" "$(openssl rand -hex 8)" | b64url)
	s=$(openssl rand 256 | b64url)
	printf '%s.%s.%s' "$h" "$p" "$s"
}

# MySQL keeps caching_sha2_password secrets up to 256 characters and PAM
# reads at most 511, so the MySQL family gets a shorter token (Azure takes
# the full one through its own server plugin).
short_token() { printf 'eyJ0eXAiOiJKV1QifQ.%s' "$(openssl rand 160 | b64url)"; }

wait_for() { # name, command...
	local name=$1
	shift
	for _ in $(seq 120); do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 2
	done
	echo "$name did not become ready" >&2
	docker logs --tail 30 "$name" >&2 || true
	return 1
}

certs() {
	mkdir -p "$DIR/tls"
	chmod 700 "$DIR"
	[[ -f "$DIR/tls/server.crt" ]] && return
	(
		cd "$DIR/tls"
		openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=comporta live test CA" \
			-keyout ca.key -out ca.crt 2>/dev/null
		openssl req -newkey rsa:2048 -nodes -subj "/CN=127.0.0.1" -keyout server.key -out server.csr 2>/dev/null
		printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' >ext.cnf
		openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 7 -extfile ext.cnf -out server.crt 2>/dev/null
		rm -f server.csr ext.cnf ca.srl ca.key
	)
}

secrets() {
	[[ -f "$DIR/secrets" ]] && return
	{
		echo "TOKEN1=$(jwt https://ossrdbms-aad.database.windows.net)"
		echo "TOKEN2=$(jwt https://redis.azure.com)"
		echo "REDIS_TOKEN1=$(jwt https://redis.azure.com)"
		echo "MYSQL_TOKEN=$(short_token)"
		echo "ADMIN_PASS=$(openssl rand -hex 16)"
	} >"$DIR/secrets"
	chmod 600 "$DIR/secrets"
}

up_postgres() {
	# hostssl ... password: like Azure, the server asks for the password in
	# clear text (the token itself) and only over TLS; without TLS, reject.
	cat >"$DIR/pg_hba.conf" <<-'EOF'
		local     all all              trust
		hostssl   all all 0.0.0.0/0    password
		hostssl   all all ::/0         password
		hostnossl all all 0.0.0.0/0    reject
		hostnossl all all ::/0         reject
	EOF
	docker run -d --name ct-entra-postgres -p "127.0.0.1:$PG_PORT:5432" \
		-e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=shop -v "$DIR:/live:ro" postgres:17-alpine sh -c '
			install -o postgres -m 600 /live/tls/server.key /etc/server.key &&
			install -o postgres -m 644 /live/tls/server.crt /etc/server.crt &&
			install -o postgres -m 644 /live/pg_hba.conf /etc/pg_hba.conf &&
			exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/etc/server.crt \
				-c ssl_key_file=/etc/server.key -c hba_file=/etc/pg_hba.conf' >/dev/null
	wait_for ct-entra-postgres docker exec ct-entra-postgres psql -U postgres -d shop -c 'SELECT 1'
	docker exec -i ct-entra-postgres psql -q -v ON_ERROR_STOP=1 -U postgres -d shop <<-EOF
		CREATE ROLE "$ROLE" LOGIN PASSWORD '$TOKEN1';
		CREATE TABLE orders (id int PRIMARY KEY, customer text, total numeric(10,2));
		INSERT INTO orders VALUES (1, 'ana', 10.5), (2, 'bia', 20);
		GRANT SELECT ON orders TO "$ROLE";
	EOF
}

mysql_data() { # container client
	local container=$1 client=$2
	docker exec -i "$container" sh -c "MYSQL_PWD=\"\$MYSQL_ROOT_PASSWORD\$MARIADB_ROOT_PASSWORD\" exec $client -uroot" <<-EOF
		CREATE TABLE shop.orders (id INT PRIMARY KEY, customer VARCHAR(50), total DECIMAL(10,2));
		INSERT INTO shop.orders VALUES (1, 'ana', 10.5), (2, 'bia', 20);
		GRANT SELECT ON shop.* TO '$ROLE'@'%';
	EOF
}

up_mysql() {
	printf '%s=%s\nMYSQL_DATABASE=shop\n' MYSQL_ROOT_PASSWORD "$ADMIN_PASS" >"$DIR/mysql.env"
	chmod 600 "$DIR/mysql.env"
	docker run -d --name ct-entra-mysql -p "127.0.0.1:$MYSQL_PORT:3306" --env-file "$DIR/mysql.env" \
		-v "$DIR:/live:ro" mysql:8.4 sh -c '
			install -o mysql -m 600 /live/tls/server.key /etc/server.key &&
			install -o mysql -m 644 /live/tls/server.crt /etc/server.crt &&
			exec docker-entrypoint.sh mysqld --ssl-cert=/etc/server.crt --ssl-key=/etc/server.key \
				--require-secure-transport=ON' >/dev/null
	wait_for ct-entra-mysql sh -c 'docker logs ct-entra-mysql 2>&1 | grep -q "port: 3306"'
	docker exec -i ct-entra-mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot' <<-EOF
		CREATE USER '$ROLE'@'%' IDENTIFIED WITH caching_sha2_password BY '$MYSQL_TOKEN' REQUIRE SSL;
	EOF
	mysql_data ct-entra-mysql mysql
}

up_mariadb() {
	# Azure MySQL validates the token in a server plugin that asks the client
	# for mysql_clear_password. Community MySQL has no such plugin; MariaDB's
	# PAM plugin with pam_use_cleartext_plugin asks for exactly that, and the
	# PAM stack below accepts the token for the role, so the driver's
	# cleartext path is the one exercised.
	cat >"$DIR/check-token" <<-'EOF'
		#!/bin/sh
		# pam_exec expose_authtok: the password arrives on stdin, NUL-terminated.
		tok=$(tr -d '\000')
		[ "$PAM_USER" = "comporta-sp" ] && [ "$tok" = "$(cat /etc/entra/token)" ]
	EOF
	printf 'auth required pam_exec.so expose_authtok quiet /etc/entra/check-token\naccount required pam_permit.so\n' >"$DIR/pam-mariadb"
	printf '%s' "$MYSQL_TOKEN" >"$DIR/mariadb-token"
	chmod 600 "$DIR/mariadb-token"
	printf '%s=%s\nMARIADB_DATABASE=shop\n' MARIADB_ROOT_PASSWORD "$ADMIN_PASS" >"$DIR/mariadb.env"
	chmod 600 "$DIR/mariadb.env"
	docker run -d --name ct-entra-mariadb -p "127.0.0.1:$MARIADB_PORT:3306" --env-file "$DIR/mariadb.env" \
		-v "$DIR:/live:ro" mariadb:11.4 sh -c '
			mkdir -p /etc/entra &&
			install -m 755 /live/check-token /etc/entra/check-token &&
			install -m 600 /live/mariadb-token /etc/entra/token &&
			install -m 644 /live/pam-mariadb /etc/pam.d/mariadb &&
			install -o mysql -m 600 /live/tls/server.key /etc/server.key &&
			install -o mysql -m 644 /live/tls/server.crt /etc/server.crt &&
			exec docker-entrypoint.sh mariadbd --ssl-cert=/etc/server.crt --ssl-key=/etc/server.key \
				--require-secure-transport=ON --plugin-load-add=auth_pam --pam-use-cleartext-plugin=ON' >/dev/null
	wait_for ct-entra-mariadb sh -c 'docker logs ct-entra-mariadb 2>&1 | grep -q "port: 3306"'
	docker exec -i ct-entra-mariadb sh -c 'MYSQL_PWD="$MARIADB_ROOT_PASSWORD" exec mariadb -uroot' <<-EOF
		CREATE USER '$ROLE'@'%' IDENTIFIED VIA pam USING 'mariadb' REQUIRE SSL;
	EOF
	mysql_data ct-entra-mariadb mariadb
}

up_redis() {
	# TLS only (port 0), like Azure. The service principal is an ACL user
	# named by its Object ID that accepts two tokens, so the rotation test
	# can drop the first; admin manages the ACL from the test.
	cat >"$DIR/redis.conf" <<-EOF
		port 0
		tls-port 6380
		tls-cert-file /etc/redis-tls/server.crt
		tls-key-file /etc/redis-tls/server.key
		tls-ca-cert-file /etc/redis-tls/ca.crt
		tls-auth-clients no
		user default off
		user admin on >$ADMIN_PASS ~* &* +@all
		user $OBJECT_ID on >$REDIS_TOKEN1 >$TOKEN2 ~* &* +@all -@dangerous
	EOF
	chmod 600 "$DIR/redis.conf"
	docker run -d --name ct-entra-redis -p "127.0.0.1:$REDIS_PORT:6380" -v "$DIR:/live:ro" redis:8-alpine sh -c '
		install -d -m 755 /etc/redis-tls &&
		install -o redis -m 600 /live/tls/server.key /etc/redis-tls/server.key &&
		install -o redis -m 644 /live/tls/server.crt /etc/redis-tls/server.crt &&
		install -o redis -m 644 /live/tls/ca.crt /etc/redis-tls/ca.crt &&
		install -o redis -m 600 /live/redis.conf /etc/redis.conf &&
		exec docker-entrypoint.sh redis-server /etc/redis.conf' >/dev/null
	# shellcheck disable=SC2016 # expanded inside the container
	local cli='REDISCLI_AUTH=$(sed -n "s/^user admin on >\([^ ]*\).*/\1/p" /etc/redis.conf) redis-cli --tls --cacert /etc/redis-tls/ca.crt -p 6380 --user admin --no-auth-warning'
	wait_for ct-entra-redis docker exec ct-entra-redis sh -c "$cli PING | grep -q PONG"
	docker exec ct-entra-redis sh -c "$cli MSET user:1 ana user:2 bia >/dev/null && $cli HSET session:42 user 1 >/dev/null"
}

up_sqlserver() {
	# The server presents the test CA's certificate (encrypt=true verifies
	# it). It cannot validate an Entra token without Azure Arc, so the test
	# only proves what Comporta sends.
	printf 'ACCEPT_EULA=Y\n%s=Aa1-%s\nMSSQL_MEMORY_LIMIT_MB=1536\n' MSSQL_SA_PASSWORD "$ADMIN_PASS" >"$DIR/mssql.env"
	chmod 600 "$DIR/mssql.env"
	printf '[network]\ntlscert = /etc/mssql-tls/server.crt\ntlskey = /etc/mssql-tls/server.key\ntlsprotocols = 1.2\nforceencryption = 0\n' >"$DIR/mssql.conf"
	docker run -d --name ct-entra-sqlserver -u 0 -p "127.0.0.1:$MSSQL_PORT:1433" --env-file "$DIR/mssql.env" \
		-v "$DIR:/live:ro" mcr.microsoft.com/mssql/server:2022-latest bash -c '
			install -d -m 755 /etc/mssql-tls /var/opt/mssql &&
			install -m 600 /live/tls/server.key /etc/mssql-tls/server.key &&
			install -m 644 /live/tls/server.crt /etc/mssql-tls/server.crt &&
			install -m 644 /live/mssql.conf /var/opt/mssql/mssql.conf &&
			exec /opt/mssql/bin/sqlservr' >/dev/null
	wait_for ct-entra-sqlserver sh -c 'docker logs ct-entra-sqlserver 2>&1 | grep -q "SQL Server is now ready for client connections"'
}

write_env() {
	{
		echo "# written by docs/live-entra.sh up; load with: set -a; . $DIR/env; set +a"
		echo "SSL_CERT_FILE=$DIR/tls/ca.crt"
		echo "COMPORTA_TEST_ENTRA_USER=$ROLE"
		echo "COMPORTA_TEST_ENTRA_OBJECT_ID=$OBJECT_ID"
		echo "COMPORTA_TEST_ENTRA_TOKEN1=$TOKEN1"
		echo "COMPORTA_TEST_ENTRA_REDIS_TOKEN1=$REDIS_TOKEN1"
		echo "COMPORTA_TEST_ENTRA_REDIS_TOKEN2=$TOKEN2"
		echo "COMPORTA_TEST_ENTRA_MYSQL_TOKEN=$MYSQL_TOKEN"
		running ct-entra-postgres && echo "COMPORTA_TEST_ENTRA_POSTGRES=postgres://127.0.0.1:$PG_PORT/shop?sslmode=verify-full&sslrootcert=$DIR/tls/ca.crt"
		running ct-entra-mysql && echo "COMPORTA_TEST_ENTRA_MYSQL=mysql://127.0.0.1:$MYSQL_PORT/shop?tls=true"
		running ct-entra-mariadb && echo "COMPORTA_TEST_ENTRA_MARIADB=mysql://127.0.0.1:$MARIADB_PORT/shop?tls=true"
		if running ct-entra-redis; then
			echo "COMPORTA_TEST_ENTRA_REDIS=rediss://127.0.0.1:$REDIS_PORT/0"
			echo "COMPORTA_TEST_ENTRA_REDIS_ADMIN=rediss://admin:$ADMIN_PASS@127.0.0.1:$REDIS_PORT/0"
		fi
		running ct-entra-sqlserver && echo "COMPORTA_TEST_ENTRA_SQLSERVER=sqlserver://127.0.0.1:$MSSQL_PORT?database=master"
		true
	} >"$DIR/env"
	chmod 600 "$DIR/env"
}

running() {
	local name=$1
	[[ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" == true ]]
}

case "${1:-}" in
up)
	shift
	[[ $# -eq 0 ]] && set -- postgres mysql mariadb redis
	certs
	secrets
	# shellcheck disable=SC1091
	. "$DIR/secrets"
	for db in "$@"; do
		running "ct-entra-$db" && continue
		docker rm -f -v "ct-entra-$db" >/dev/null 2>&1 || true
		"up_$db"
		echo "ct-entra-$db ready" >&2
	done
	write_env
	echo "variables in $DIR/env; load them with: set -a; . $DIR/env; set +a" >&2
	;;
env)
	cat "$DIR/env"
	;;
down)
	docker rm -f -v "${NAMES[@]}" >/dev/null 2>&1 || true
	rm -rf "$DIR"
	;;
*)
	sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
