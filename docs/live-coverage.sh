#!/usr/bin/env bash
# Tests with coverage, as the Sonar job of CI runs them (ci.yml,
# sonar_comando_testes): `go test ./...` plus the live PostgreSQL tests of
# protected columns (internal/mcpsrv/mask_*live_test.go) and of the column
# list (internal/db/columns_live_test.go), against a throwaway PostgreSQL in
# Docker. The masking engine reads the result's origin from the server, so
# without one most of it would go unmeasured.
#
#   docs/live-coverage.sh        writes coverage.out
#
# Needs Docker and Go. The server listens on 127.0.0.1 only and takes no
# password (trust): only this machine reaches it, and it is removed on
# exit. COMPORTA_COVERAGE_PG_PORT changes its port (15499 by default).
set -euo pipefail

PORT=${COMPORTA_COVERAGE_PG_PORT:-15499}
NAME=comporta-coverage-pg-$$
IMAGE=postgres:17-alpine

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NAME" -p "127.0.0.1:$PORT:5432" \
	-e POSTGRES_HOST_AUTH_METHOD=trust "$IMAGE" >/dev/null

# Over TCP: while the image initializes, its temporary server listens on
# the socket only, and the real one starts after it.
ready=""
for _ in $(seq 1 60); do
	if docker exec "$NAME" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null; then
		ready=1
		break
	fi
	sleep 1
done
if [ -z "$ready" ]; then
	echo "PostgreSQL did not start in 60 s" >&2
	docker logs "$NAME" >&2
	exit 1
fi

# One database per package: go test runs packages in parallel.
docker exec "$NAME" psql -qU postgres -h 127.0.0.1 -c 'CREATE DATABASE shop'
export COMPORTA_TEST_MASK_POSTGRES="postgres://postgres@127.0.0.1:$PORT/postgres?sslmode=disable"
export COMPORTA_TEST_POSTGRES="postgres://postgres@127.0.0.1:$PORT/shop?sslmode=disable"

go test ./... -coverpkg=./... -coverprofile=coverage.out
