#!/bin/sh
# Start a Postgres that accepts only TLS connections, for tests/pg_tls.rs.
# Prints the URL to use as TLS_DATABASE_URL.
#
#   crates/tamperlog/tests/tls-postgres.sh [port]    (default 55432)
#   docker rm -f tamperlog-tls-pg                    (to stop it)
set -eu
port="${1:-55432}"
docker rm -f tamperlog-tls-pg >/dev/null 2>&1 || true
docker pull -q postgres:17 >/dev/null
docker run -d --name tamperlog-tls-pg -e POSTGRES_PASSWORD=postgres -p "127.0.0.1:$port:5432" \
  --entrypoint sh postgres:17 -c '
set -e
dir=/var/lib/postgresql/tls
mkdir -p "$dir"
openssl req -new -x509 -days 2 -nodes -subj "/CN=localhost" \
  -keyout "$dir/server.key" -out "$dir/server.crt" 2>/dev/null
cat > "$dir/pg_hba.conf" <<HBA
local   all all              trust
hostssl all all 0.0.0.0/0    scram-sha-256
hostssl all all ::/0         scram-sha-256
HBA
chown -R postgres:postgres "$dir"
chmod 600 "$dir/server.key"
exec docker-entrypoint.sh postgres -c ssl=on \
  -c ssl_cert_file="$dir/server.crt" -c ssl_key_file="$dir/server.key" \
  -c hba_file="$dir/pg_hba.conf"
' >/dev/null
i=0
until docker exec tamperlog-tls-pg pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || { docker logs tamperlog-tls-pg; exit 1; }
  sleep 1
done
echo "postgres://postgres:postgres@127.0.0.1:$port/postgres?sslmode=require"
