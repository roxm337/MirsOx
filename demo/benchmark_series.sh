#!/bin/sh
# Measure only the 60-bin action chart on synthetic retained traffic.
set -eu
cd "$(dirname "$0")/.."
id=$(docker run --rm --network none --tmpfs /var/lib/postgresql/data \
    -e POSTGRES_HOST_AUTH_METHOD=trust -d postgres:17-alpine)
trap 'docker stop -t 2 "$id" >/dev/null' EXIT
attempt=0
until docker exec "$id" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; do
    attempt=$((attempt+1))
    [ "$attempt" -lt 30 ] || exit 1
    sleep 1
done
{
    cat agent/src/bin/bootstrap/schema.sql
    cat <<'SQL'
BEGIN;
INSERT INTO traffic(site,request_id,at,client,method,route,status,action,reason,ms,sent)
SELECT 'shop',i::text,date_trunc('milliseconds',now())-i*interval '1 millisecond',
       'test','GET','pages',200,'allowed','allow',1,42
FROM generate_series(0,249999) i;
ANALYZE traffic;
ANALYZE traffic_seconds;
SET LOCAL jit=off;
PREPARE raw(text,bigint) AS
SELECT floor(extract(epoch FROM (date_trunc('milliseconds',now())-at))*60/$2::bigint)::int,
       action,reason,count(*) FROM traffic
WHERE site=$1 AND at>date_trunc('milliseconds',now())-$2::bigint*interval '1 second'
  AND at<=date_trunc('milliseconds',now()) GROUP BY 1,2,3;
PREPARE rollup(text,bigint) AS
SQL
    cat agent/src/bin/control/series.sql
    echo ';'
    for plan in raw rollup rollup raw; do
        echo "SELECT '$plan'; EXPLAIN (ANALYZE,BUFFERS) EXECUTE $plan('shop',900);"
    done
    cat <<'SQL'
DELETE FROM traffic WHERE seq<=125000;
DO $$
BEGIN
    IF (SELECT sum(n) FROM traffic_seconds) IS DISTINCT FROM 125000
       OR (SELECT sum(bytes) FROM traffic_seconds) IS DISTINCT FROM 5250000 THEN
        RAISE EXCEPTION 'Incorrect counters after retention';
    END IF;
END $$;
ROLLBACK;
SQL
} | docker exec -i "$id" psql -v ON_ERROR_STOP=1 -U postgres -qAt
