#!/usr/bin/env bash
# Pruebas de integración contra una copia desechable (hu_rrhh_sgc_prueba) de la BD de desarrollo.
# Aplica las migraciones dos veces (idempotencia), conecta como el rol de la app y borra la copia al terminar.
set -euo pipefail
cd "$(dirname "$0")/.."
BD=hu_rrhh_sgc_prueba
C=sgch-db-dev
dev() { docker exec -i "$C" sh -c "$1"; }

set -a; . ../.env.dev; set +a
borrar() { dev "dropdb -U \"\$POSTGRES_USER\" --if-exists --force $BD"; }
borrar
trap borrar EXIT
dev "createdb -U \"\$POSTGRES_USER\" $BD && pg_dump -U \"\$POSTGRES_USER\" -Fc -d hu_rrhh_sgc | pg_restore -U \"\$POSTGRES_USER\" -d $BD --exit-on-error"
for vuelta in 1 2; do
  for m in migrations/2026-12-29_a_*.sql migrations/2026-12-29_b_*.sql; do
    dev "psql -U \"\$POSTGRES_USER\" -d $BD -X -q -v app_role=$EVAL_PGUSER" < "$m" >/dev/null
  done
done

EVAL_INTEGRACION=1 PGHOST=127.0.0.1 PGPORT="$DEV_DB_PORT" PGDATABASE="$BD" PGUSER="$EVAL_PGUSER" \
  PGPASSWORD="$EVAL_PGPASSWORD" JWT_SECRET="$EVAL_JWT_SECRET" TOTP_ENC_KEY="$EVAL_TOTP_ENC_KEY" \
  node --test tests/integracion.test.js
