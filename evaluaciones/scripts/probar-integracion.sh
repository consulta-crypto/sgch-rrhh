#!/usr/bin/env bash
# Pruebas contra copias desechables (hu_rrhh_sgc_prueba) de la BD de desarrollo. Los permisos de la BD dev no cambian.
#   1) integracion.test.js: migraciones aplicadas dos veces (idempotencia) y escritura normal.
#   2) permisos.test.js: misma copia recreada, sin escritura del rol de la app en rrhh_maestro.
set -euo pipefail
cd "$(dirname "$0")/.."
BD=hu_rrhh_sgc_prueba
C=sgch-db-dev
dev() { docker exec -i "$C" sh -c "$1"; }
sql() { dev "psql -U \"\$POSTGRES_USER\" -d $BD -X -q -v ON_ERROR_STOP=1 -v app_role=$EVAL_PGUSER" >/dev/null; }

set -a; . ../.env.dev; set +a
borrar() { dev "dropdb -U \"\$POSTGRES_USER\" --if-exists --force $BD"; }
crear() {
  borrar
  dev "createdb -U \"\$POSTGRES_USER\" $BD && pg_dump -U \"\$POSTGRES_USER\" -Fc -d hu_rrhh_sgc | pg_restore -U \"\$POSTGRES_USER\" -d $BD --exit-on-error"
  for vuelta in 1 2; do
    for m in migrations/2026-12-29_a_*.sql migrations/2026-12-29_b_*.sql; do sql < "$m" 2>/dev/null; done
  done
}
probar() {
  PGHOST=127.0.0.1 PGPORT="$DEV_DB_PORT" PGDATABASE="$BD" PGUSER="$EVAL_PGUSER" \
    PGPASSWORD="$EVAL_PGPASSWORD" JWT_SECRET="$EVAL_JWT_SECRET" TOTP_ENC_KEY="$EVAL_TOTP_ENC_KEY" \
    node --test "$1"
}
trap borrar EXIT

crear
EVAL_INTEGRACION=1 probar tests/integracion.test.js

crear
sql <<SQL
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA rrhh_maestro FROM $EVAL_PGUSER;
INSERT INTO rrhh_maestro.control_cambios_dp (codigo_dp, actividad_id, codigo_actividad, descripcion_anterior, descripcion_propuesta, justificacion, estatus)
SELECT codigo_dp, id, codigo_actividad, descripcion, 'Propuesta de prueba', 'Prueba', 'PENDIENTE'
FROM evaluacion_desempeno.dp_actividades WHERE codigo_dp = 'DP-ENF-01' ORDER BY id LIMIT 1;
SQL
EVAL_PERMISOS=1 probar tests/permisos.test.js
