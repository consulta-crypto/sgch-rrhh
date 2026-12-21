#!/bin/bash
# Rol de mínimo privilegio para el portal (sgch-portal-dev / portal de producción): solo lectura de expedientes
# + UPDATE de ubicacion_expediente + INSERT en historial_cambios_empleado.
#
# - Idempotente.
# - Comprueba que existan las tablas y columnas necesarias ANTES de tocar nada y aborta listando lo que falta.
# - Aplica todos los cambios en UNA sola transacción: si algo falla, no queda nada a medias.
#
# Variables: PORTAL_ROLE_PASSWORD (obligatoria), POSTGRES_USER (obligatoria; en el contenedor oficial ya existe),
#            PORTAL_DB_NAME (opcional, por defecto hu_rrhh_sgc).
# En una BD ya inicializada (init-db no se reejecuta) aplicar manualmente; ver el plan de despliegue del lote.
set -euo pipefail

: "${PORTAL_ROLE_PASSWORD:?PORTAL_ROLE_PASSWORD requerida (ver docker-compose.dev.yml)}"
: "${POSTGRES_USER:?POSTGRES_USER requerida (superusuario de la BD)}"
DB="${PORTAL_DB_NAME:-hu_rrhh_sgc}"

# --- 1. Comprobación previa (solo lectura) ---------------------------------------------------------------
REQUERIDAS=(
  "rrhh_maestro.areas" "rrhh_maestro.personas" "rrhh_maestro.empleados" "rrhh_maestro.empleados_matriculas"
  "rrhh_maestro.descripciones_puesto" "rrhh_maestro.historial_cambios_empleado"
  "evaluacion_desempeno.evaluaciones_folios" "evaluacion_desempeno.evaluaciones_iniciales"
  "evaluacion_desempeno.planes_mejoramiento"
)
FALTAN=""
for t in "${REQUERIDAS[@]}"; do
  ok=$(psql -X -At --username "$POSTGRES_USER" --dbname "$DB" -c "SELECT to_regclass('$t') IS NOT NULL")
  [ "$ok" = "t" ] || FALTAN="$FALTAN $t"
done
for col in ubicacion_expediente actualizado_en; do
  ok=$(psql -X -At --username "$POSTGRES_USER" --dbname "$DB" -c \
    "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='rrhh_maestro' AND table_name='empleados' AND column_name='$col')")
  [ "$ok" = "t" ] || FALTAN="$FALTAN rrhh_maestro.empleados.$col"
done
if [ -n "$FALTAN" ]; then
  echo "ERROR: faltan objetos en la base '$DB'. No se aplicó ningún cambio:${FALTAN}" >&2
  exit 1
fi

# --- 2. Aplicación en una sola transacción -------------------------------------------------------------
psql -X -v ON_ERROR_STOP=1 --single-transaction -v pw="$PORTAL_ROLE_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$DB" -f - <<'EOSQL'
SELECT CASE WHEN EXISTS (SELECT FROM pg_roles WHERE rolname = 'usr_portal_rw')
            THEN format('ALTER ROLE usr_portal_rw WITH LOGIN PASSWORD %L', :'pw')
            ELSE format('CREATE ROLE usr_portal_rw WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'pw')
       END \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO usr_portal_rw', current_database()) \gexec

GRANT USAGE ON SCHEMA rrhh_maestro, evaluacion_desempeno TO usr_portal_rw;

GRANT SELECT ON rrhh_maestro.areas, rrhh_maestro.personas, rrhh_maestro.empleados,
               rrhh_maestro.empleados_matriculas, rrhh_maestro.descripciones_puesto,
               rrhh_maestro.historial_cambios_empleado TO usr_portal_rw;
GRANT UPDATE (ubicacion_expediente, actualizado_en) ON rrhh_maestro.empleados TO usr_portal_rw;
GRANT INSERT ON rrhh_maestro.historial_cambios_empleado TO usr_portal_rw;

GRANT SELECT ON evaluacion_desempeno.evaluaciones_folios,
               evaluacion_desempeno.evaluaciones_iniciales,
               evaluacion_desempeno.planes_mejoramiento TO usr_portal_rw;

DO $$
DECLARE seq text;
BEGIN
  seq := pg_get_serial_sequence('rrhh_maestro.historial_cambios_empleado', 'id');
  IF seq IS NOT NULL THEN EXECUTE format('GRANT USAGE ON SEQUENCE %s TO usr_portal_rw', seq); END IF;
  -- Esquemas opcionales: solo si existen (en dev aún no).
  IF to_regclass('capacitacion.registros_capacitacion') IS NOT NULL THEN
    GRANT USAGE ON SCHEMA capacitacion TO usr_portal_rw;
    GRANT SELECT ON capacitacion.registros_capacitacion TO usr_portal_rw;
  END IF;
  IF to_regclass('salud_seguridad.incapacidades_eventos') IS NOT NULL THEN
    GRANT USAGE ON SCHEMA salud_seguridad TO usr_portal_rw;
    GRANT SELECT ON salud_seguridad.incapacidades_eventos TO usr_portal_rw;
  END IF;
END
$$;
EOSQL

echo "OK: rol usr_portal_rw aplicado en '$DB'."
