#!/bin/bash
# Rol de mínimo privilegio para el portal (sgch-portal-dev): solo lectura de expedientes
# + UPDATE de ubicacion_expediente + INSERT en historial_cambios_empleado.
# Idempotente. Requiere PORTAL_ROLE_PASSWORD en el entorno del contenedor de BD.
# En una BD ya inicializada (init-db no se reejecuta) aplicar manualmente: ver reporte del lote.
set -e

: "${PORTAL_ROLE_PASSWORD:?PORTAL_ROLE_PASSWORD requerida (ver docker-compose.dev.yml)}"

psql -v ON_ERROR_STOP=1 -v pw="$PORTAL_ROLE_PASSWORD" --username "$POSTGRES_USER" --dbname "hu_rrhh_sgc" <<'EOSQL'
SELECT CASE WHEN EXISTS (SELECT FROM pg_roles WHERE rolname = 'usr_portal_rw')
            THEN format('ALTER ROLE usr_portal_rw WITH LOGIN PASSWORD %L', :'pw')
            ELSE format('CREATE ROLE usr_portal_rw WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'pw')
       END \gexec

GRANT CONNECT ON DATABASE hu_rrhh_sgc TO usr_portal_rw;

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
