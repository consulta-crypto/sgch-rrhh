-- Columnas y correcciones de datos en rrhh_maestro que la app aplicaba (o daba por hechas) al arrancar.
-- Ejecutar UNA VEZ, como propietario de rrhh_maestro, DESPUÉS de la migración _a_ y con respaldo verificado:
--   psql -d hu_rrhh_sgc -v app_role=usr_evaluaciones -f 2026-12-29_b_datos_maestros.sql
-- MODIFICA DATOS: reescribe títulos de área, excluye puestos DPM y completa personas/matrículas.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = rrhh_maestro, public;

ALTER TABLE empleados ADD COLUMN IF NOT EXISTS exclusion_manual BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE empleados ADD COLUMN IF NOT EXISTS motivo_exclusion TEXT;
ALTER TABLE empleados ADD COLUMN IF NOT EXISTS tipo_exclusion VARCHAR(40);
ALTER TABLE empleados ADD COLUMN IF NOT EXISTS fecha_reincorporacion DATE;
ALTER TABLE areas ADD COLUMN IF NOT EXISTS actualizado_en TIMESTAMP;
ALTER TABLE areas ADD COLUMN IF NOT EXISTS correo_1 VARCHAR(150);
ALTER TABLE areas ADD COLUMN IF NOT EXISTS correo_2 VARCHAR(150);
ALTER TABLE areas ADD COLUMN IF NOT EXISTS correo_3 VARCHAR(150);
CREATE SEQUENCE IF NOT EXISTS empleados_persona_id_seq;

INSERT INTO descripciones_puesto (codigo_dp, titulo_puesto, version_dp, activo) VALUES ('DP_PEND', 'PENDIENTE DE ASIGNAR', '1.0', TRUE) ON CONFLICT (codigo_dp) DO NOTHING;

UPDATE areas
        SET titulo_area = TRIM(REGEXP_REPLACE(titulo_area, '^(?:Jef[ea]|Coordinador(?:a)?|Encargad[oa])\s+(?:Provisional\s+)?(?:del\s+Departamento\s+de|del\s+Servicio\s+de|de)\s+', '', 'i'))
        WHERE titulo_area ~* '^(?:Jef[ea]|Coordinador(?:a)?|Encargad[oa])\s+(?:Provisional\s+)?(?:del\s+Departamento\s+de|del\s+Servicio\s+de|de)\s+';

UPDATE empleados SET excluido_evaluacion = TRUE WHERE UPPER(COALESCE(codigo_dp, '')) LIKE 'DPM%' AND excluido_evaluacion = FALSE;

-- La secuencia debe ir por delante de los persona_id ya usados antes de asignar nuevos.
SELECT setval('empleados_persona_id_seq', GREATEST(
  COALESCE((SELECT MAX(persona_id) FROM personas), 0),
  COALESCE((SELECT MAX(persona_id) FROM empleados), 0), 1), TRUE);

UPDATE empleados SET persona_id = nextval('empleados_persona_id_seq') WHERE persona_id IS NULL;

INSERT INTO personas (persona_id, nombre, apellido_paterno, apellido_materno, nombre_normalizado)
SELECT DISTINCT ON (e.persona_id)
  e.persona_id,
  COALESCE(NULLIF(TRIM(e.nombre), ''), SPLIT_PART(COALESCE(e.nombre_completo, 'SIN NOMBRE'), ' ', 1)),
  e.apellido_paterno,
  e.apellido_materno,
  UPPER(REGEXP_REPLACE(TRIM(COALESCE(
    NULLIF(CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno), ''),
    e.nombre_completo,
    e.id_empleado
  )), '\s+', ' ', 'g'))
FROM empleados e
WHERE e.persona_id IS NOT NULL
ON CONFLICT (persona_id) DO NOTHING;

SELECT setval(
  'empleados_persona_id_seq',
  GREATEST(
    COALESCE((SELECT MAX(persona_id) FROM personas), 0),
    COALESCE((SELECT MAX(persona_id) FROM empleados), 0),
    1
  ),
  TRUE
);

UPDATE empleados SET persona_id = nextval('empleados_persona_id_seq') WHERE persona_id IS NULL;

INSERT INTO empleados_matriculas (persona_id, id_empleado, tipo_nomina, fecha_ingreso, vigente)
SELECT e.persona_id, e.id_empleado, e.tipo_nomina, e.fecha_ingreso, TRUE
FROM empleados e WHERE e.persona_id IS NOT NULL
ON CONFLICT (id_empleado) DO NOTHING;

UPDATE historial_cambios_empleado h SET persona_id = e.persona_id
FROM empleados e WHERE h.persona_id IS NULL AND h.id_empleado = e.id_empleado;

-- Lectura para la app. La importación CSV, la edición de trabajadores, áreas y puestos ESCRIBEN en
-- rrhh_maestro: si la app debe ofrecerlas, conceder además las líneas comentadas.
GRANT USAGE ON SCHEMA rrhh_maestro TO :"app_role";
GRANT SELECT ON ALL TABLES IN SCHEMA rrhh_maestro TO :"app_role";
-- GRANT INSERT, UPDATE ON areas, empleados, personas, empleados_matriculas, descripciones_puesto TO :"app_role";
-- GRANT INSERT ON historial_cambios_empleado, historial_versiones_dp, control_cambios_dp TO :"app_role";
-- GRANT UPDATE ON control_cambios_dp TO :"app_role";
-- GRANT DELETE ON empleados TO :"app_role";  -- cambio de matrícula
-- GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA rrhh_maestro TO :"app_role";
COMMIT;
