-- Completa evaluaciones_iniciales donde la tabla ya existía con la estructura antigua (la _a_ solo la crea si falta).
-- Ejecutar DESPUÉS de 2026-12-29_a, como PROPIETARIO de la tabla o superusuario:
--   psql -d hu_rrhh_sgc -f 2026-12-29_d_evaluaciones_iniciales.sql
-- Aditiva e idempotente: no borra columnas antiguas (folio, respuestas, resultado, evaluador) ni modifica sus datos.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = evaluacion_desempeno, public;

ALTER TABLE evaluaciones_iniciales
  ADD COLUMN IF NOT EXISTS dom1_evidencia TEXT,
  ADD COLUMN IF NOT EXISTS dom2_metodo VARCHAR(40) DEFAULT 'CAMPO',
  ADD COLUMN IF NOT EXISTS dom2_evidencia TEXT,
  ADD COLUMN IF NOT EXISTS dom3_evidencia TEXT,
  ADD COLUMN IF NOT EXISTS observaciones TEXT,
  ADD COLUMN IF NOT EXISTS negativa_firma BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS fecha_retroalimentacion DATE,
  ADD COLUMN IF NOT EXISTS testigo1_nombre VARCHAR(200),
  ADD COLUMN IF NOT EXISTS testigo2_nombre VARCHAR(200),
  ADD COLUMN IF NOT EXISTS creado_por VARCHAR(100);

-- La app usa folio_inicial; el folio antiguo solo existe en algunas bases y ya no se llena.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'evaluacion_desempeno.evaluaciones_iniciales'::regclass
              AND attname = 'folio' AND attnotnull AND NOT attisdropped) THEN
    ALTER TABLE evaluacion_desempeno.evaluaciones_iniciales ALTER COLUMN folio DROP NOT NULL;
  END IF;
END $$;
COMMIT;
