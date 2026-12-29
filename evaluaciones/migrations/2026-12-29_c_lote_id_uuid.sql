-- Unifica el identificador de corte: uuid en lotes, paquetes y planes; texto en detalle y folios.
-- Sustituye a fix_paquetes_area_enlaces_lote_id_uuid.sql, que descartaba los valores (USING NULL).
-- Ejecutar DESPUÉS de 2026-12-29_a, como PROPIETARIO de las tablas o superusuario y ANTES de desplegar el código:
--   psql -d hu_rrhh_sgc -f 2026-12-29_c_lote_id_uuid.sql
-- Idempotente. Conserva las relaciones: el entero 2 pasa a 00000000-0000-0000-0000-000000000002 en todas las tablas.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = evaluacion_desempeno, public;

CREATE OR REPLACE FUNCTION pg_temp.lote_uuid(n TEXT) RETURNS UUID LANGUAGE sql IMMUTABLE AS
$$ SELECT lpad(to_hex(n::bigint), 32, '0')::uuid $$;

DO $$
DECLARE
  t TEXT;
  tipo TEXT;
  huerfanos BIGINT;
BEGIN
  SELECT format_type(atttypid, atttypmod) INTO tipo FROM pg_attribute
   WHERE attrelid = 'evaluacion_desempeno.lotes_evaluacion'::regclass AND attname = 'id';
  IF tipo = 'integer' THEN
    ALTER TABLE evaluacion_desempeno.lotes_evaluacion ALTER COLUMN id DROP DEFAULT;
    ALTER TABLE evaluacion_desempeno.lotes_evaluacion ALTER COLUMN id TYPE uuid USING pg_temp.lote_uuid(id::text);
    DROP SEQUENCE IF EXISTS evaluacion_desempeno.lotes_evaluacion_id_seq;
  ELSIF tipo <> 'uuid' THEN
    RAISE EXCEPTION 'lotes_evaluacion.id es %, se esperaba integer o uuid', tipo;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
                  WHERE d.adrelid = 'evaluacion_desempeno.lotes_evaluacion'::regclass AND a.attname = 'id') THEN
    ALTER TABLE evaluacion_desempeno.lotes_evaluacion ALTER COLUMN id SET DEFAULT gen_random_uuid();
  END IF;

  FOREACH t IN ARRAY ARRAY['paquetes_area_enlaces', 'planes_mejoramiento'] LOOP
    SELECT format_type(atttypid, atttypmod) INTO tipo FROM pg_attribute
     WHERE attrelid = format('evaluacion_desempeno.%I', t)::regclass AND attname = 'lote_id';
    IF tipo = 'integer' THEN
      EXECUTE format('ALTER TABLE evaluacion_desempeno.%I ALTER COLUMN lote_id TYPE uuid USING pg_temp.lote_uuid(lote_id::text)', t);
    ELSIF tipo <> 'uuid' THEN
      RAISE EXCEPTION '%.lote_id es %, se esperaba integer o uuid', t, tipo;
    END IF;
    EXECUTE format('SELECT count(*) FROM evaluacion_desempeno.%I x WHERE x.lote_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM evaluacion_desempeno.lotes_evaluacion l WHERE l.id = x.lote_id)', t) INTO huerfanos;
    IF huerfanos > 0 THEN RAISE WARNING '%: % filas apuntan a un corte inexistente (se conservan)', t, huerfanos; END IF;
  END LOOP;

  FOREACH t IN ARRAY ARRAY['evaluaciones_detalle', 'evaluaciones_folios'] LOOP
    SELECT format_type(atttypid, atttypmod) INTO tipo FROM pg_attribute
     WHERE attrelid = format('evaluacion_desempeno.%I', t)::regclass AND attname = 'lote_id';
    -- Sin límite de longitud ("character varying", "text") o con al menos 36 caracteres no hace falta tocarla.
    IF tipo IN ('integer', 'uuid') OR substring(tipo FROM '\((\d+)\)')::int < 36 THEN
      EXECUTE format('ALTER TABLE evaluacion_desempeno.%I ALTER COLUMN lote_id TYPE varchar(60) USING lote_id::text', t);
    END IF;
    EXECUTE format('UPDATE evaluacion_desempeno.%I SET lote_id = pg_temp.lote_uuid(lote_id)::text WHERE lote_id ~ ''^[0-9]{1,9}$''', t);
  END LOOP;
END $$;
COMMIT;
