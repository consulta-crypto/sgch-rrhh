-- ============================================================================
-- 001_tablas_auditoria_vigencias.sql
-- Crea public.bitacora_auditoria y public.historial_vigencias, que el código usa
-- (routes/medicos.js, routes/candidatos_sgc.js) y que NO existen en el esquema
-- de producción (esquema_ref_prod.sql, 2026-12-17).
--
-- IDEMPOTENTE: seguro de ejecutar más de una vez.
-- NO EJECUTADA EN PRODUCCIÓN: aplicar solo en el despliegue controlado, p. ej.
--   psql -v ON_ERROR_STOP=1 -U <propietario> -d privilegios -f 001_tablas_auditoria_vigencias.sql
-- Definiciones idénticas a las de sgch-db-dev (init-db/privilegios-schema.sql).
-- ============================================================================
BEGIN;

CREATE TABLE IF NOT EXISTS public.bitacora_auditoria (
    id          SERIAL PRIMARY KEY,
    fecha_hora  TIMESTAMP DEFAULT NOW(),
    tipo_evento VARCHAR(100),
    usuario     VARCHAR(150),
    detalle     TEXT
);

CREATE TABLE IF NOT EXISTS public.historial_vigencias (
    id                SERIAL PRIMARY KEY,
    folio             VARCHAR(50),
    tipo_documento    VARCHAR(100),
    fecha_vencimiento VARCHAR(50),
    folio_documento   VARCHAR(100),
    fecha_registro    TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bitacora_auditoria_fecha ON public.bitacora_auditoria (fecha_hora);
CREATE INDEX IF NOT EXISTS idx_bitacora_auditoria_tipo  ON public.bitacora_auditoria (tipo_evento);
CREATE INDEX IF NOT EXISTS idx_historial_vigencias_folio ON public.historial_vigencias (folio);

-- La aplicación (casaos) solo necesita DML y uso de las secuencias.
GRANT SELECT, INSERT, UPDATE, DELETE ON public.bitacora_auditoria  TO casaos;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.historial_vigencias TO casaos;
GRANT USAGE, SELECT ON SEQUENCE public.bitacora_auditoria_id_seq   TO casaos;
GRANT USAGE, SELECT ON SEQUENCE public.historial_vigencias_id_seq  TO casaos;

COMMIT;
