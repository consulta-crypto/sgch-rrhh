-- ============================================================================
-- 002_tabla_sesiones.sql  (Lote 2 - Control 1)
-- Sesiones de usuario persistidas en BD: sesión única real, revocación inmediata
-- (logout, cambio de PIN, edición/bloqueo/suspensión por un administrador) e
-- inactividad, que sobreviven a reinicios del proceso Node (node --watch / deploy).
--
-- El JWT (cookie HttpOnly hu_priv_token) solo transporta session_id; la validez real
-- de la sesión la decide esta tabla en cada petición (routes/auth.js, lib/sesiones.js).
--
-- IDEMPOTENTE: seguro de ejecutar más de una vez.
-- La aplicación NO crea esta tabla en tiempo de ejecución.
-- NO EJECUTADA EN PRODUCCIÓN: aplicar solo en el despliegue controlado, p. ej.
--   psql -v ON_ERROR_STOP=1 -U <propietario> -d privilegios -f 002_tabla_sesiones.sql
-- Definición idéntica a la de sgch-db-dev (init-db/privilegios-schema.sql).
-- ============================================================================
BEGIN;

CREATE TABLE IF NOT EXISTS public.sesiones (
    -- 64 hex = 32 bytes aleatorios (crypto.randomBytes), generado en el servidor.
    session_id        VARCHAR(64)  PRIMARY KEY,
    correo_usuario    VARCHAR(150) NOT NULL,
    creada_en         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    ultima_actividad  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    -- Vida máxima absoluta (igual a la expiración del JWT, 8 h).
    expira_en         TIMESTAMPTZ  NOT NULL,
    revocada          BOOLEAN      NOT NULL DEFAULT FALSE,
    revocada_en       TIMESTAMPTZ,
    -- NUEVO_LOGIN, LOGOUT, CAMBIO_PIN, EDICION_ADMIN, BLOQUEO_ADMIN, INACTIVIDAD, EXPIRADA...
    motivo_revocacion VARCHAR(50),
    ip_creacion       VARCHAR(100),
    user_agent        VARCHAR(300),
    CONSTRAINT sesiones_session_id_formato CHECK (session_id ~ '^[0-9a-f]{64}$')
);

-- Revocar/consultar las sesiones vigentes de un usuario (login, logout, acciones de admin).
CREATE INDEX IF NOT EXISTS idx_sesiones_correo_activas
    ON public.sesiones (correo_usuario)
    WHERE revocada = FALSE;

-- Historial por usuario y limpieza periódica de sesiones antiguas.
CREATE INDEX IF NOT EXISTS idx_sesiones_correo_creada ON public.sesiones (correo_usuario, creada_en DESC);
CREATE INDEX IF NOT EXISTS idx_sesiones_expira_en     ON public.sesiones (expira_en);

-- La aplicación (casaos) solo necesita DML (sin secuencias: la PK la genera Node).
GRANT SELECT, INSERT, UPDATE, DELETE ON public.sesiones TO casaos;

COMMIT;
