-- Migración ADITIVA e idempotente: correo como identificador y 2FA (TOTP) para SUPER_ADMIN.
-- No borra ni modifica datos existentes; las cuentas actuales siguen entrando con su username.
-- Aplicar con un rol propietario de la tabla, en una sola transacción:
--   psql -v ON_ERROR_STOP=1 --single-transaction -f 2026-12-21_superadmin_2fa_email.sql
-- (el search_path del rol/aplicación es evaluacion_desempeno,rrhh_maestro,public; aquí se califica explícitamente)

ALTER TABLE evaluacion_desempeno.usuarios
  ADD COLUMN IF NOT EXISTS email VARCHAR(254),
  ADD COLUMN IF NOT EXISTS totp_secreto_cifrado TEXT,            -- AES-256-GCM (v1:iv:tag:ct), clave TOTP_ENC_KEY
  ADD COLUMN IF NOT EXISTS totp_activo BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS totp_confirmado_en TIMESTAMP,
  ADD COLUMN IF NOT EXISTS totp_ultimo_paso BIGINT,              -- último intervalo de 30 s aceptado (anti-reutilización)
  ADD COLUMN IF NOT EXISTS totp_codigos_recuperacion JSONB;      -- arreglo de hashes bcrypt de los códigos no usados

-- Correo único sin distinguir mayúsculas; los NULL no cuentan.
CREATE UNIQUE INDEX IF NOT EXISTS usuarios_email_lower_uq
  ON evaluacion_desempeno.usuarios (lower(email))
  WHERE email IS NOT NULL;

-- Formato básico del correo cuando existe (la validación completa se hace en la aplicación).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'usuarios_email_formato_chk'
      AND conrelid = 'evaluacion_desempeno.usuarios'::regclass
  ) THEN
    ALTER TABLE evaluacion_desempeno.usuarios
      ADD CONSTRAINT usuarios_email_formato_chk
      CHECK (email IS NULL OR email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$');
  END IF;
END $$;
