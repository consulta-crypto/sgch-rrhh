-- ============================================================================
-- ESQUEMAS Y TABLAS PARA BASE DE DATOS: hu_rrhh_sgc
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS rrhh_maestro;
CREATE SCHEMA IF NOT EXISTS evaluacion_desempeno;

-- Secuencia compartida para persona_id requerida por las migraciones de evaluaciones
CREATE SEQUENCE IF NOT EXISTS public.empleados_persona_id_seq START 1;
CREATE SEQUENCE IF NOT EXISTS rrhh_maestro.empleados_persona_id_seq START 1;

-- ----------------------------------------------------------------------------
-- 1. TABLAS DEL ESQUEMA rrhh_maestro
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS rrhh_maestro.areas (
    codigo_area VARCHAR(50) PRIMARY KEY,
    titulo_area TEXT NOT NULL,
    activa BOOLEAN DEFAULT TRUE,
    jefe_nombre TEXT
);

CREATE TABLE IF NOT EXISTS rrhh_maestro.personas (
    persona_id BIGSERIAL PRIMARY KEY,
    nombre TEXT,
    apellido_paterno TEXT,
    apellido_materno TEXT,
    nombre_normalizado TEXT,
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rrhh_maestro.descripciones_puesto (
    codigo_dp VARCHAR(50) PRIMARY KEY,
    titulo_puesto TEXT NOT NULL,
    version_dp VARCHAR(20) DEFAULT '1.0',
    perfiles_asignados TEXT,
    proposito_principal TEXT,
    activo BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS rrhh_maestro.empleados (
    id SERIAL,
    id_empleado VARCHAR(50) PRIMARY KEY,
    persona_id BIGINT REFERENCES rrhh_maestro.personas(persona_id) ON DELETE SET NULL,
    nombre VARCHAR(100),
    apellido_paterno VARCHAR(100),
    apellido_materno VARCHAR(100),
    nombre_completo TEXT,
    codigo_dp VARCHAR(50) REFERENCES rrhh_maestro.descripciones_puesto(codigo_dp) ON DELETE SET NULL,
    dp_titulo_original TEXT,
    codigo_area VARCHAR(50) REFERENCES rrhh_maestro.areas(codigo_area) ON DELETE SET NULL,
    turno VARCHAR(50),
    estatus_laboral VARCHAR(50),
    tipo_nomina VARCHAR(50),
    fecha_ingreso DATE,
    ubicacion_expediente TEXT,
    excluido_evaluacion BOOLEAN DEFAULT FALSE,
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rrhh_emp_area ON rrhh_maestro.empleados(codigo_area);
CREATE INDEX IF NOT EXISTS idx_rrhh_emp_dp ON rrhh_maestro.empleados(codigo_dp);
CREATE INDEX IF NOT EXISTS idx_rrhh_emp_persona ON rrhh_maestro.empleados(persona_id);

CREATE TABLE IF NOT EXISTS rrhh_maestro.empleados_matriculas (
    id SERIAL PRIMARY KEY,
    persona_id BIGINT,
    id_empleado VARCHAR(50) UNIQUE NOT NULL,
    tipo_nomina VARCHAR(50),
    fecha_ingreso DATE,
    vigente BOOLEAN DEFAULT TRUE,
    creado_en TIMESTAMP DEFAULT NOW(),
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rrhh_maestro.historial_cambios_empleado (
    id SERIAL PRIMARY KEY,
    id_empleado VARCHAR(50),
    persona_id BIGINT,
    detalle_cambio TEXT,
    motivo TEXT,
    usuario VARCHAR(150),
    fecha_cambio TIMESTAMP DEFAULT NOW(),
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rrhh_maestro.control_cambios_dp (
    id SERIAL PRIMARY KEY,
    codigo_dp VARCHAR(50),
    actividad_id INTEGER,
    codigo_actividad VARCHAR(50),
    descripcion_anterior TEXT,
    descripcion_propuesta TEXT,
    justificacion TEXT,
    solicitado_por VARCHAR(100),
    estatus VARCHAR(20) DEFAULT 'PENDIENTE',
    version_anterior VARCHAR(20),
    version_nueva VARCHAR(20),
    motivo TEXT,
    usuario VARCHAR(150),
    fecha TIMESTAMP DEFAULT NOW(),
    creado_en TIMESTAMP DEFAULT NOW()
);

-- Migraciones idempotentes para control_cambios_dp
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS actividad_id INTEGER;
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS codigo_actividad VARCHAR(50);
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS descripcion_anterior TEXT;
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS descripcion_propuesta TEXT;
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS justificacion TEXT;
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS solicitado_por VARCHAR(100);
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS estatus VARCHAR(20) DEFAULT 'PENDIENTE';
ALTER TABLE rrhh_maestro.control_cambios_dp ADD COLUMN IF NOT EXISTS creado_en TIMESTAMP DEFAULT NOW();

CREATE TABLE IF NOT EXISTS rrhh_maestro.historial_versiones_dp (
    id SERIAL PRIMARY KEY,
    codigo_dp VARCHAR(50),
    version_dp VARCHAR(20),
    tipo_cambio VARCHAR(60),
    detalle_cambio TEXT,
    usuario VARCHAR(150),
    datos JSONB,
    creado_en TIMESTAMP DEFAULT NOW()
);

-- Migraciones idempotentes para historial_versiones_dp
ALTER TABLE rrhh_maestro.historial_versiones_dp ADD COLUMN IF NOT EXISTS tipo_cambio VARCHAR(60);
ALTER TABLE rrhh_maestro.historial_versiones_dp ADD COLUMN IF NOT EXISTS detalle_cambio TEXT;
ALTER TABLE rrhh_maestro.historial_versiones_dp ADD COLUMN IF NOT EXISTS usuario VARCHAR(150);

-- Vista consumida por el módulo de Privilegios
CREATE OR REPLACE VIEW rrhh_maestro.v_candidatos_dpm_privilegios AS
SELECT
    e.persona_id,
    e.id_empleado,
    COALESCE(e.nombre_completo, NULLIF(TRIM(CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)), ''), p.nombre) AS nombre_completo,
    e.codigo_dp,
    COALESCE(d.titulo_puesto, e.dp_titulo_original, 'Sin DP asignado') AS titulo_puesto,
    e.codigo_area,
    COALESCE(a.titulo_area, e.codigo_area, 'Sin área') AS titulo_area,
    e.turno,
    e.fecha_ingreso::text AS fecha_ingreso
FROM rrhh_maestro.empleados e
LEFT JOIN rrhh_maestro.personas p ON p.persona_id = e.persona_id
LEFT JOIN rrhh_maestro.descripciones_puesto d ON d.codigo_dp = e.codigo_dp
LEFT JOIN rrhh_maestro.areas a ON a.codigo_area = e.codigo_area
WHERE UPPER(COALESCE(e.codigo_dp, '')) LIKE 'DPM%';

-- ----------------------------------------------------------------------------
-- 2. TABLAS DEL ESQUEMA evaluacion_desempeno
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.usuarios (
    id SERIAL PRIMARY KEY,
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    nombre_completo VARCHAR(200),
    rol VARCHAR(50) NOT NULL DEFAULT 'USUARIO',
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    ultimo_acceso TIMESTAMP,
    creado_en TIMESTAMP DEFAULT NOW(),
    -- Correo y 2FA (TOTP) para SUPER_ADMIN; ver evaluaciones/migrations/2026-12-21_superadmin_2fa_email.sql
    email VARCHAR(254),
    totp_secreto_cifrado TEXT,
    totp_activo BOOLEAN NOT NULL DEFAULT FALSE,
    totp_confirmado_en TIMESTAMP,
    totp_ultimo_paso BIGINT,
    totp_codigos_recuperacion JSONB,
    CONSTRAINT usuarios_email_formato_chk CHECK (email IS NULL OR email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$')
);
CREATE UNIQUE INDEX IF NOT EXISTS usuarios_email_lower_uq
    ON evaluacion_desempeno.usuarios (lower(email)) WHERE email IS NOT NULL;

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.lotes_evaluacion (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    titulo VARCHAR(200) NOT NULL,
    periodo VARCHAR(100),
    turno VARCHAR(50),
    tipo_evaluacion VARCHAR(30) NOT NULL DEFAULT 'ANUAL',
    token VARCHAR(100) UNIQUE,
    estatus VARCHAR(20) NOT NULL DEFAULT 'ABIERTO',
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_por VARCHAR(100),
    creado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.paquetes_area_enlaces (
    id SERIAL PRIMARY KEY,
    lote_id UUID NOT NULL,
    codigo_area VARCHAR(50) NOT NULL,
    token VARCHAR(80) NOT NULL UNIQUE,
    jefe_asignado VARCHAR(255),
    evaluador_confirmado VARCHAR(255),
    evaluador_matricula VARCHAR(60),
    evaluador_cargo VARCHAR(150),
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    ultimo_acceso TIMESTAMP,
    UNIQUE (lote_id, codigo_area)
);

CREATE INDEX IF NOT EXISTS idx_paquetes_lote ON evaluacion_desempeno.paquetes_area_enlaces(lote_id);
CREATE INDEX IF NOT EXISTS idx_paquetes_token ON evaluacion_desempeno.paquetes_area_enlaces(token);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.evaluaciones_folios (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(80) UNIQUE NOT NULL,
    id_empleado VARCHAR(50) NOT NULL,
    lote_id VARCHAR(60),
    codigo_dp VARCHAR(50),
    codigo_area VARCHAR(50),
    evaluado_por VARCHAR(100),
    promedio_tecnico NUMERIC(5,2),
    promedio_ahv NUMERIC(5,2),
    promedio_ponderado NUMERIC(5,2),
    calificacion_global VARCHAR(5),
    candado_seguridad BOOLEAN NOT NULL DEFAULT FALSE,
    motivo_candado TEXT,
    negativa_firma BOOLEAN NOT NULL DEFAULT FALSE,
    fecha_retroalimentacion DATE,
    testigo1_nombre VARCHAR(200),
    testigo2_nombre VARCHAR(200),
    ahv_detalle JSONB NOT NULL DEFAULT '[]'::jsonb,
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.evaluaciones_detalle (
    id SERIAL PRIMARY KEY,
    folio_evaluacion VARCHAR(80),
    lote_id VARCHAR(60),
    id_empleado VARCHAR(50) NOT NULL,
    codigo_dp VARCHAR(50) NOT NULL,
    codigo_actividad VARCHAR(50) NOT NULL,
    calificacion_habilidades VARCHAR(5),
    calificacion_conocimientos VARCHAR(5),
    calificacion_resultados VARCHAR(5),
    observaciones TEXT,
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    UNIQUE (lote_id, id_empleado, codigo_actividad)
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.evaluaciones_iniciales (
    id SERIAL PRIMARY KEY,
    folio_inicial VARCHAR(80) UNIQUE,
    id_empleado VARCHAR(50) NOT NULL,
    persona_id INTEGER,
    codigo_dp VARCHAR(50),
    codigo_area VARCHAR(50),
    motivo VARCHAR(40) NOT NULL DEFAULT 'NUEVO_INGRESO',
    fecha_ingreso DATE,
    fecha_limite DATE,
    fecha_evaluacion DATE NOT NULL DEFAULT CURRENT_DATE,
    instructor_nombre VARCHAR(200) NOT NULL,
    dom1_funciones_ok BOOLEAN NOT NULL DEFAULT TRUE,
    dom1_evidencia TEXT,
    dom2_normativa_ok BOOLEAN NOT NULL DEFAULT TRUE,
    dom2_metodo VARCHAR(40) DEFAULT 'CAMPO',
    dom2_evidencia TEXT,
    dom3_seguridad_epp_ok BOOLEAN NOT NULL DEFAULT TRUE,
    dom3_evidencia TEXT,
    dictamen VARCHAR(30) NOT NULL DEFAULT 'COMPETENTE',
    resolucion VARCHAR(60),
    fecha_proxima_eid_3m DATE,
    observaciones TEXT,
    negativa_firma BOOLEAN NOT NULL DEFAULT FALSE,
    fecha_retroalimentacion DATE,
    testigo1_nombre VARCHAR(200),
    testigo2_nombre VARCHAR(200),
    creado_por VARCHAR(100),
    creado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.planes_mejoramiento (
    id SERIAL PRIMARY KEY,
    folio_plan VARCHAR(80) UNIQUE,
    folio_evaluacion VARCHAR(80),
    lote_id UUID,
    id_empleado VARCHAR(50) NOT NULL,
    codigo_dp VARCHAR(50),
    codigo_area VARCHAR(50),
    calificacion_letra VARCHAR(5) NOT NULL,
    promedio_puntos NUMERIC(5,2),
    brechas JSONB NOT NULL DEFAULT '[]'::jsonb,
    acciones_mejora TEXT NOT NULL,
    apoyo_requerido TEXT,
    plazo_dias INTEGER NOT NULL DEFAULT 60,
    fecha_compromiso DATE NOT NULL,
    responsable_seguimiento VARCHAR(200),
    estatus VARCHAR(40) NOT NULL DEFAULT 'ACTIVO',
    observaciones_cierre TEXT,
    motivo_disparo VARCHAR(40) DEFAULT 'GLOBAL_CD',
    fecha_limite_apertura DATE,
    negativa_firma BOOLEAN NOT NULL DEFAULT FALSE,
    fecha_retroalimentacion DATE,
    testigo1_nombre VARCHAR(200),
    testigo2_nombre VARCHAR(200),
    creado_por VARCHAR(150),
    creado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.empleado_fea_asignadas (
    id SERIAL PRIMARY KEY,
    persona_id INTEGER,
    id_empleado VARCHAR(50) NOT NULL,
    codigo_area VARCHAR(50) NOT NULL,
    codigo_dp VARCHAR(50) NOT NULL,
    area_actividad_id INTEGER,
    codigo_actividad VARCHAR(60) NOT NULL,
    asignado_por VARCHAR(120),
    activa BOOLEAN NOT NULL DEFAULT TRUE,
    creado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    UNIQUE (id_empleado, codigo_area, codigo_actividad)
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.empleado_perfil_actividades (
    id SERIAL PRIMARY KEY,
    persona_id INTEGER,
    id_empleado VARCHAR(50) NOT NULL,
    codigo_dp VARCHAR(50) NOT NULL,
    codigo_area VARCHAR(50) NOT NULL DEFAULT '',
    codigo_actividad VARCHAR(80) NOT NULL,
    alcance VARCHAR(20) NOT NULL DEFAULT 'GENERAL',
    incluida BOOLEAN NOT NULL DEFAULT TRUE,
    actualizado_por VARCHAR(150),
    actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
    UNIQUE (id_empleado, codigo_dp, codigo_area, codigo_actividad)
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.dp_funciones (
    id SERIAL PRIMARY KEY,
    codigo_dp VARCHAR(50) NOT NULL,
    codigo_funcion VARCHAR(20),
    descripcion TEXT NOT NULL,
    estatus_aprobacion VARCHAR(20) DEFAULT 'APROBADA',
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.dp_actividades (
    id SERIAL PRIMARY KEY,
    codigo_dp VARCHAR(50) NOT NULL,
    funcion_id INTEGER REFERENCES evaluacion_desempeno.dp_funciones(id) ON DELETE CASCADE,
    codigo_actividad VARCHAR(50) NOT NULL UNIQUE,
    descripcion TEXT NOT NULL,
    estatus_aprobacion VARCHAR(20) DEFAULT 'APROBADA',
    activa BOOLEAN DEFAULT TRUE,
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.area_dp_actividades (
    id SERIAL PRIMARY KEY,
    codigo_dp VARCHAR(50) NOT NULL,
    codigo_area VARCHAR(50) NOT NULL,
    funcion_id INTEGER REFERENCES evaluacion_desempeno.dp_funciones(id) ON DELETE SET NULL,
    codigo_funcion VARCHAR(50),
    codigo_actividad VARCHAR(80) NOT NULL,
    descripcion TEXT NOT NULL,
    estatus_aprobacion VARCHAR(30) DEFAULT 'PENDIENTE',
    activa BOOLEAN DEFAULT TRUE,
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_area_dp_act_area ON evaluacion_desempeno.area_dp_actividades(codigo_area);
CREATE INDEX IF NOT EXISTS idx_area_dp_act_dp ON evaluacion_desempeno.area_dp_actividades(codigo_dp);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.dp_competencias_asociadas (
    id SERIAL PRIMARY KEY,
    funcion_id INTEGER REFERENCES evaluacion_desempeno.dp_funciones(id) ON DELETE CASCADE,
    descripcion TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evaluacion_desempeno.dp_conocimientos (
    id SERIAL PRIMARY KEY,
    codigo_dp VARCHAR(50) NOT NULL,
    conocimiento_general TEXT,
    conocimiento_especifico TEXT,
    nivel VARCHAR(50)
);

-- ----------------------------------------------------------------------------
-- 3. PERMISOS Y PRIVILEGIOS
-- ----------------------------------------------------------------------------

GRANT USAGE ON SCHEMA rrhh_maestro TO dev_user, usr_capacitacion, usr_privilegios_ro;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA rrhh_maestro TO dev_user, usr_capacitacion;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA rrhh_maestro TO dev_user, usr_capacitacion;
GRANT SELECT ON ALL TABLES IN SCHEMA rrhh_maestro TO usr_privilegios_ro;

GRANT USAGE ON SCHEMA evaluacion_desempeno TO dev_user, usr_capacitacion;
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA evaluacion_desempeno TO dev_user, usr_capacitacion;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA evaluacion_desempeno TO dev_user, usr_capacitacion;

-- ----------------------------------------------------------------------------
-- 4. PROPIEDAD DEL ESQUEMA EVALUACION_DESEMPENO
-- ----------------------------------------------------------------------------
-- Transferir el OWNER de evaluacion_desempeno a usr_capacitacion para permitir
-- migraciones y modificaciones DDL del módulo de Evaluaciones sin afectar rrhh_maestro.
ALTER SCHEMA evaluacion_desempeno OWNER TO usr_capacitacion;

DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN (SELECT tablename FROM pg_tables WHERE schemaname = 'evaluacion_desempeno') LOOP
        EXECUTE 'ALTER TABLE evaluacion_desempeno.' || quote_ident(r.tablename) || ' OWNER TO usr_capacitacion;';
    END LOOP;
    FOR r IN (SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = 'evaluacion_desempeno') LOOP
        EXECUTE 'ALTER SEQUENCE evaluacion_desempeno.' || quote_ident(r.sequence_name) || ' OWNER TO usr_capacitacion;';
    END LOOP;
    FOR r IN (SELECT table_name FROM information_schema.views WHERE table_schema = 'evaluacion_desempeno') LOOP
        EXECUTE 'ALTER VIEW evaluacion_desempeno.' || quote_ident(r.table_name) || ' OWNER TO usr_capacitacion;';
    END LOOP;
END
$$;

