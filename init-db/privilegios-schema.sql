-- ============================================================================
-- ESQUEMAS Y TABLAS PARA BASE DE DATOS: privilegios
-- ============================================================================

CREATE TABLE IF NOT EXISTS config_app (
    id INTEGER PRIMARY KEY DEFAULT 1,
    mantenimiento BOOLEAN DEFAULT FALSE,
    banner TEXT DEFAULT '',
    acceso_externo_activo BOOLEAN DEFAULT TRUE,
    aviso_suspension_activo BOOLEAN DEFAULT FALSE,
    aviso_suspension_titulo TEXT DEFAULT '',
    aviso_suspension_detalle TEXT DEFAULT '',
    aviso_suspension_horario TEXT DEFAULT '',
    motivo_suspension_actual TEXT DEFAULT '',
    novedades_activas BOOLEAN DEFAULT FALSE,
    novedades_version TEXT DEFAULT '',
    novedades_lista JSONB DEFAULT '[]'::jsonb,
    actualizado_por VARCHAR(150),
    actualizado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS catalogo_roles (
    codigo VARCHAR(50) PRIMARY KEY,
    nombre_mostrar VARCHAR(150) NOT NULL,
    modulos_permitidos JSONB NOT NULL DEFAULT '["consulta"]'::jsonb,
    solo_lectura BOOLEAN NOT NULL DEFAULT FALSE,
    requiere_2fa BOOLEAN NOT NULL DEFAULT TRUE,
    es_sistema BOOLEAN NOT NULL DEFAULT FALSE,
    creado_en TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS usuarios (
    correo_usuario VARCHAR(150) PRIMARY KEY,
    pin VARCHAR(255),
    nombre_usuario VARCHAR(150),
    area VARCHAR(100),
    rol VARCHAR(50) DEFAULT 'CONSULTA',
    estatus VARCHAR(50) DEFAULT 'ACTIVO',
    bloqueado_hasta TIMESTAMP,
    motivo_bloqueo TEXT,
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS directorio_jefaturas (
    cod_dep VARCHAR(50) PRIMARY KEY,
    servicio_departamento TEXT,
    nombramiento TEXT,
    nombre_titulo TEXT,
    correo_jefatura TEXT
);

CREATE TABLE IF NOT EXISTS listado_dpm (
    codigo_dpm VARCHAR(50) PRIMARY KEY,
    titulo_dpm TEXT,
    cod_dep VARCHAR(50)
);

CREATE TABLE IF NOT EXISTS catalogo_privilegios (
    id SERIAL PRIMARY KEY,
    dep_serv TEXT,
    codigo_dpm VARCHAR(50),
    codigo_subcat VARCHAR(50),
    subcategoria TEXT,
    codigo_p VARCHAR(50) UNIQUE,
    privilegio TEXT,
    cod_dep VARCHAR(50)
);

CREATE TABLE IF NOT EXISTS sesiones_comite (
    id_sesion VARCHAR(100) PRIMARY KEY,
    fecha_programada VARCHAR(50),
    estatus_sesion VARCHAR(50) DEFAULT 'PROGRAMADA',
    notas_acuerdos TEXT,
    folio_direccion TEXT,
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS accesos_portal (
    id SERIAL PRIMARY KEY,
    tipo VARCHAR(50),
    clave VARCHAR(100) UNIQUE,
    correo_asignado VARCHAR(150),
    usado BOOLEAN DEFAULT FALSE,
    dpm_asignados TEXT,
    privilegios_paquete JSONB,
    fecha_creacion TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tokens_refrendo (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(50),
    token_acceso VARCHAR(100) UNIQUE,
    estatus_token VARCHAR(50) DEFAULT 'ACTIVO',
    fecha_genera TIMESTAMP,
    fecha_consum TIMESTAMP,
    creado_por VARCHAR(150)
);

CREATE TABLE IF NOT EXISTS candidatos (
    id SERIAL PRIMARY KEY,
    folio_candidato VARCHAR(50) UNIQUE,
    curp VARCHAR(50),
    id_empl VARCHAR(50),
    f_solic_priv VARCHAR(50),
    a_paterno TEXT,
    a_materno TEXT,
    nombres TEXT,
    fecha_nac VARCHAR(50),
    correo VARCHAR(150),
    telefono VARCHAR(50),
    relacion VARCHAR(50),
    dpm_solicitados TEXT,
    priv_sol TEXT,
    estado_civil VARCHAR(50),
    dir_particular TEXT,
    tel_particular VARCHAR(50),
    dir_consultorio TEXT,
    tel_consultorio VARCHAR(50),
    estatus VARCHAR(50) DEFAULT 'PRE_REGISTRO',
    privilegios_json JSONB,
    recogio_solicitud TEXT DEFAULT 'NO',
    fecha_recogio_solicitud VARCHAR(50),
    entregado_solicitud_a TEXT,
    creado_en TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS medicos (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(50) UNIQUE,
    id_empl VARCHAR(50),
    nombre TEXT,
    a_paterno TEXT,
    a_materno TEXT,
    correo VARCHAR(150),
    t_celular VARCHAR(50),
    curp VARCHAR(50),
    rel_hosp VARCHAR(50),
    dpm_esp VARCHAR(50),
    area_priv TEXT,
    priv_sol TEXT,
    priv_en_carta TEXT,
    estado_civil VARCHAR(50),
    dir_particular TEXT,
    tel_particular VARCHAR(50),
    dir_consultorio TEXT,
    tel_consultorio VARCHAR(50),
    ub VARCHAR(100) DEFAULT 'CALIDAD',
    ced_mcp TEXT,
    titulo_esp TEXT,
    fo_tit_esp TEXT,
    ced_esp TEXT,
    tit_cons TEXT,
    tit_cert TEXT,
    folio_cert TEXT,
    inic_vig_cer VARCHAR(50),
    fin_vig_cer VARCHAR(50),
    f_solic_priv VARCHAR(50),
    f_sesion_com VARCHAR(50),
    inic_vig_priv VARCHAR(50),
    fin_vig_priv VARCHAR(50),
    carta_rec_1 TEXT,
    folio_carta_priv TEXT,
    enlace_exp TEXT,
    exp_rc TEXT,
    num_cont TEXT,
    f_inic_rc VARCHAR(50),
    f_ter_rc VARCHAR(50),
    url_cert_esp TEXT,
    url_tit_ced_esp TEXT,
    url_cartas_rec TEXT,
    url_carta_dir TEXT,
    url_cv TEXT,
    url_solicitud TEXT,
    url_formato_priv TEXT,
    estatus_medico VARCHAR(50) DEFAULT 'ACTIVO',
    est_reg VARCHAR(50) DEFAULT 'REGISTRADO',
    estatus_proceso VARCHAR(50) DEFAULT 'VIGENTE',
    estatus_auditoria VARCHAR(50) DEFAULT 'ACTUALIZADO',
    fecha_auditoria VARCHAR(50),
    fecha_entrega_priv VARCHAR(50),
    entregado_a_priv TEXT,
    observaciones TEXT,
    creado_en TIMESTAMP DEFAULT NOW(),
    -- Columnas alineadas con producción (esquema_ref_prod.sql)
    folio_candidato TEXT,
    fecha_nac DATE,
    nacion TEXT,
    carta_dir TEXT,
    fecha_ses_com TEXT,   -- legado: solo medicos.js (auditoria/guardar); comite.js usa f_sesion_com
    vig_priv TEXT,
    url_poliza_rc TEXT,
    dpm_sub TEXT,
    fo_tit_sub TEXT,
    ced_sub TEXT,
    ver_fo TEXT,
    url_tit_ced_mcp TEXT
);

CREATE INDEX IF NOT EXISTS idx_medicos_folio ON medicos(folio);
CREATE INDEX IF NOT EXISTS idx_medicos_estatus ON medicos(estatus_medico);

CREATE TABLE IF NOT EXISTS registro_privilegios (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(50),
    dpm VARCHAR(50),
    cod_dep VARCHAR(50),
    codigo_subcat VARCHAR(50),
    subcategoria TEXT,
    codigo_priv VARCHAR(50),
    privilegio TEXT,
    folio_carta_priv TEXT,
    inic_vig_priv VARCHAR(50),
    fin_vig_priv VARCHAR(50),
    vig_priv VARCHAR(50) DEFAULT 'AUTORIZADO',
    motivo_denegacion TEXT,
    priv_carta TEXT,
    f_sesion_com DATE,
    extra_15 TEXT,
    extra_16 TEXT,
    extra_17 TEXT,
    extra_18 TEXT,
    extra_19 TEXT,
    extra_20 TEXT
);

CREATE INDEX IF NOT EXISTS idx_reg_priv_folio ON registro_privilegios(folio);

CREATE TABLE IF NOT EXISTS bitacora_accesos (
    id SERIAL PRIMARY KEY,
    id_evento VARCHAR(100),
    fecha_hora TIMESTAMP,
    correo_usuario VARCHAR(150),
    tipo_evento VARCHAR(100),
    detalle_accion TEXT,
    ip_aplicacion VARCHAR(100)
);

-- Sesiones de usuario (Lote 2, migrations/002_tabla_sesiones.sql): sesión única, revocación e inactividad.
CREATE TABLE IF NOT EXISTS sesiones (
    session_id        VARCHAR(64)  PRIMARY KEY,
    correo_usuario    VARCHAR(150) NOT NULL,
    creada_en         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    ultima_actividad  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expira_en         TIMESTAMPTZ  NOT NULL,
    revocada          BOOLEAN      NOT NULL DEFAULT FALSE,
    revocada_en       TIMESTAMPTZ,
    motivo_revocacion VARCHAR(50),
    ip_creacion       VARCHAR(100),
    user_agent        VARCHAR(300),
    CONSTRAINT sesiones_session_id_formato CHECK (session_id ~ '^[0-9a-f]{64}$')
);
CREATE INDEX IF NOT EXISTS idx_sesiones_correo_activas ON sesiones (correo_usuario) WHERE revocada = FALSE;
CREATE INDEX IF NOT EXISTS idx_sesiones_correo_creada ON sesiones (correo_usuario, creada_en DESC);
CREATE INDEX IF NOT EXISTS idx_sesiones_expira_en ON sesiones (expira_en);

CREATE TABLE IF NOT EXISTS bitacora_auditoria (
    id SERIAL PRIMARY KEY,
    fecha_hora TIMESTAMP DEFAULT NOW(),
    tipo_evento VARCHAR(100),
    usuario VARCHAR(150),
    detalle TEXT
);

CREATE TABLE IF NOT EXISTS cambios (
    id SERIAL PRIMARY KEY,
    fecha TIMESTAMP,
    folio VARCHAR(50),
    tipo_cambio VARCHAR(100),
    desc_cambio TEXT,
    responsable VARCHAR(150)
);

CREATE TABLE IF NOT EXISTS historial (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(50),
    fecha_reg VARCHAR(50),
    tipo_vig VARCHAR(100),
    fecha_termino VARCHAR(50),
    folio_doc VARCHAR(100)
);

CREATE TABLE IF NOT EXISTS historial_vigencias (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(50),
    tipo_documento VARCHAR(100),
    fecha_vencimiento VARCHAR(50),
    folio_documento VARCHAR(100),
    fecha_registro TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS historial_correos (
    id SERIAL PRIMARY KEY,
    folio VARCHAR(50),
    correo_destino VARCHAR(150),
    tipo_aviso VARCHAR(100),
    enviado_por VARCHAR(150),
    fecha_envio TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS importacion_candidatos_sgc (
    id SERIAL PRIMARY KEY,
    id_empleado TEXT NOT NULL UNIQUE,
    persona_id BIGINT,
    nombre_completo TEXT,
    codigo_dp TEXT,
    titulo_puesto TEXT,
    codigo_area TEXT,
    titulo_area TEXT,
    turno TEXT,
    fecha_ingreso TEXT,
    decision TEXT NOT NULL DEFAULT 'PENDIENTE',
    folio_vinculado TEXT,
    resuelto_por TEXT,
    resuelto_en TIMESTAMP,
    creado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_imp_cand_sgc_decision ON importacion_candidatos_sgc(decision);

-- Índices únicos de producción sobre medicos
CREATE UNIQUE INDEX IF NOT EXISTS ux_medicos_curp_real ON medicos (upper(btrim(curp)))
    WHERE curp IS NOT NULL AND btrim(curp) <> '' AND upper(btrim(curp)) !~~ 'PENDIENTE%';
CREATE UNIQUE INDEX IF NOT EXISTS ux_medicos_folio_candidato ON medicos (upper(btrim(folio_candidato)))
    WHERE folio_candidato IS NOT NULL AND btrim(folio_candidato) <> '';

-- FKs de producción hacia medicos(folio) (idempotentes)
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('cambios', 'fk_medico_cambios'),
        ('historial', 'fk_medico_historial'),
        ('registro_privilegios', 'fk_medico_privilegio'),
        ('tokens_refrendo', 'fk_medico_tokens')
    ) AS t(tabla, nombre) LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = r.nombre AND conrelid = r.tabla::regclass) THEN
            EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I FOREIGN KEY (folio) REFERENCES medicos(folio) ON DELETE CASCADE', r.tabla, r.nombre);
        END IF;
    END LOOP;
END $$;

-- La app (casaos) solo necesita DML: no requiere CREATE en el esquema ni ser propietaria.
GRANT SELECT, INSERT, UPDATE, DELETE ON public.importacion_candidatos_sgc TO casaos;
GRANT USAGE, SELECT ON SEQUENCE public.importacion_candidatos_sgc_id_seq TO casaos;

-- ----------------------------------------------------------------------------
-- REGISTROS INICIALES BÁSICOS PARA OPERATIVIDAD EN DESARROLLO
-- ----------------------------------------------------------------------------

INSERT INTO config_app (id, mantenimiento, banner, acceso_externo_activo)
VALUES (1, FALSE, '', TRUE)
ON CONFLICT (id) DO NOTHING;

INSERT INTO catalogo_roles (codigo, nombre_mostrar, modulos_permitidos, solo_lectura, requiere_2fa, es_sistema)
VALUES
    ('SUPER_ADMIN', 'Super Administrador', '["admin","comite","medicos","consulta","ia","portal"]'::jsonb, FALSE, FALSE, TRUE),
    ('ADMINISTRADOR', 'Administrador General', '["admin","comite","medicos","consulta","portal"]'::jsonb, FALSE, FALSE, TRUE),
    ('ANALISTA', 'Analista de Privilegios', '["comite","medicos","consulta"]'::jsonb, FALSE, FALSE, TRUE),
    ('CONSULTA', 'Solo Consulta', '["consulta"]'::jsonb, TRUE, FALSE, TRUE)
ON CONFLICT (codigo) DO UPDATE SET es_sistema = TRUE;

-- Usuario SUPER_ADMIN de prueba: pin 123456 (bcrypt hash: $2a$10$wTqS4hV5n5t4h01/OQpM3u7WJ.vYkE2Y.o0jQ8tX/9E5aJbVv.3G2)
INSERT INTO usuarios (correo_usuario, pin, nombre_usuario, area, rol, estatus)
VALUES ('admin@hospital.dev', '$2a$10$wTqS4hV5n5t4h01/OQpM3u7WJ.vYkE2Y.o0jQ8tX/9E5aJbVv.3G2', 'Administrador Dev', 'CALIDAD', 'SUPER_ADMIN', 'ACTIVO')
ON CONFLICT (correo_usuario) DO NOTHING;

-- Permisos
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO dev_user, casaos;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO dev_user, casaos;
