-- Tablas del módulo (esquema evaluacion_desempeno). Sustituye el DDL que la app ejecutaba al arrancar.
-- Ejecutar como PROPIETARIO de las tablas o superusuario, con el rol de la app en app_role:
--   psql -d hu_rrhh_sgc -v app_role=usr_evaluaciones -f 2026-12-29_a_esquema_evaluacion.sql
-- Aditiva e idempotente.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = evaluacion_desempeno, rrhh_maestro, public;

CREATE TABLE IF NOT EXISTS evaluaciones_folios (
  id SERIAL PRIMARY KEY,
  folio VARCHAR(80) UNIQUE NOT NULL,
  id_empleado VARCHAR(50) NOT NULL,
  lote_id VARCHAR(60),
  codigo_dp VARCHAR(50),
  codigo_area VARCHAR(50),
  evaluado_por VARCHAR(100),
  actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);

ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS ahv_detalle JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS promedio_tecnico NUMERIC(5,2);
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS promedio_ahv NUMERIC(5,2);
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS promedio_ponderado NUMERIC(5,2);
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS calificacion_global VARCHAR(5);
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS candado_seguridad BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS motivo_candado TEXT;
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS negativa_firma BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS fecha_retroalimentacion DATE;
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS testigo1_nombre VARCHAR(200);
ALTER TABLE evaluaciones_folios ADD COLUMN IF NOT EXISTS testigo2_nombre VARCHAR(200);

CREATE TABLE IF NOT EXISTS planes_mejoramiento (
  id SERIAL PRIMARY KEY,
  folio_plan VARCHAR(80) UNIQUE,
  folio_evaluacion VARCHAR(80),
  lote_id INTEGER,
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
  creado_por VARCHAR(150),
  creado_en TIMESTAMP NOT NULL DEFAULT NOW(),
  actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pmid_empleado ON planes_mejoramiento(id_empleado);
CREATE INDEX IF NOT EXISTS idx_pmid_area ON planes_mejoramiento(codigo_area);
CREATE INDEX IF NOT EXISTS idx_pmid_estatus ON planes_mejoramiento(estatus);

ALTER TABLE planes_mejoramiento ADD COLUMN IF NOT EXISTS motivo_disparo VARCHAR(40) DEFAULT 'GLOBAL_CD';
ALTER TABLE planes_mejoramiento ADD COLUMN IF NOT EXISTS fecha_limite_apertura DATE;
ALTER TABLE planes_mejoramiento ADD COLUMN IF NOT EXISTS negativa_firma BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE planes_mejoramiento ADD COLUMN IF NOT EXISTS fecha_retroalimentacion DATE;
ALTER TABLE planes_mejoramiento ADD COLUMN IF NOT EXISTS testigo1_nombre VARCHAR(200);
ALTER TABLE planes_mejoramiento ADD COLUMN IF NOT EXISTS testigo2_nombre VARCHAR(200);

CREATE TABLE IF NOT EXISTS lotes_evaluacion (
  id SERIAL PRIMARY KEY,
  titulo VARCHAR(200) NOT NULL,
  periodo VARCHAR(100),
  activo BOOLEAN NOT NULL DEFAULT TRUE,
  creado_por VARCHAR(100),
  creado_en TIMESTAMP NOT NULL DEFAULT NOW()
);
ALTER TABLE lotes_evaluacion ADD COLUMN IF NOT EXISTS titulo VARCHAR(200);
ALTER TABLE lotes_evaluacion ADD COLUMN IF NOT EXISTS periodo VARCHAR(100);
ALTER TABLE lotes_evaluacion ADD COLUMN IF NOT EXISTS activo BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE lotes_evaluacion ADD COLUMN IF NOT EXISTS creado_por VARCHAR(100);
ALTER TABLE lotes_evaluacion ADD COLUMN IF NOT EXISTS creado_en TIMESTAMP NOT NULL DEFAULT NOW();

CREATE TABLE IF NOT EXISTS paquetes_area_enlaces (
  id SERIAL PRIMARY KEY,
  lote_id INTEGER NOT NULL,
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
CREATE INDEX IF NOT EXISTS idx_paquetes_lote ON paquetes_area_enlaces(lote_id);
CREATE INDEX IF NOT EXISTS idx_paquetes_token ON paquetes_area_enlaces(token);

CREATE TABLE IF NOT EXISTS evaluaciones_iniciales (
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

CREATE TABLE IF NOT EXISTS empleado_fea_asignadas (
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

CREATE TABLE IF NOT EXISTS empleado_perfil_actividades (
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

ALTER TABLE lotes_evaluacion ADD COLUMN IF NOT EXISTS estatus VARCHAR(20) NOT NULL DEFAULT 'ABIERTO';

GRANT USAGE ON SCHEMA evaluacion_desempeno TO :"app_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA evaluacion_desempeno TO :"app_role";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA evaluacion_desempeno TO :"app_role";
COMMIT;
