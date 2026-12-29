-- ==============================================================================
-- SCRIPT DE DATOS FICTICIOS DE PRUEBA (SEED DEV) - SGCH RRHH
-- Base de datos: hu_rrhh_sgc y privilegios
-- 100% DATOS INVENTADOS PARA ENTORNO DE DESARROLLO
-- ==============================================================================

\connect hu_rrhh_sgc;

-- ------------------------------------------------------------------------------
-- 1. RRHH MAESTRO: ÁREAS HOSPITALARIAS
-- ------------------------------------------------------------------------------
-- Columnas de correo que espera evaluaciones/src/index.js (directorio de areas y paquetes)
ALTER TABLE rrhh_maestro.areas
    ADD COLUMN IF NOT EXISTS correo_1 VARCHAR(150),
    ADD COLUMN IF NOT EXISTS correo_2 VARCHAR(150),
    ADD COLUMN IF NOT EXISTS correo_3 VARCHAR(150);

INSERT INTO rrhh_maestro.areas (codigo_area, titulo_area, activa)
VALUES
    ('CIR-GEN', 'CIRUGIA GENERAL', TRUE),
    ('MED-INT', 'MEDICINA INTERNA', TRUE),
    ('PED-ESP', 'PEDIATRIA Y SUBESPECIALIDADES', TRUE),
    ('ENF-HOSP', 'DIRECCION DE ENFERMERIA HOSPITALARIA', TRUE),
    ('ADM-RH', 'RECURSOS HUMANOS Y ADMINISTRACION', TRUE)
ON CONFLICT (codigo_area) DO UPDATE
SET titulo_area = EXCLUDED.titulo_area, activa = EXCLUDED.activa;

-- Correos ficticios (dominio .invalid, nunca enrutable)
UPDATE rrhh_maestro.areas
SET correo_1 = LOWER(REPLACE(codigo_area, '-', '')) || '.jefatura@ejemplo.invalid'
WHERE codigo_area IN ('CIR-GEN', 'MED-INT', 'PED-ESP', 'ENF-HOSP', 'ADM-RH')
  AND correo_1 IS NULL;

-- ------------------------------------------------------------------------------
-- 2. RRHH MAESTRO: DESCRIPCIONES DE PUESTO (DP / DPM)
-- ------------------------------------------------------------------------------
INSERT INTO rrhh_maestro.descripciones_puesto (codigo_dp, titulo_puesto, version_dp, perfiles_asignados, proposito_principal, activo)
VALUES
    ('DPM-CIR-01', 'MEDICO ESPECIALISTA EN CIRUGIA GENERAL', 'V2.0', 'MEDICOS ESPECIALISTAS', 'Atencion quirurgica integral de pacientes hospitalizados y consulta externa.', TRUE),
    ('DPM-MI-02', 'MEDICO ESPECIALISTA EN MEDICINA INTERNA', 'V2.0', 'MEDICOS ESPECIALISTAS', 'Diagnostico y tratamiento integral de patologias de adultos.', TRUE),
    ('DPM-PED-03', 'MEDICO ESPECIALISTA EN PEDIATRIA', 'V1.5', 'MEDICOS ESPECIALISTAS', 'Atencion medica integral a pacientes pediatricos y neonatales.', TRUE),
    ('DPM-CARD-04', 'MEDICO ESPECIALISTA EN CARDIOLOGIA', 'V1.0', 'MEDICOS ESPECIALISTAS', 'Atencion de afecciones cardiovasculares y procedimientos intervencionistas.', TRUE),
    ('DP-ENF-01', 'ENFERMERO(A) GENERAL', 'V3.0', 'PERSONAL DE ENFERMERIA', 'Cuidados de enfermeria en hospitalizacion y areas criticas.', TRUE),
    ('DP-ENF-02', 'ENFERMERO(A) ESPECIALISTA', 'V2.0', 'PERSONAL DE ENFERMERIA', 'Cuidados avanzados y tecnicas especializadas de enfermeria.', TRUE),
    ('DP-ADM-01', 'ANALISTA DE RECURSOS HUMANOS', 'V1.0', 'ADMINISTRATIVO', 'Gestion de personal, expedientes y control de asistencias.', TRUE),
    ('DP-ADM-02', 'COORDINADOR ADMINISTRATIVO', 'V1.0', 'ADMINISTRATIVO', 'Supervision de procesos operativos y enlace institucional.', TRUE)
ON CONFLICT (codigo_dp) DO UPDATE
SET titulo_puesto = EXCLUDED.titulo_puesto, version_dp = EXCLUDED.version_dp;

-- ------------------------------------------------------------------------------
-- 3. RRHH MAESTRO: PERSONAS (10 TRABAJADORES FICTICIOS)
-- ------------------------------------------------------------------------------
INSERT INTO rrhh_maestro.personas (persona_id, nombre, apellido_paterno, apellido_materno, nombre_normalizado)
VALUES
    (101, 'ALEJANDRO', 'MORALES', 'GARZA', 'ALEJANDRO MORALES GARZA'),
    (102, 'SOFIA', 'VILLARREAL', 'CANTU', 'SOFIA VILLARREAL CANTU'),
    (103, 'ROBERTO', 'TREVINO', 'ELIZONDO', 'ROBERTO TREVINO ELIZONDO'),
    (104, 'MARIANA', 'GOMEZ', 'DE LA CRUZ', 'MARIANA GOMEZ DE LA CRUZ'),
    (105, 'CARLOS EDUARDO', 'FERNANDEZ', 'LUNA', 'CARLOS EDUARDO FERNANDEZ LUNA'),
    (106, 'CLAUDIA PATRICIA', 'RAMOS', 'HERNANDEZ', 'CLAUDIA PATRICIA RAMOS HERNANDEZ'),
    (107, 'JORGE ALBERTO', 'BENAVIDES', 'SALINAS', 'JORGE ALBERTO BENAVIDES SALINAS'),
    (108, 'KARLA LIZETH', 'DELGADO', 'QUIROGA', 'KARLA LIZETH DELGADO QUIROGA'),
    (109, 'LUIS FERNANDO', 'CASTILLO', 'RIOS', 'LUIS FERNANDO CASTILLO RIOS'),
    (110, 'ELENA BEATRIZ', 'NAVARRO', 'MONTEMAYOR', 'ELENA BEATRIZ NAVARRO MONTEMAYOR')
ON CONFLICT (persona_id) DO UPDATE
SET nombre = EXCLUDED.nombre,
    apellido_paterno = EXCLUDED.apellido_paterno,
    apellido_materno = EXCLUDED.apellido_materno,
    nombre_normalizado = EXCLUDED.nombre_normalizado;

-- ------------------------------------------------------------------------------
-- 4. RRHH MAESTRO: EMPLEADOS Y MATRÍCULAS
-- ------------------------------------------------------------------------------
INSERT INTO rrhh_maestro.empleados (
    id_empleado, persona_id, nombre, apellido_paterno, apellido_materno,
    nombre_completo, codigo_dp, dp_titulo_original, codigo_area, turno,
    estatus_laboral, tipo_nomina, fecha_ingreso, ubicacion_expediente, activo
) VALUES
    ('EMP-1001', 101, 'ALEJANDRO', 'MORALES', 'GARZA', 'DR. ALEJANDRO MORALES GARZA', 'DPM-CIR-01', 'MEDICO ESPECIALISTA EN CIRUGIA GENERAL', 'CIR-GEN', 'MATUTINO', 'ACTIVO', 'BASE', '2018-03-01', 'ARCHIVERO-A1', TRUE),
    ('EMP-1002', 102, 'SOFIA', 'VILLARREAL', 'CANTU', 'DRA. SOFIA VILLARREAL CANTU', 'DPM-MI-02', 'MEDICO ESPECIALISTA EN MEDICINA INTERNA', 'MED-INT', 'VESPERTINO', 'ACTIVO', 'BASE', '2019-06-15', 'ARCHIVERO-A2', TRUE),
    ('EMP-1003', 103, 'ROBERTO', 'TREVINO', 'ELIZONDO', 'DR. ROBERTO TREVINO ELIZONDO', 'DPM-PED-03', 'MEDICO ESPECIALISTA EN PEDIATRIA', 'PED-ESP', 'MATUTINO', 'ACTIVO', 'BASE', '2020-01-10', 'ARCHIVERO-A3', TRUE),
    ('EMP-1004', 104, 'MARIANA', 'GOMEZ', 'DE LA CRUZ', 'DRA. MARIANA GOMEZ DE LA CRUZ', 'DPM-CARD-04', 'MEDICO ESPECIALISTA EN CARDIOLOGIA', 'MED-INT', 'JORNADA ESPECIAL', 'ACTIVO', 'BASE', '2021-04-01', 'ARCHIVERO-A4', TRUE),
    ('EMP-1005', 105, 'CARLOS EDUARDO', 'FERNANDEZ', 'LUNA', 'DR. CARLOS EDUARDO FERNANDEZ LUNA', 'DPM-CIR-01', 'MEDICO ESPECIALISTA EN CIRUGIA GENERAL', 'CIR-GEN', 'NOCTURNO', 'ACTIVO', 'EVENTUAL', '2022-08-16', 'ARCHIVERO-B1', TRUE),
    ('EMP-1006', 106, 'CLAUDIA PATRICIA', 'RAMOS', 'HERNANDEZ', 'LIC. CLAUDIA PATRICIA RAMOS HERNANDEZ', 'DP-ENF-01', 'ENFERMERO(A) GENERAL', 'ENF-HOSP', 'MATUTINO', 'ACTIVO', 'BASE', '2017-02-01', 'ARCHIVERO-C1', TRUE),
    ('EMP-1007', 107, 'JORGE ALBERTO', 'BENAVIDES', 'SALINAS', 'LIC. JORGE ALBERTO BENAVIDES SALINAS', 'DP-ENF-02', 'ENFERMERO(A) ESPECIALISTA', 'ENF-HOSP', 'VESPERTINO', 'ACTIVO', 'BASE', '2019-11-01', 'ARCHIVERO-C2', TRUE),
    ('EMP-1008', 108, 'KARLA LIZETH', 'DELGADO', 'QUIROGA', 'ENF. KARLA LIZETH DELGADO QUIROGA', 'DP-ENF-01', 'ENFERMERO(A) GENERAL', 'ENF-HOSP', 'NOCTURNO', 'ACTIVO', 'EVENTUAL', '2023-01-15', 'ARCHIVERO-C3', TRUE),
    ('EMP-1009', 109, 'LUIS FERNANDO', 'CASTILLO', 'RIOS', 'LIC. LUIS FERNANDO CASTILLO RIOS', 'DP-ADM-01', 'ANALISTA DE RECURSOS HUMANOS', 'ADM-RH', 'MATUTINO', 'ACTIVO', 'BASE', '2020-07-01', 'ARCHIVERO-D1', TRUE),
    ('EMP-1010', 110, 'ELENA BEATRIZ', 'NAVARRO', 'MONTEMAYOR', 'LIC. ELENA BEATRIZ NAVARRO MONTEMAYOR', 'DP-ADM-02', 'COORDINADOR ADMINISTRATIVO', 'ADM-RH', 'MATUTINO', 'ACTIVO', 'CONFIANZA', '2016-05-10', 'ARCHIVERO-D2', TRUE)
ON CONFLICT (id_empleado) DO UPDATE
SET nombre_completo = EXCLUDED.nombre_completo,
    codigo_dp = EXCLUDED.codigo_dp,
    codigo_area = EXCLUDED.codigo_area,
    turno = EXCLUDED.turno,
    activo = EXCLUDED.activo;

INSERT INTO rrhh_maestro.empleados_matriculas (persona_id, id_empleado, tipo_nomina, fecha_ingreso, vigente)
VALUES
    (101, 'EMP-1001', 'BASE', '2018-03-01', TRUE),
    (102, 'EMP-1002', 'BASE', '2019-06-15', TRUE),
    (103, 'EMP-1003', 'BASE', '2020-01-10', TRUE),
    (104, 'EMP-1004', 'BASE', '2021-04-01', TRUE),
    (105, 'EMP-1005', 'EVENTUAL', '2022-08-16', TRUE),
    (106, 'EMP-1006', 'BASE', '2017-02-01', TRUE),
    (107, 'EMP-1007', 'BASE', '2019-11-01', TRUE),
    (108, 'EMP-1008', 'EVENTUAL', '2023-01-15', TRUE),
    (109, 'EMP-1009', 'BASE', '2020-07-01', TRUE),
    (110, 'EMP-1010', 'CONFIANZA', '2016-05-10', TRUE)
ON CONFLICT (id_empleado) DO NOTHING;

-- ------------------------------------------------------------------------------
-- 5. EVALUACIÓN DE DESEMPEÑO: USUARIOS Y LOTES DE EVALUACIÓN
-- ------------------------------------------------------------------------------
-- Password 'Admin123!': $2b$10$9hGvENI0dshNxlpccnQPDO1eKDxgbyv8rt7dx3LQZCOk8qQkhXlW2
INSERT INTO evaluacion_desempeno.usuarios (username, password_hash, nombre_completo, rol, activo)
VALUES
    ('admin', '$2b$10$9hGvENI0dshNxlpccnQPDO1eKDxgbyv8rt7dx3LQZCOk8qQkhXlW2', 'Administrador de Calidad y Evaluacion', 'SUPER_ADMIN', TRUE),
    ('jefe_cirugia', '$2b$10$9hGvENI0dshNxlpccnQPDO1eKDxgbyv8rt7dx3LQZCOk8qQkhXlW2', 'Dr. Roberto Salas Martinez', 'EVALUADOR', TRUE),
    ('jefe_enfermeria', '$2b$10$9hGvENI0dshNxlpccnQPDO1eKDxgbyv8rt7dx3LQZCOk8qQkhXlW2', 'Mtra. Patricia Lozano Garza', 'EVALUADOR', TRUE)
ON CONFLICT (username) DO UPDATE
SET password_hash = EXCLUDED.password_hash, activo = TRUE;

-- Periodo 1: Completado / Cerrado (2025)
-- Periodo 2: Abierto / En proceso (2026-1)
INSERT INTO evaluacion_desempeno.lotes_evaluacion (id, titulo, periodo, turno, tipo_evaluacion, token, estatus, activo, creado_por)
VALUES
    ('00000000-0000-0000-0000-000000000001', 'Evaluacion Anual del Desempeno 2025', '2025-ANUAL', 'GENERAL', 'ANUAL', 'LOTE-2025-ANUAL', 'CERRADO', TRUE, 'admin'),
    ('00000000-0000-0000-0000-000000000002', 'Evaluacion Semestral del Desempeno 2026-1', '2026-S1', 'GENERAL', 'SEMESTRAL', 'LOTE-2026-S1', 'ABIERTO', TRUE, 'admin')
ON CONFLICT (id) DO UPDATE
SET titulo = EXCLUDED.titulo, estatus = EXCLUDED.estatus;

-- Enlaces y tokens para áreas en el Lote 2 (Activo)
INSERT INTO evaluacion_desempeno.paquetes_area_enlaces (lote_id, codigo_area, token, jefe_asignado, activo)
VALUES
    ('00000000-0000-0000-0000-000000000002', 'CIR-GEN', 'TOKEN-AREA-CIRGEN-2026', 'Dr. Roberto Salas Martinez', TRUE),
    ('00000000-0000-0000-0000-000000000002', 'MED-INT', 'TOKEN-AREA-MEDINT-2026', 'Dra. Carmen Loredo Vazquez', TRUE),
    ('00000000-0000-0000-0000-000000000002', 'ENF-HOSP', 'TOKEN-AREA-ENFHOSP-2026', 'Mtra. Patricia Lozano Garza', TRUE),
    ('00000000-0000-0000-0000-000000000002', 'ADM-RH', 'TOKEN-AREA-ADMRH-2026', 'Lic. Elena Beatriz Navarro', TRUE)
ON CONFLICT (lote_id, codigo_area) DO UPDATE
SET token = EXCLUDED.token, jefe_asignado = EXCLUDED.jefe_asignado;

-- ------------------------------------------------------------------------------
-- 6. EVALUACIONES: FOLIOS COMPLETADOS Y PENDIENTES
-- ------------------------------------------------------------------------------
INSERT INTO evaluacion_desempeno.evaluaciones_folios (
    folio, id_empleado, lote_id, codigo_dp, codigo_area, evaluado_por,
    promedio_tecnico, promedio_ahv, promedio_ponderado, calificacion_global,
    candado_seguridad, negativa_firma, fecha_retroalimentacion
) VALUES
    -- Evaluaciones Concluidas (Lote 1: 2025)
    ('EV-2025-001', 'EMP-1001', '00000000-0000-0000-0000-000000000001', 'DPM-CIR-01', 'CIR-GEN', 'Dr. Roberto Salas Martinez', 96.00, 95.00, 95.70, 'A', FALSE, FALSE, '2025-11-20'),
    ('EV-2025-002', 'EMP-1006', '00000000-0000-0000-0000-000000000001', 'DP-ENF-01', 'ENF-HOSP', 'Mtra. Patricia Lozano Garza', 92.00, 90.00, 91.40, 'A', FALSE, FALSE, '2025-11-22'),
    ('EV-2025-003', 'EMP-1009', '00000000-0000-0000-0000-000000000001', 'DP-ADM-01', 'ADM-RH', 'Lic. Elena Beatriz Navarro', 88.00, 85.00, 87.10, 'B', FALSE, FALSE, '2025-11-25'),
    -- Evaluaciones En Proceso / Pendientes (Lote 2: 2026-1)
    ('EV-2026-001', 'EMP-1002', '00000000-0000-0000-0000-000000000002', 'DPM-MI-02', 'MED-INT', 'Dra. Carmen Loredo Vazquez', NULL, NULL, NULL, 'PEND', FALSE, FALSE, NULL),
    ('EV-2026-002', 'EMP-1007', '00000000-0000-0000-0000-000000000002', 'DP-ENF-02', 'ENF-HOSP', 'Mtra. Patricia Lozano Garza', NULL, NULL, NULL, 'PEND', FALSE, FALSE, NULL),
    ('EV-2026-003', 'EMP-1010', '00000000-0000-0000-0000-000000000002', 'DP-ADM-02', 'ADM-RH', 'Lic. Elena Beatriz Navarro', NULL, NULL, NULL, 'PEND', FALSE, FALSE, NULL)
ON CONFLICT (folio) DO UPDATE
SET calificacion_global = EXCLUDED.calificacion_global,
    promedio_ponderado = EXCLUDED.promedio_ponderado;

-- Funciones y actividades de puesto para alimentar evaluaciones
INSERT INTO evaluacion_desempeno.dp_funciones (id, codigo_dp, codigo_funcion, descripcion, estatus_aprobacion)
VALUES
    (1, 'DPM-CIR-01', 'FC01', 'Intervenciones quirurgicas electivas y de urgencia con estricto apego a protocolos SGC.', 'APROBADA'),
    (2, 'DP-ENF-01', 'FC01', 'Administracion de medicamentos y vigilancia clinica de pacientes hospitalizados.', 'APROBADA'),
    (3, 'DP-ADM-01', 'FC01', 'Integracion, resguardo y auditoria interna de expedientes de personal.', 'APROBADA')
ON CONFLICT (id) DO NOTHING;

SELECT setval('evaluacion_desempeno.dp_funciones_id_seq', (SELECT MAX(id) FROM evaluacion_desempeno.dp_funciones));

INSERT INTO evaluacion_desempeno.dp_actividades (codigo_dp, funcion_id, codigo_actividad, descripcion, estatus_aprobacion, activa)
VALUES
    ('DPM-CIR-01', 1, 'ACT-CIR-001', 'Aplicacion de la Lista de Verificacion de Seguridad de la Cirugia (Checklist OMS).', 'APROBADA', TRUE),
    ('DPM-CIR-01', 1, 'ACT-CIR-002', 'Confeccion oportuna y completa de notas quirurgicas y consentimientos informados.', 'APROBADA', TRUE),
    ('DP-ENF-01', 2, 'ACT-ENF-001', 'Cumplimiento estricto de las Metas Internacionales de Seguridad del Paciente.', 'APROBADA', TRUE),
    ('DP-ADM-01', 3, 'ACT-ADM-001', 'Digitalizacion y actualizacion continua del expediente laboral en rrhh_maestro.', 'APROBADA', TRUE)
ON CONFLICT (codigo_actividad) DO NOTHING;

-- Detalle de calificaciones para las evaluaciones completadas
INSERT INTO evaluacion_desempeno.evaluaciones_detalle (
    folio_evaluacion, lote_id, id_empleado, codigo_dp, codigo_actividad,
    calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones
) VALUES
    ('EV-2025-001', '00000000-0000-0000-0000-000000000001', 'EMP-1001', 'DPM-CIR-01', 'ACT-CIR-001', '5', '5', '5', 'Excelente apego al protocolo de quirofano.'),
    ('EV-2025-001', '00000000-0000-0000-0000-000000000001', 'EMP-1001', 'DPM-CIR-01', 'ACT-CIR-002', '5', '4', '5', 'Notas quirurgicas puntuales y detalladas.'),
    ('EV-2025-002', '00000000-0000-0000-0000-000000000001', 'EMP-1006', 'DP-ENF-01', 'ACT-ENF-001', '4', '5', '5', 'Destacado compromiso con el cuidado seguro del paciente.'),
    ('EV-2025-003', '00000000-0000-0000-0000-000000000001', 'EMP-1009', 'DP-ADM-01', 'ACT-ADM-001', '4', '4', '4', 'Buen avance en la transicion a digital de expedientes.')
ON CONFLICT (lote_id, id_empleado, codigo_actividad) DO NOTHING;


-- ==============================================================================
-- BASE DE DATOS: privilegios
-- ==============================================================================
\connect privilegios;

-- ------------------------------------------------------------------------------
-- 7. PRIVILEGIOS: DIRECTORIO DE JEFATURAS Y CATÁLOGO DPM
-- ------------------------------------------------------------------------------
INSERT INTO directorio_jefaturas (cod_dep, servicio_departamento, nombramiento, nombre_titulo, correo_jefatura)
VALUES
    ('DEP-CIR', 'DEPARTAMENTO DE CIRUGIA GENERAL', 'JEFE DE SERVICIO', 'DR. ROBERTO SALAS MARTINEZ', 'jefatura.cirugia@hospital.dev'),
    ('DEP-MI', 'DEPARTAMENTO DE MEDICINA INTERNA', 'JEFA DE SERVICIO', 'DRA. CARMEN LOREDO VAZQUEZ', 'jefatura.medinterna@hospital.dev'),
    ('DEP-PED', 'DEPARTAMENTO DE PEDIATRIA', 'JEFE DE SERVICIO', 'DR. FERNANDO GARZA FLORES', 'jefatura.pediatria@hospital.dev'),
    ('DEP-CARD', 'DEPARTAMENTO DE CARDIOLOGIA', 'JEFE DE SERVICIO', 'DR. MANUEL OVIEDO PENA', 'jefatura.cardiologia@hospital.dev')
ON CONFLICT (cod_dep) DO UPDATE
SET servicio_departamento = EXCLUDED.servicio_departamento,
    nombre_titulo = EXCLUDED.nombre_titulo,
    correo_jefatura = EXCLUDED.correo_jefatura;

INSERT INTO listado_dpm (codigo_dpm, titulo_dpm, cod_dep)
VALUES
    ('DPM01', 'CIRUGIA GENERAL', 'DEP-CIR'),
    ('DPM02', 'MEDICINA INTERNA', 'DEP-MI'),
    ('DPM03', 'PEDIATRIA', 'DEP-PED'),
    ('DPM04', 'CARDIOLOGIA CLINICA E INTERVENCIONISTA', 'DEP-CARD')
ON CONFLICT (codigo_dpm) DO UPDATE
SET titulo_dpm = EXCLUDED.titulo_dpm, cod_dep = EXCLUDED.cod_dep;

INSERT INTO catalogo_privilegios (dep_serv, codigo_dpm, codigo_subcat, subcategoria, codigo_p, privilegio, cod_dep)
VALUES
    ('CIRUGIA GENERAL', 'DPM01', 'DPM01-01', 'PROCEDIMIENTOS LAPAROSCOPICOS', 'DPM01-01-01', 'LAPAROSCOPIA DIAGNOSTICA Y TERAPEUTICA', 'DEP-CIR'),
    ('CIRUGIA GENERAL', 'DPM01', 'DPM01-01', 'PROCEDIMIENTOS LAPAROSCOPICOS', 'DPM01-01-02', 'APENDICECTOMIA Y COLECISTECTOMIA LAPAROSCOPICA', 'DEP-CIR'),
    ('CIRUGIA GENERAL', 'DPM01', 'DPM01-02', 'CIRUGIA DE PARED ABDOMINAL', 'DPM01-02-01', 'HERNIOPLASTIAS COMPLEJAS CON PROTESIS', 'DEP-CIR'),
    ('MEDICINA INTERNA', 'DPM02', 'DPM02-01', 'PROCEDIMIENTOS INVASIVOS', 'DPM02-01-01', 'COLOCACION DE CATETER VENOSO CENTRAL GUIADO POR USG', 'DEP-MI'),
    ('MEDICINA INTERNA', 'DPM02', 'DPM02-01', 'PROCEDIMIENTOS INVASIVOS', 'DPM02-01-02', 'PUNCION LUMBAR DIAGNOSTICA Y TORACOCENTESIS', 'DEP-MI'),
    ('MEDICINA INTERNA', 'DPM02', 'DPM02-02', 'CUIDADOS CRITICOS', 'DPM02-02-01', 'MANEJO VENTILATORIO AVANZADO Y TERAPIA INTENSIVA', 'DEP-MI'),
    ('PEDIATRIA', 'DPM03', 'DPM03-01', 'URGENCIAS PEDIATRICAS', 'DPM03-01-01', 'REANIMACION CARDIOPULMONAR PEDIATRICA AVANZADA (PALS)', 'DEP-PED'),
    ('PEDIATRIA', 'DPM03', 'DPM03-01', 'URGENCIAS PEDIATRICAS', 'DPM03-01-02', 'INTUBACION ENDOTRAQUEAL EN PACIENTES NEONATALES', 'DEP-PED'),
    ('CARDIOLOGIA', 'DPM04', 'DPM04-01', 'DIAGNOSTICO CARDIACO', 'DPM04-01-01', 'ECOCARDIOGRAMA TRANSTORACICO Y TRANSESOFAGICO 3D', 'DEP-CARD'),
    ('CARDIOLOGIA', 'DPM04', 'DPM04-02', 'INTERVENCIONISMO', 'DPM04-02-01', 'CATETERISMO CARDIACO DIAGNOSTICO Y ANGIOPLASTIA CORONARIA', 'DEP-CARD')
ON CONFLICT (codigo_p) DO UPDATE
SET privilegio = EXCLUDED.privilegio, subcategoria = EXCLUDED.subcategoria;

-- ------------------------------------------------------------------------------
-- 8. PRIVILEGIOS: USUARIOS Y SESIONES DEL COMITÉ
-- ------------------------------------------------------------------------------
-- PIN '123456': $2b$10$zx3Yqcu95KOw60ir2yQk2u0F.OywjmfF8GQJfnQu0CYtNwUyyLDIK
INSERT INTO usuarios (correo_usuario, pin, nombre_usuario, area, rol, estatus)
VALUES
    ('admin@hospital.dev', '$2b$10$zx3Yqcu95KOw60ir2yQk2u0F.OywjmfF8GQJfnQu0CYtNwUyyLDIK', 'Administrador General SGC', 'CALIDAD', 'SUPER_ADMIN', 'ACTIVO'),
    ('auditor@hospital.dev', '$2b$10$zx3Yqcu95KOw60ir2yQk2u0F.OywjmfF8GQJfnQu0CYtNwUyyLDIK', 'Auditor Medico Calidad', 'AUDITORIA', 'ANALISTA', 'ACTIVO'),
    ('morales.garza@hospital.dev', '$2b$10$zx3Yqcu95KOw60ir2yQk2u0F.OywjmfF8GQJfnQu0CYtNwUyyLDIK', 'Dr. Alejandro Morales Garza', 'CIRUGIA', 'CONSULTA', 'ACTIVO')
ON CONFLICT (correo_usuario) DO UPDATE
SET pin = EXCLUDED.pin, estatus = 'ACTIVO';

INSERT INTO sesiones_comite (id_sesion, fecha_programada, estatus_sesion, notas_acuerdos, folio_direccion)
VALUES
    ('SES-2026-01-15', '15/01/2026', 'CONCLUIDA', 'Sesion ordinaria de dictamen correspondiente a enero 2026. Se autorizaron expedientes FOL-MED-001 y FOL-MED-003.', 'DIR-ACU-2026-01'),
    ('SES-2026-03-18', '18/03/2026', 'PROGRAMADA', 'Sesion ordinaria agendada para dictamen de solicitudes ingresadas en febrero y marzo.', '')
ON CONFLICT (id_sesion) DO UPDATE
SET estatus_sesion = EXCLUDED.estatus_sesion, notas_acuerdos = EXCLUDED.notas_acuerdos;

-- Invitaciones de prueba para acceso a portal
INSERT INTO accesos_portal (tipo, clave, correo_asignado, usado, dpm_asignados, fecha_creacion)
VALUES
    ('TOKEN_CORREO', 'HU-TOK-CIR-001', 'morales.garza@hospital.dev', TRUE, 'DPM01', NOW() - INTERVAL '30 days'),
    ('TOKEN_CORREO', 'HU-TOK-MI-002', 'villarreal.cantu@hospital.dev', TRUE, 'DPM02', NOW() - INTERVAL '15 days'),
    ('TOKEN_CORREO', 'HU-TOK-CARD-004', 'gomez.delacruz@hospital.dev', FALSE, 'DPM04', NOW() - INTERVAL '2 days')
ON CONFLICT (clave) DO NOTHING;

-- ------------------------------------------------------------------------------
-- 9. PRIVILEGIOS: 5 SOLICITUDES MÉDICAS EN DISTINTOS ESTATUS
-- ------------------------------------------------------------------------------

-- CASO 1: APROBADO / VIGENTE (Dr. Alejandro Morales Garza - EMP-1001 - DPM01 Cirugía)
INSERT INTO medicos (
    folio, id_empl, nombre, a_paterno, a_materno, correo, t_celular, curp,
    rel_hosp, dpm_esp, area_priv, ced_mcp, ced_esp, titulo_esp,
    f_solic_priv, f_sesion_com, inic_vig_priv, fin_vig_priv,
    estatus_medico, est_reg, estatus_proceso, estatus_auditoria,
    observaciones
) VALUES (
    'FOL-MED-001', 'EMP-1001', 'ALEJANDRO', 'MORALES', 'GARZA', 'morales.garza@hospital.dev', '8115550101', 'MOGA850301HNLRLA01',
    'BASE', 'DPM01', 'CIRUGIA GENERAL', '7654321', '9876543', 'CIRUJANO GENERAL CERTIFICADO',
    '2025-12-01', '15/01/2026', '2026-01-15', '2028-01-15',
    'ACTIVO', 'REGISTRADO', 'VIGENTE', 'ACTUALIZADO',
    'Expediente completo dictaminado por el comite. Cumple con todos los criterios de certificacion.'
) ON CONFLICT (folio) DO UPDATE SET estatus_proceso = 'VIGENTE';

-- CASO 2: EN REVISIÓN DE COMITÉ (Dra. Sofia Villarreal Cantú - EMP-1002 - DPM02 Medicina Interna)
INSERT INTO medicos (
    folio, id_empl, nombre, a_paterno, a_materno, correo, t_celular, curp,
    rel_hosp, dpm_esp, area_priv, ced_mcp, ced_esp, titulo_esp,
    f_solic_priv, f_sesion_com, inic_vig_priv, fin_vig_priv,
    estatus_medico, est_reg, estatus_proceso, estatus_auditoria,
    observaciones
) VALUES (
    'FOL-MED-002', 'EMP-1002', 'SOFIA', 'VILLARREAL', 'CANTU', 'villarreal.cantu@hospital.dev', '8115550102', 'VICS880615MNLRNT02',
    'BASE', 'DPM02', 'MEDICINA INTERNA', '8765432', '1098765', 'ESPECIALISTA EN MEDICINA INTERNA',
    '2026-02-10', '18/03/2026', NULL, NULL,
    'ACTIVO', 'REGISTRADO', 'EN_SESION', 'EN_REVISION',
    'Expediente validado por Calidad. Programado en orden del dia de la sesion del 18/03/2026.'
) ON CONFLICT (folio) DO UPDATE SET estatus_proceso = 'EN_SESION';

-- CASO 3: APROBADO / VIGENTE (Dr. Roberto Treviño Elizondo - EMP-1003 - DPM03 Pediatría)
INSERT INTO medicos (
    folio, id_empl, nombre, a_paterno, a_materno, correo, t_celular, curp,
    rel_hosp, dpm_esp, area_priv, ced_mcp, ced_esp, titulo_esp,
    f_solic_priv, f_sesion_com, inic_vig_priv, fin_vig_priv,
    estatus_medico, est_reg, estatus_proceso, estatus_auditoria,
    observaciones
) VALUES (
    'FOL-MED-003', 'EMP-1003', 'ROBERTO', 'TREVINO', 'ELIZONDO', 'trevino.elizondo@hospital.dev', '8115550103', 'TEER900110HNLRZB03',
    'BASE', 'DPM03', 'PEDIATRIA', '9876543', '2109876', 'PEDIATRA CERTIFICADO',
    '2025-11-15', '15/01/2026', '2026-01-15', '2028-01-15',
    'ACTIVO', 'REGISTRADO', 'VIGENTE', 'ACTUALIZADO',
    'Dictamen favorable emitido por unanimidad. Privilegios de alta especialidad neonatal avalados.'
) ON CONFLICT (folio) DO UPDATE SET estatus_proceso = 'VIGENTE';

-- CASO 4: PRE-REGISTRO / PENDIENTE DE EXPEDIENTE (Dra. Mariana Gómez De La Cruz - EMP-1004 - DPM04 Cardiología)
INSERT INTO candidatos (
    folio_candidato, curp, id_empl, f_solic_priv, a_paterno, a_materno, nombres,
    correo, telefono, relacion, dpm_solicitados, priv_sol, estatus
) VALUES (
    'FOL-CAND-004', 'GOCM920401MNLRRD04', 'EMP-1004', '2026-03-01', 'GOMEZ', 'DE LA CRUZ', 'MARIANA',
    'gomez.delacruz@hospital.dev', '8115550104', 'BASE', 'DPM04', 'ECOCARDIOGRAMA Y CATETERISMO', 'PRE_REGISTRO'
) ON CONFLICT (folio_candidato) DO NOTHING;

INSERT INTO medicos (
    folio, id_empl, nombre, a_paterno, a_materno, correo, t_celular, curp,
    rel_hosp, dpm_esp, area_priv, priv_sol,
    f_solic_priv, estatus_medico, est_reg, estatus_proceso, estatus_auditoria,
    observaciones
) VALUES (
    'FOL-MED-004', 'EMP-1004', 'MARIANA', 'GOMEZ', 'DE LA CRUZ', 'gomez.delacruz@hospital.dev', '8115550104', 'GOCM920401MNLRRD04',
    'BASE', 'DPM04', 'CARDIOLOGIA', 'DPM04-01-01, DPM04-02-01',
    '2026-03-01', 'CANDIDATO', 'PRE_REGISTRO', 'PENDIENTE_DOCUMENTOS', 'PENDIENTE',
    'Pre-registro en linea completado. Falta recepcion fisica y cotejo de cedula de subespecialidad.'
) ON CONFLICT (folio) DO UPDATE SET estatus_proceso = 'PENDIENTE_DOCUMENTOS';

-- CASO 5: EN REVISIÓN DE JEFATURA (Dr. Carlos Eduardo Fernández Luna - EMP-1005 - DPM01 Cirugía)
INSERT INTO candidatos (
    folio_candidato, curp, id_empl, f_solic_priv, a_paterno, a_materno, nombres,
    correo, telefono, relacion, dpm_solicitados, priv_sol, estatus
) VALUES (
    'FOL-CAND-005', 'FELC950816HNLRNS05', 'EMP-1005', '2026-02-20', 'FERNANDEZ', 'LUNA', 'CARLOS EDUARDO',
    'fernandez.luna@hospital.dev', '8115550105', 'EVENTUAL', 'DPM01', 'CIRUGIA GENERAL Y LAPAROSCOPIA', 'PRE_REGISTRO'
) ON CONFLICT (folio_candidato) DO NOTHING;

INSERT INTO medicos (
    folio, id_empl, nombre, a_paterno, a_materno, correo, t_celular, curp,
    rel_hosp, dpm_esp, area_priv, priv_sol,
    f_solic_priv, estatus_medico, est_reg, estatus_proceso, estatus_auditoria,
    observaciones
) VALUES (
    'FOL-MED-005', 'EMP-1005', 'CARLOS EDUARDO', 'FERNANDEZ', 'LUNA', 'fernandez.luna@hospital.dev', '8115550105', 'FELC950816HNLRNS05',
    'EVENTUAL', 'DPM01', 'CIRUGIA GENERAL', 'DPM01-01-01, DPM01-01-02, DPM01-02-01',
    '2026-02-20', 'CANDIDATO', 'PRE_REGISTRO', 'REVISION_JEFATURA', 'EN_REVISION',
    'Documentacion cotejada en Ventanilla SGC. En espera de la carta de aval y recomendacion del Jefe de Cirugia.'
) ON CONFLICT (folio) DO UPDATE SET estatus_proceso = 'REVISION_JEFATURA';

-- Detalle de privilegios asignados para los médicos aprobados
INSERT INTO registro_privilegios (folio, dpm, cod_dep, codigo_subcat, subcategoria, codigo_priv, privilegio, vig_priv, inic_vig_priv, fin_vig_priv)
VALUES
    ('FOL-MED-001', 'DPM01', 'DEP-CIR', 'DPM01-01', 'PROCEDIMIENTOS LAPAROSCOPICOS', 'DPM01-01-01', 'LAPAROSCOPIA DIAGNOSTICA Y TERAPEUTICA', 'AUTORIZADO', '2026-01-15', '2028-01-15'),
    ('FOL-MED-001', 'DPM01', 'DEP-CIR', 'DPM01-01', 'PROCEDIMIENTOS LAPAROSCOPICOS', 'DPM01-01-02', 'APENDICECTOMIA Y COLECISTECTOMIA LAPAROSCOPICA', 'AUTORIZADO', '2026-01-15', '2028-01-15'),
    ('FOL-MED-003', 'DPM03', 'DEP-PED', 'DPM03-01', 'URGENCIAS PEDIATRICAS', 'DPM03-01-01', 'REANIMACION CARDIOPULMONAR PEDIATRICA AVANZADA (PALS)', 'AUTORIZADO', '2026-01-15', '2028-01-15'),
    ('FOL-MED-003', 'DPM03', 'DEP-PED', 'DPM03-01', 'URGENCIAS PEDIATRICAS', 'DPM03-01-02', 'INTUBACION ENDOTRAQUEAL EN PACIENTES NEONATALES', 'AUTORIZADO', '2026-01-15', '2028-01-15')
ON CONFLICT DO NOTHING;

-- Registro de bitácora
INSERT INTO bitacora_auditoria (tipo_evento, usuario, detalle)
VALUES
    ('CARGA_SEED_DEV', 'SISTEMA_DEV', 'Carga inicial de 10 trabajadores y 5 solicitudes ficticias de privilegios medicos completada con exito.')
ON CONFLICT DO NOTHING;
