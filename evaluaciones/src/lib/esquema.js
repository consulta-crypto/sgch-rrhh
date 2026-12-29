'use strict';
// El servicio NO crea, altera ni corrige nada al arrancar: el esquema y los datos base se aplican con las
// migraciones de ./migrations, ejecutadas por el propietario de los objetos. Aquí solo se lee el catálogo.

const REQUERIDO = {
  areas: ['codigo_area', 'titulo_area', 'jefe_nombre', 'activa', 'actualizado_en', 'correo_1', 'correo_2', 'correo_3'],
  empleados: ['id_empleado', 'persona_id', 'codigo_dp', 'codigo_area', 'tipo_nomina', 'excluido_evaluacion',
    'exclusion_manual', 'motivo_exclusion', 'tipo_exclusion', 'fecha_reincorporacion'],
  personas: ['persona_id', 'nombre_normalizado'],
  empleados_matriculas: ['persona_id', 'id_empleado', 'vigente'],
  usuarios: ['username', 'email', 'totp_activo'],
  lotes_evaluacion: ['id', 'titulo', 'activo', 'estatus', 'creado_en'],
  paquetes_area_enlaces: ['token', 'lote_id', 'codigo_area', 'activo'],
  evaluaciones_folios: ['folio', 'lote_id', 'negativa_firma'],
  evaluaciones_detalle: ['lote_id', 'id_empleado', 'codigo_actividad'],
  planes_mejoramiento: ['folio_plan', 'negativa_firma'],
  evaluaciones_iniciales: ['id', 'folio_inicial', 'id_empleado', 'persona_id', 'codigo_dp', 'codigo_area', 'motivo',
    'fecha_ingreso', 'fecha_limite', 'fecha_evaluacion', 'instructor_nombre', 'dom1_funciones_ok', 'dom1_evidencia',
    'dom2_normativa_ok', 'dom2_metodo', 'dom2_evidencia', 'dom3_seguridad_epp_ok', 'dom3_evidencia', 'dictamen',
    'resolucion', 'fecha_proxima_eid_3m', 'observaciones', 'negativa_firma', 'fecha_retroalimentacion',
    'testigo1_nombre', 'testigo2_nombre', 'creado_por', 'creado_en'],
  empleado_fea_asignadas: ['id_empleado', 'codigo_actividad'],
  empleado_perfil_actividades: ['id_empleado', 'incluida'],
};

/** Devuelve la lista de tablas o columnas faltantes, resueltas por search_path. Solo SELECT. */
async function faltantesDeEsquema(db) {
  const faltan = [];
  for (const [tabla, columnas] of Object.entries(REQUERIDO)) {
    const r = await db.query(
      `SELECT attname FROM pg_attribute
       WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped`,
      [tabla]
    );
    if (!r.rows.length) { faltan.push(tabla); continue; }
    const hay = new Set(r.rows.map((f) => f.attname));
    for (const c of columnas) if (!hay.has(c)) faltan.push(`${tabla}.${c}`);
  }
  return faltan;
}

module.exports = { REQUERIDO, faltantesDeEsquema };
