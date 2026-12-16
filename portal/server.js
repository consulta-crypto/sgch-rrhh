const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const express = require('express');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT || 4010);

const pool = new Pool({
  host: process.env.PGHOST || '127.0.0.1',
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE || 'hu_rrhh_sgc',
  user: process.env.PGUSER || 'usr_capacitacion',
  password: process.env.PGPASSWORD,
});

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function normalizarTermino(raw) {
  return String(raw || '').trim().replace(/^#/, '');
}

async function tieneTabla(schemaName, tableName) {
  const r = await pool.query(
    `SELECT 1 FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2 LIMIT 1`,
    [schemaName, tableName]
  );
  return r.rowCount > 0;
}

async function listarAreas() {
  const r = await pool.query(`
    SELECT
      a.codigo_area,
      a.titulo_area,
      COUNT(e.id_empleado)::int AS total_empleados
    FROM rrhh_maestro.areas a
    LEFT JOIN rrhh_maestro.empleados e ON e.codigo_area = a.codigo_area
    WHERE COALESCE(a.activa, TRUE) = TRUE
    GROUP BY a.codigo_area, a.titulo_area
    ORDER BY a.codigo_area ASC, a.titulo_area ASC
  `);
  return r.rows;
}

async function buscarCandidatos({ q = '', codigo_area = '' } = {}) {
  const cleanQ = normalizarTermino(q);
  const cleanArea = String(codigo_area || '').trim();

  if (!cleanQ && !cleanArea) {
    return [];
  }

  const params = [];
  const wheres = [];

  if (cleanArea) {
    params.push(cleanArea);
    wheres.push(`e.codigo_area = $${params.length}`);
  }

  if (cleanQ) {
    params.push(`%${cleanQ}%`);
    const pLike = `$${params.length}`;
    params.push(cleanQ);
    const pExact = `$${params.length}`;
    wheres.push(`(
      CAST(e.persona_id AS TEXT) = ${pExact}
      OR e.id_empleado ILIKE ${pLike}
      OR COALESCE(e.nombre_completo, '') ILIKE ${pLike}
      OR COALESCE(e.nombre, '') ILIKE ${pLike}
      OR COALESCE(e.apellido_paterno, '') ILIKE ${pLike}
      OR COALESCE(e.apellido_materno, '') ILIKE ${pLike}
      OR CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno) ILIKE ${pLike}
      OR EXISTS (
        SELECT 1 FROM rrhh_maestro.empleados_matriculas m
        WHERE (m.persona_id = e.persona_id OR m.id_empleado = e.id_empleado)
          AND m.id_empleado ILIKE ${pLike}
      )
    )`);
  }

  const limit = cleanArea && !cleanQ ? 150 : 40;
  params.push(limit);

  const r = await pool.query(`
    SELECT
      e.persona_id,
      e.id_empleado,
      COALESCE(e.nombre_completo, NULLIF(TRIM(CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)), ''), p.nombre) AS nombre_completo,
      e.codigo_dp,
      COALESCE(d.titulo_puesto, e.dp_titulo_original, 'Sin DP asignado') AS titulo_puesto,
      e.codigo_area,
      COALESCE(a.titulo_area, e.codigo_area, 'Sin área') AS titulo_area,
      e.turno,
      e.estatus_laboral,
      e.tipo_nomina,
      e.ubicacion_expediente
    FROM rrhh_maestro.empleados e
    LEFT JOIN rrhh_maestro.personas p ON p.persona_id = e.persona_id
    LEFT JOIN rrhh_maestro.areas a ON a.codigo_area = e.codigo_area
    LEFT JOIN rrhh_maestro.descripciones_puesto d ON d.codigo_dp = e.codigo_dp
    WHERE ${wheres.join(' AND ')}
    ORDER BY
      CASE WHEN COALESCE(e.estatus_laboral, '') = 'ACTIVO' THEN 0 ELSE 1 END,
      COALESCE(e.nombre_completo, e.id_empleado) ASC
    LIMIT $${params.length}
  `, params);

  return r.rows;
}

app.get('/api/health', async (req, res) => {
  try {
    const dbCheck = await pool.query(`
      SELECT
        current_database() AS base_datos,
        current_user AS usuario_bd,
        (SELECT COUNT(*)::int FROM rrhh_maestro.empleados) AS total_empleados,
        (SELECT COUNT(*)::int FROM evaluacion_desempeno.evaluaciones_folios) AS total_evaluaciones,
        (SELECT COUNT(*)::int FROM evaluacion_desempeno.planes_mejoramiento) AS total_pmid
    `);
    const hasCap = await tieneTabla('capacitacion', 'registros_capacitacion');
    const hasSalud = await tieneTabla('salud_seguridad', 'incapacidades_eventos');

    res.json({
      status: 'ok',
      puerto: PORT,
      db: dbCheck.rows[0],
      modulos_en_bd: {
        rrhh_maestro: true,
        evaluacion_desempeno: true,
        capacitacion: hasCap,
        salud_seguridad: hasSalud,
      },
    });
  } catch (err) {
    console.error('Error /api/health:', err);
    res.status(500).json({ status: 'error', error: err.message });
  }
});

app.get('/api/areas', async (req, res) => {
  try {
    const areas = await listarAreas();
    res.json({ ok: true, areas });
  } catch (err) {
    console.error('Error /api/areas:', err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/api/expediente/buscar', async (req, res) => {
  try {
    const resultados = await buscarCandidatos({
      q: req.query.q || '',
      codigo_area: req.query.codigo_area || '',
    });
    res.json({ ok: true, resultados });
  } catch (err) {
    console.error('Error /api/expediente/buscar:', err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get('/api/expediente/:identificador', async (req, res) => {
  const rawId = normalizarTermino(req.params.identificador);
  if (!rawId) {
    return res.status(400).json({ ok: false, error: 'Identificador vacío' });
  }

  try {
    const empRes = await pool.query(`
      SELECT
        e.*,
        p.nombre AS persona_nombre,
        p.apellido_paterno AS persona_apellido_paterno,
        p.apellido_materno AS persona_apellido_materno,
        a.titulo_area,
        a.jefe_nombre,
        d.titulo_puesto,
        d.version_dp,
        d.proposito_principal
      FROM rrhh_maestro.empleados e
      LEFT JOIN rrhh_maestro.personas p ON p.persona_id = e.persona_id
      LEFT JOIN rrhh_maestro.areas a ON a.codigo_area = e.codigo_area
      LEFT JOIN rrhh_maestro.descripciones_puesto d ON d.codigo_dp = e.codigo_dp
      WHERE e.id_empleado = $1
         OR CAST(e.persona_id AS TEXT) = $1
         OR EXISTS (
           SELECT 1 FROM rrhh_maestro.empleados_matriculas m
           WHERE m.id_empleado = $1
             AND (m.persona_id = e.persona_id OR m.id_empleado = e.id_empleado)
         )
      ORDER BY
        CASE WHEN e.id_empleado = $1 THEN 0 ELSE 1 END,
        CASE WHEN COALESCE(e.estatus_laboral, '') = 'ACTIVO' THEN 0 ELSE 1 END
      LIMIT 1
    `, [rawId]);

    if (empRes.rowCount === 0) {
      return res.status(404).json({ ok: false, error: 'Trabajador no encontrado en rrhh_maestro' });
    }

    const emp = empRes.rows[0];
    const personaId = emp.persona_id;
    const matriculaPrincipal = emp.id_empleado;

    const matriculasRes = await pool.query(`
      SELECT id, persona_id, id_empleado, tipo_nomina, fecha_ingreso, vigente, creado_en
      FROM rrhh_maestro.empleados_matriculas
      WHERE ($1::bigint IS NOT NULL AND persona_id = $1)
         OR id_empleado = $2
      ORDER BY vigente DESC NULLS LAST, creado_en DESC NULLS LAST, id DESC
    `, [personaId, matriculaPrincipal]);

    const matriculasLista = Array.from(new Set([
      matriculaPrincipal,
      ...matriculasRes.rows.map((r) => r.id_empleado).filter(Boolean),
    ]));

    const foliosRes = await pool.query(`
      SELECT
        id, folio, id_empleado, lote_id, codigo_dp, codigo_area,
        evaluado_por, actualizado_en, promedio_tecnico, promedio_ahv,
        promedio_ponderado, calificacion_global, candado_seguridad,
        motivo_candado, negativa_firma, fecha_retroalimentacion
      FROM evaluacion_desempeno.evaluaciones_folios
      WHERE id_empleado = ANY($1::text[])
      ORDER BY actualizado_en DESC NULLS LAST, id DESC
    `, [matriculasLista]);

    const inicialesRes = await pool.query(`
      SELECT
        id, folio_inicial, id_empleado, persona_id, codigo_dp, codigo_area,
        motivo, fecha_ingreso, fecha_limite, fecha_evaluacion,
        instructor_nombre, dom1_funciones_ok, dom2_normativa_ok,
        dom3_seguridad_epp_ok, dictamen, resolucion, fecha_proxima_eid_3m,
        actualizado_en
      FROM evaluacion_desempeno.evaluaciones_iniciales
      WHERE id_empleado = ANY($1::text[])
         OR ($2::bigint IS NOT NULL AND persona_id = $2)
      ORDER BY fecha_evaluacion DESC NULLS LAST, id DESC
    `, [matriculasLista, personaId]);

    const pmidRes = await pool.query(`
      SELECT
        id, folio_plan, folio_evaluacion, lote_id, id_empleado,
        codigo_dp, codigo_area, calificacion_letra, promedio_puntos,
        acciones_mejora, apoyo_requerido, plazo_dias, fecha_compromiso,
        responsable_seguimiento, estatus, motivo_disparo,
        fecha_limite_apertura, negativa_firma, fecha_retroalimentacion,
        actualizado_en
      FROM evaluacion_desempeno.planes_mejoramiento
      WHERE id_empleado = ANY($1::text[])
      ORDER BY actualizado_en DESC NULLS LAST, id DESC
    `, [matriculasLista]);

    const historialRes = await pool.query(`
      SELECT id, id_empleado, persona_id, detalle_cambio, motivo, usuario, creado_en
      FROM rrhh_maestro.historial_cambios_empleado
      WHERE ($1::bigint IS NOT NULL AND persona_id = $1)
         OR id_empleado = ANY($2::text[])
      ORDER BY creado_en DESC NULLS LAST, id DESC
      LIMIT 100
    `, [personaId, matriculasLista]);

    let capacitacionData = {
      habilitado: false,
      mensaje: 'Módulo de Capacitación (PG-03) listo para conectar al esquema capacitacion en hu_rrhh_sgc.',
      registros: [],
    };
    if (await tieneTabla('capacitacion', 'registros_capacitacion')) {
      const capRes = await pool.query(`
        SELECT * FROM capacitacion.registros_capacitacion
        WHERE id_empleado = ANY($1::text[]) OR ($2::bigint IS NOT NULL AND persona_id = $2)
        ORDER BY id DESC LIMIT 100
      `, [matriculasLista, personaId]);
      capacitacionData = { habilitado: true, mensaje: null, registros: capRes.rows };
    }

    const incapacidadesMov = historialRes.rows.filter((h) =>
      /incapacidad|baja|suspensi|exclusi|licencia|maternidad|riesgo|accidente|reincorpor/i.test(
        `${h.detalle_cambio || ''} ${h.motivo || ''}`
      )
    );
    let saludSeguridadData = {
      habilitado: false,
      mensaje: 'Módulo de Salud y Seguridad (PG-02) pendiente de esquema propio; se muestran incidencias/exclusiones registradas en RR. HH.',
      incapacidades: incapacidadesMov,
      eventos: [],
    };
    if (await tieneTabla('salud_seguridad', 'incapacidades_eventos')) {
      const salRes = await pool.query(`
        SELECT * FROM salud_seguridad.incapacidades_eventos
        WHERE id_empleado = ANY($1::text[]) OR ($2::bigint IS NOT NULL AND persona_id = $2)
        ORDER BY id DESC LIMIT 100
      `, [matriculasLista, personaId]);
      saludSeguridadData = { habilitado: true, mensaje: null, incapacidades: incapacidadesMov, eventos: salRes.rows };
    }

    res.json({
      ok: true,
      expediente: {
        empleado: emp,
        matriculas: matriculasRes.rows,
        evaluaciones: {
          folios: foliosRes.rows,
          iniciales: inicialesRes.rows,
          planes_mejora: pmidRes.rows,
        },
        capacitacion: capacitacionData,
        incapacidades_salud: saludSeguridadData,
        historial_movimientos: historialRes.rows,
      },
    });
  } catch (err) {
    console.error('Error /api/expediente/:identificador:', err);
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.patch('/api/expediente/:idEmpleado/ubicacion', async (req, res) => {
  const idEmp = normalizarTermino(req.params.idEmpleado);
  const ubicacion = String(req.body.ubicacion_expediente || '').trim();
  const usuario = String(req.body.usuario || 'SGC_PORTAL').trim() || 'SGC_PORTAL';
  if (!idEmp) return res.status(400).json({ ok: false, error: 'Matrícula inválida' });

  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const prevRes = await client.query(
      `SELECT id_empleado, persona_id, ubicacion_expediente FROM rrhh_maestro.empleados WHERE id_empleado = $1`,
      [idEmp]
    );
    if (prevRes.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ ok: false, error: 'Trabajador no encontrado' });
    }
    const prev = prevRes.rows[0];
    const updRes = await client.query(
      `UPDATE rrhh_maestro.empleados
       SET ubicacion_expediente = $1, updated_at = NOW()
       WHERE id_empleado = $2
       RETURNING id_empleado, persona_id, ubicacion_expediente`,
      [ubicacion || null, idEmp]
    );
    await client.query(
      `INSERT INTO rrhh_maestro.historial_cambios_empleado
         (id_empleado, persona_id, detalle_cambio, motivo, usuario, creado_en)
       VALUES ($1, $2, $3, $4, $5, NOW())`,
      [
        idEmp,
        prev.persona_id || null,
        `Ubicación de expediente: "${prev.ubicacion_expediente || 'Sin registrar'}" -> "${ubicacion || 'Sin registrar'}"`,
        'Actualización desde Portal SGC-RRHH',
        usuario,
      ]
    );
    await client.query('COMMIT');
    res.json({ ok: true, empleado: updRes.rows[0] });
  } catch (err) {
    if (client) {
      try { await client.query('ROLLBACK'); } catch (_) {}
    }
    console.error('Error PATCH ubicacion:', err);
    res.status(500).json({ ok: false, error: err.message });
  } finally {
    if (client) client.release();
  }
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Portal SGC-RRHH escuchando en http://0.0.0.0:${PORT}`);
});
