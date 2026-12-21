const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const express = require('express');
const { Pool } = require('pg');
const seg = require('./lib/seguridad');

const app = express();
const PORT = Number(process.env.PORT || 4010);

const pool = new Pool({
  host: process.env.PGHOST || '127.0.0.1',
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE || 'hu_rrhh_sgc',
  user: process.env.PGUSER || 'usr_capacitacion',
  password: process.env.PGPASSWORD,
});

app.disable('x-powered-by');
// Detrás de un proxy/túnel TLS definir TRUST_PROXY (n.º de saltos) para que req.ip sea el cliente real.
const TRUST_PROXY = process.env.TRUST_PROXY;
if (TRUST_PROXY && TRUST_PROXY !== 'false') {
  app.set('trust proxy', /^\d+$/.test(TRUST_PROXY) ? Number(TRUST_PROXY) : TRUST_PROXY === 'true' ? 1 : TRUST_PROXY);
}
app.use(seg.cabecerasSeguridad({ hsts: process.env.ENABLE_HSTS === 'true' }));
app.use(express.json({ limit: '16kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// --- C5: autenticación JWT compartida con el módulo de Evaluaciones ---
// El token lo emite Evaluaciones (/api/auth/login) firmado con el mismo JWT_SECRET (HS256).
const JWT_SECRET = process.env.JWT_SECRET || '';
const EVAL_API_URL = String(process.env.EVAL_API_URL || '').replace(/\/+$/, '');
const ROLES_PORTAL = new Set(['SUPER_ADMIN', 'CONSULTA_RRHH']);
// Escritura (p. ej. ubicación del expediente): solo SUPER_ADMIN. CONSULTA_RRHH es de solo lectura.
const ROLES_ESCRITURA = ['SUPER_ADMIN'];

const limiteLogin = seg.crearRateLimiter({
  ventanaMs: 15 * 60 * 1000, max: 10, mensaje: 'Demasiados intentos de inicio de sesión. Intenta más tarde.',
});
const limiteApi = seg.crearRateLimiter({ ventanaMs: 60 * 1000, max: 300 });
const limiteEscritura = seg.crearRateLimiter({
  ventanaMs: 60 * 1000, max: 30, clave: (req) => (req.usuario ? `u:${req.usuario.username}` : req.ip),
});

// Además de la firma, la sesión se confirma contra Evaluaciones (usuario activo y rol vigente), caché de 30 s.
const validarSesionRemota = seg.crearValidadorSesion({ baseUrl: EVAL_API_URL });

async function requerirSesion(req, res, next) {
  if (!JWT_SECRET) {
    return res.status(503).json({ ok: false, error: 'Portal sin JWT_SECRET configurado' });
  }
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
  if (!m) return res.status(401).json({ ok: false, error: 'Sesión requerida' });
  let payload;
  try {
    payload = seg.verificarJwtHS256(m[1], JWT_SECRET);
  } catch (_) {
    seg.bitacora('token_rechazado', { ip: req.ip, ruta: req.path });
    return res.status(401).json({ ok: false, error: 'Token inválido o expirado' });
  }
  if (!payload.username || !ROLES_PORTAL.has(payload.rol)) {
    seg.bitacora('rol_sin_acceso', { ip: req.ip, usuario: String(payload.username || '').slice(0, 64), rol: String(payload.rol || '').slice(0, 32) });
    return res.status(403).json({ ok: false, error: 'No tienes permisos para consultar expedientes' });
  }
  let vigente;
  try {
    vigente = await validarSesionRemota(m[1]);
  } catch (err) {
    console.error('Error validando sesión contra Evaluaciones:', err.codigo || err.message);
    return res.status(503).json({ ok: false, error: 'Servicio de autenticación no disponible' });
  }
  if (!vigente) {
    seg.bitacora('sesion_revocada', { ip: req.ip, usuario: String(payload.username).slice(0, 64) });
    return res.status(401).json({ ok: false, error: 'Sesión no válida' });
  }
  // El rol vigente en Evaluaciones manda sobre el del token.
  if (!ROLES_PORTAL.has(vigente.rol)) {
    seg.bitacora('rol_sin_acceso', { ip: req.ip, usuario: String(vigente.username).slice(0, 64), rol: String(vigente.rol || '').slice(0, 32) });
    return res.status(403).json({ ok: false, error: 'No tienes permisos para consultar expedientes' });
  }
  req.usuario = { id: payload.id, username: String(vigente.username), rol: vigente.rol };
  next();
}

app.post('/api/auth/login', limiteLogin, async (req, res) => {
  if (!EVAL_API_URL || !JWT_SECRET) {
    return res.status(503).json({ ok: false, error: 'Inicio de sesión no configurado en el portal' });
  }
  const body = req.body || {};
  try {
    const r = await fetch(`${EVAL_API_URL}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: String(body.username || ''), password: String(body.password || '') }),
      signal: AbortSignal.timeout(10000),
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      const status = (r.status === 400 || r.status === 401) ? r.status : 502;
      seg.bitacora('login_fallido', { ip: req.ip, usuario: String(body.username || '').slice(0, 64), estado: r.status });
      return res.status(status).json({ ok: false, error: d.error || 'No se pudo iniciar sesión' });
    }
    if (!d.token || !d.usuario || !ROLES_PORTAL.has(d.usuario.rol)) {
      seg.bitacora('login_rol_sin_acceso', { ip: req.ip, usuario: String(body.username || '').slice(0, 64) });
      return res.status(403).json({ ok: false, error: 'Tu rol no tiene acceso al portal de expedientes' });
    }
    seg.bitacora('login_ok', { ip: req.ip, usuario: String(body.username || '').slice(0, 64), rol: d.usuario.rol });
    res.json({ ok: true, token: d.token, usuario: d.usuario });
  } catch (err) {
    console.error('Error /api/auth/login:', err);
    res.status(502).json({ ok: false, error: 'Servicio de autenticación no disponible' });
  }
});

// Todo /api (salvo el login anterior) exige sesión válida.
app.use('/api', limiteApi, requerirSesion);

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
    res.status(500).json({ status: 'error', error: 'Error interno del servidor' });
  }
});

app.get('/api/areas', async (req, res) => {
  try {
    const areas = await listarAreas();
    res.json({ ok: true, areas });
  } catch (err) {
    console.error('Error /api/areas:', err);
    res.status(500).json({ ok: false, error: 'Error interno del servidor' });
  }
});

app.get('/api/expediente/buscar', async (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  const areaRaw = typeof req.query.codigo_area === 'string' ? req.query.codigo_area.trim() : '';
  if (q.length > 100) return res.status(400).json({ ok: false, error: 'Término de búsqueda demasiado largo' });
  const area = areaRaw ? seg.validarId(areaRaw) : '';
  if (areaRaw && !area) return res.status(400).json({ ok: false, error: 'Código de área inválido' });
  try {
    const resultados = await buscarCandidatos({ q, codigo_area: area });
    seg.bitacora('expediente_busqueda', { usuario: req.usuario.username, area: area || null, q_len: q.length, n: resultados.length });
    res.json({ ok: true, resultados });
  } catch (err) {
    console.error('Error /api/expediente/buscar:', err);
    res.status(500).json({ ok: false, error: 'Error interno del servidor' });
  }
});

app.get('/api/expediente/:identificador', async (req, res) => {
  const rawId = seg.validarId(normalizarTermino(req.params.identificador));
  if (!rawId) {
    return res.status(400).json({ ok: false, error: 'Identificador inválido' });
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
        SELECT id FROM capacitacion.registros_capacitacion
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
        SELECT id FROM salud_seguridad.incapacidades_eventos
        WHERE id_empleado = ANY($1::text[]) OR ($2::bigint IS NOT NULL AND persona_id = $2)
        ORDER BY id DESC LIMIT 100
      `, [matriculasLista, personaId]);
      saludSeguridadData = { habilitado: true, mensaje: null, incapacidades: incapacidadesMov, eventos: salRes.rows };
    }

    seg.bitacora('expediente_consulta', { usuario: req.usuario.username, id_empleado: matriculaPrincipal });
    res.json({
      ok: true,
      expediente: {
        empleado: seg.proyectarEmpleado(emp),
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
    res.status(500).json({ ok: false, error: 'Error interno del servidor' });
  }
});

app.patch('/api/expediente/:idEmpleado/ubicacion', seg.requerirRol(...ROLES_ESCRITURA), limiteEscritura, async (req, res) => {
  const idEmp = seg.validarId(normalizarTermino(req.params.idEmpleado));
  const val = seg.validarUbicacion(req.body && req.body.ubicacion_expediente);
  // C5: el usuario de auditoría sale del JWT autenticado, nunca del body.
  const usuario = req.usuario.username;
  if (!idEmp) return res.status(400).json({ ok: false, error: 'Matrícula inválida' });
  if (!val.ok) return res.status(400).json({ ok: false, error: val.error });
  const ubicacion = val.valor;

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
       SET ubicacion_expediente = $1, actualizado_en = NOW()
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
    seg.bitacora('ubicacion_actualizada', { usuario, id_empleado: idEmp });
    res.json({ ok: true, empleado: updRes.rows[0] });
  } catch (err) {
    if (client) {
      try { await client.query('ROLLBACK'); } catch (_) {}
    }
    console.error('Error PATCH ubicacion:', err);
    res.status(500).json({ ok: false, error: 'Error interno del servidor' });
  } finally {
    if (client) client.release();
  }
});

app.use((req, res) => {
  if (req.path.startsWith('/api')) return res.status(404).json({ ok: false, error: 'Recurso no encontrado' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Manejador global: nunca filtra trazas ni mensajes internos (p. ej. JSON malformado, cuerpo muy grande).
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err && (err.status === 400 || err.status === 413) ? err.status : 500;
  if (status === 500) console.error('Error no controlado:', err);
  res.status(status).json({
    ok: false,
    error: status === 400 ? 'Solicitud inválida' : status === 413 ? 'Solicitud demasiado grande' : 'Error interno del servidor',
  });
});

// Fail-fast: sin secretos válidos el portal no arranca (los valores nunca se imprimen).
function validarConfiguracion(env = process.env) {
  const faltas = [];
  if (!seg.secretoJwtValido(env.JWT_SECRET)) faltas.push(`JWT_SECRET (mínimo ${seg.MIN_LONGITUD_SECRETO} caracteres)`);
  if (!env.PGPASSWORD) faltas.push('PGPASSWORD');
  return faltas;
}

if (require.main === module) {
  const faltas = validarConfiguracion();
  if (faltas.length) {
    console.error(`Configuración inválida, el portal no arranca. Revisar: ${faltas.join(', ')}`);
    process.exit(1);
  }
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Portal SGC-RRHH escuchando en http://0.0.0.0:${PORT}`);
  });
}

module.exports = { app, pool, validarConfiguracion };
