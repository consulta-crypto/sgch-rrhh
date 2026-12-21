const crypto = require('crypto');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const pool = require('./db');
const seg = require('./lib/seguridad');
const { verificarToken, requerirRol, firmarToken } = require('./middleware/auth');

process.on('unhandledRejection', (err) => console.error('[UNHANDLED_REJECTION]', err));

const app = express();
app.disable('x-powered-by');
// Detrás de un proxy/túnel TLS definir TRUST_PROXY (n.º de saltos) para que req.ip sea el cliente real.
const TRUST_PROXY = process.env.TRUST_PROXY;
if (TRUST_PROXY && TRUST_PROXY !== 'false') {
  const saltos = /^\d+$/.test(TRUST_PROXY) ? Number(TRUST_PROXY) : null;
  app.set('trust proxy', saltos ?? (TRUST_PROXY === 'true' ? 1 : TRUST_PROXY));
}
app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: seg.CSP_DIRECTIVAS },
  strictTransportSecurity: process.env.ENABLE_HSTS === 'true',
}));
app.use(cors(seg.corsOpciones()));
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });
// Límites de body: la importación de CSV de plantilla es la única que necesita más.
app.use('/api/empleados/importar-csv', express.json({ limit: '8mb' }));
app.use(express.json({ limit: '2mb' }));

// Rate limiting: endpoints públicos por token de paquete; el login usa bloqueo por fallos (más abajo).
const limitePublico = seg.crearRateLimiter({ ventanaMs: 60 * 1000, max: 300 });
app.use('/api/public', limitePublico);
const LIMITE_FALLOS_USUARIO = seg.crearLimiteFallos({ max: 8, ventanaMs: 15 * 60 * 1000 });
const LIMITE_FALLOS_IP = seg.crearLimiteFallos({ max: 100, ventanaMs: 15 * 60 * 1000 });
const LIMITE_REAUTH = seg.crearLimiteFallos({ max: 5, ventanaMs: 15 * 60 * 1000 });
app.use((req, res, next) => {
  if (req.path === '/' || req.path.endsWith('.html')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  }
  next();
});
app.use(express.static(path.join(__dirname, '../public')));


async function migrarMatriculaPersona(client, actual, nuevoId, patchObj, empCols, motivo, usuario) {
  const idAnt = String(actual.id_empleado);
  const dup = await client.query('SELECT id_empleado FROM empleados WHERE id_empleado = $1', [nuevoId]);
  if (dup.rows.length) throw new seg.ErrorNegocio(`El número de empleado "${nuevoId}" ya pertenece a otro trabajador activo.`);
  const nuevoReg = { ...actual, ...patchObj, id_empleado: nuevoId };
  const cols = Object.keys(nuevoReg).filter((k) => empCols.has(k) && k !== 'updated_at');
  const vals = cols.map((k) => nuevoReg[k]);
  await client.query(`INSERT INTO empleados (${cols.join(', ')}) VALUES (${vals.map((_, i) => `$${i + 1}`).join(', ')})`, vals);
  await client.query('UPDATE evaluaciones_folios SET id_empleado = $1 WHERE id_empleado = $2', [nuevoId, idAnt]);
  await client.query('UPDATE evaluaciones_detalle SET id_empleado = $1 WHERE id_empleado = $2', [nuevoId, idAnt]);
  await client.query('UPDATE historial_cambios_empleado SET id_empleado = $1, persona_id = $2 WHERE id_empleado = $3', [nuevoId, actual.persona_id, idAnt]);
  await client.query('DELETE FROM empleados WHERE id_empleado = $1', [idAnt]);
  const fAnt = actual.fecha_ingreso ? String(actual.fecha_ingreso).slice(0, 10) : null;
  const fNue = nuevoReg.fecha_ingreso ? String(nuevoReg.fecha_ingreso).slice(0, 10) : null;
  await client.query(
    `INSERT INTO empleados_matriculas (persona_id, id_empleado, tipo_nomina, fecha_ingreso, vigente)
     VALUES ($1, $2, $3, $4, FALSE) ON CONFLICT (id_empleado) DO UPDATE SET vigente = FALSE, actualizado_en = NOW()`,
    [actual.persona_id, idAnt, actual.tipo_nomina || null, fAnt]
  );
  await client.query(
    `INSERT INTO empleados_matriculas (persona_id, id_empleado, tipo_nomina, fecha_ingreso, vigente)
     VALUES ($1, $2, $3, $4, TRUE) ON CONFLICT (id_empleado) DO UPDATE
     SET persona_id = EXCLUDED.persona_id, tipo_nomina = COALESCE(EXCLUDED.tipo_nomina, empleados_matriculas.tipo_nomina),
         fecha_ingreso = COALESCE(EXCLUDED.fecha_ingreso, empleados_matriculas.fecha_ingreso), vigente = TRUE, actualizado_en = NOW()`,
    [actual.persona_id, nuevoId, nuevoReg.tipo_nomina || null, fNue]
  );
  await client.query(
    `INSERT INTO historial_cambios_empleado (id_empleado, persona_id, detalle_cambio, motivo, usuario) VALUES ($1, $2, $3, $4, $5)`,
    [nuevoId, actual.persona_id, `Transición CONTRATO → BASE: Matrícula ${idAnt} (Ing: ${fAnt || 'N/D'}) -> ${nuevoId} (Ing: ${fNue || 'N/D'})`, motivo, usuario]
  );
}

let tablasSoporteListas = false;
let __promise_asegurarTablasSoporte = null;
async function asegurarTablasSoporte() {
  if (tablasSoporteListas) return;
  if (__promise_asegurarTablasSoporte) return __promise_asegurarTablasSoporte;
  __promise_asegurarTablasSoporte = (async () => {
    try {
      await pool.query(`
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
      `);

      await pool.query(`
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
      `);

      await pool.query(`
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

        UPDATE areas
        SET titulo_area = TRIM(REGEXP_REPLACE(titulo_area, '^(?:Jef[ea]|Coordinador(?:a)?|Encargad[oa])\\s+(?:Provisional\\s+)?(?:del\\s+Departamento\\s+de|del\\s+Servicio\\s+de|de)\\s+', '', 'i'))
        WHERE titulo_area ~* '^(?:Jef[ea]|Coordinador(?:a)?|Encargad[oa])\\s+(?:Provisional\\s+)?(?:del\\s+Departamento\\s+de|del\\s+Servicio\\s+de|de)\\s+';
      `);

      await pool.query(`
        UPDATE empleados SET persona_id = nextval('empleados_persona_id_seq') WHERE persona_id IS NULL;

        INSERT INTO personas (persona_id, nombre, apellido_paterno, apellido_materno, nombre_normalizado)
        SELECT DISTINCT ON (e.persona_id)
          e.persona_id,
          COALESCE(NULLIF(TRIM(e.nombre), ''), SPLIT_PART(COALESCE(e.nombre_completo, 'SIN NOMBRE'), ' ', 1)),
          e.apellido_paterno,
          e.apellido_materno,
          UPPER(REGEXP_REPLACE(TRIM(COALESCE(
            NULLIF(CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno), ''),
            e.nombre_completo,
            e.id_empleado
          )), '\\s+', ' ', 'g'))
        FROM empleados e
        WHERE e.persona_id IS NOT NULL
        ON CONFLICT (persona_id) DO NOTHING;

        SELECT setval(
          'empleados_persona_id_seq',
          GREATEST(
            COALESCE((SELECT MAX(persona_id) FROM personas), 0),
            COALESCE((SELECT MAX(persona_id) FROM empleados), 0),
            1
          ),
          TRUE
        );
      `);

      await pool.query(`
        UPDATE empleados SET persona_id = nextval('empleados_persona_id_seq') WHERE persona_id IS NULL;

        INSERT INTO empleados_matriculas (persona_id, id_empleado, tipo_nomina, fecha_ingreso, vigente)
        SELECT e.persona_id, e.id_empleado, e.tipo_nomina, e.fecha_ingreso, TRUE
        FROM empleados e WHERE e.persona_id IS NOT NULL
        ON CONFLICT (id_empleado) DO NOTHING;

        UPDATE historial_cambios_empleado h SET persona_id = e.persona_id
        FROM empleados e WHERE h.persona_id IS NULL AND h.id_empleado = e.id_empleado;
      `);

      tablasSoporteListas = true;
    } catch (err) {
      console.warn('[asegurarTablasSoporte] Advertencia DDL (no bloqueante):', err.message);
      tablasSoporteListas = true;
    }
  })();
  return __promise_asegurarTablasSoporte;
}
// Preparación de esquema al arrancar. Antes se ejecutaba al importar el módulo; ahora solo cuando
// el servicio arranca (require.main === module), para que importar el módulo (pruebas) no abra conexiones a la BD.
function inicializarEsquemaAlArrancar() {
    Promise.resolve().catch(() => {});
    pool.query("INSERT INTO descripciones_puesto (codigo_dp, titulo_puesto, version_dp, activo) VALUES ('DP_PEND', 'PENDIENTE DE ASIGNAR', '1.0', TRUE) ON CONFLICT (codigo_dp) DO NOTHING").catch(() => {});
    pool.query(`

      UPDATE empleados SET excluido_evaluacion = TRUE WHERE UPPER(COALESCE(codigo_dp, '')) LIKE 'DPM%' AND excluido_evaluacion = FALSE;
    `).catch(() => {});
    asegurarTablasSoporte().catch(() => {});
    asegurarTablaPerfilActividades().catch(() => {});
    asegurarTablaFeaAsignadas().catch(() => {});
    asegurarTablasFase2().catch(() => {});
}

function incrementarVersionTexto(versionActual) {
  const txt = String(versionActual || '').trim();
  const match = txt.match(/^(\d+)\.(\d+)$/);
  if (match) {
    const mayor = Number(match[1]);
    const menor = Number(match[2]) + 1;
    return `${mayor}.${menor}`;
  }
  const numMatch = txt.match(/(\d+)/);
  if (numMatch) {
    return `1.${Number(numMatch[1]) + 1}`;
  }
  return '1.1';
}

async function avanzarVersionYRegistrar(client, codigoDp, tipoCambio, detalleCambio, usuario) {
  const dpRes = await client.query(
    'SELECT version_dp FROM descripciones_puesto WHERE codigo_dp = $1 FOR UPDATE',
    [codigoDp]
  );
  if (!dpRes.rows.length) return null;

  const actual = dpRes.rows[0].version_dp;
  const nuevaVersion = actual ? incrementarVersionTexto(actual) : '1.0';

  await client.query(
    'UPDATE descripciones_puesto SET version_dp = $1 WHERE codigo_dp = $2',
    [nuevaVersion, codigoDp]
  );

  await client.query(
    `INSERT INTO historial_versiones_dp
       (codigo_dp, version_dp, tipo_cambio, detalle_cambio, usuario)
     VALUES ($1, $2, $3, $4, $5)`,
    [codigoDp, nuevaVersion, tipoCambio, detalleCambio, usuario || 'sistema']
  );

  return nuevaVersion;
}

async function calcularSiguienteCodigoDp(dbClient = pool) {
  const res = await dbClient.query('SELECT codigo_dp FROM descripciones_puesto');
  let maxNum = 0;
  let maxPad = 3;

  for (const row of res.rows) {
    const raw = String(row.codigo_dp || '').trim().toUpperCase();
    const match = raw.match(/^DP[-_]?(\d+)$/);
    if (match) {
      const numStr = match[1];
      const val = Number(numStr);
      if (!Number.isNaN(val) && val > maxNum) {
        maxNum = val;
        maxPad = Math.max(3, numStr.length);
      }
    }
  }

  const siguiente = maxNum + 1;
  return `DP${String(siguiente).padStart(maxPad, '0')}`;
}

function normalizarTextoComparacion(txt) {
  return String(txt || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .replace(/\s+/g, ' ');
}

function resolverCodigoDpPorTitulo(dpTituloRaw, catalogoDp) {
  const normInput = normalizarTextoComparacion(dpTituloRaw);
  if (!normInput) return { codigo_dp: '', metodo: null, candidatos: [] };

  const exactos = catalogoDp.filter((item) => item.titulo_norm === normInput);
  if (exactos.length === 1) {
    return { codigo_dp: exactos[0].codigo_dp, metodo: 'EXACTO', candidatos: exactos };
  }
  if (exactos.length > 1) {
    return { codigo_dp: '', metodo: 'AMBIGUO_EXACTO', candidatos: exactos };
  }

  const contenidos = catalogoDp.filter(
    (item) =>
      item.titulo_norm.length >= 6 &&
      (item.titulo_norm.includes(normInput) || normInput.includes(item.titulo_norm))
  );
  if (contenidos.length === 1) {
    return { codigo_dp: contenidos[0].codigo_dp, metodo: 'PARCIAL_UNICO', candidatos: contenidos };
  }
  if (contenidos.length > 1) {
    return { codigo_dp: '', metodo: 'AMBIGUO_PARCIAL', candidatos: contenidos };
  }

  return { codigo_dp: '', metodo: 'SIN_COINCIDENCIA', candidatos: [] };
}


function resolverAliasDp(dpTituloRaw, catalogoDp) {
  const norm = normalizarTextoComparacion(dpTituloRaw);
  if (!norm) return null;

  if (norm.includes('trabajadora social') || norm.includes('trabajador social')) {
    const m = catalogoDp.find((c) => c.titulo_norm.includes('trabajo social') || c.titulo_norm.includes('trabajador social') || c.titulo_norm.includes('trabajadora social'));
    if (m) return { codigo_dp: m.codigo_dp, metodo: 'ALIAS_TRABAJO_SOCIAL', candidatos: [m] };
  }

  if (norm.includes('rehabilitacion')) {
    const m = catalogoDp.find((c) => c.titulo_norm.includes('rehabilitacion') && (c.titulo_norm.includes('tecnico') || c.titulo_norm.includes('terap')))
           || catalogoDp.find((c) => c.titulo_norm.includes('rehabilitacion'));
    if (m) return { codigo_dp: m.codigo_dp, metodo: 'ALIAS_REHABILITACION', candidatos: [m] };
  }

  if (norm.includes('preparacion de alimentos')) {
    const m = catalogoDp.find((c) => c.titulo_norm.includes('nutricion') && c.titulo_norm.includes('tecnico'))
           || catalogoDp.find((c) => c.titulo_norm.includes('nutricion'));
    if (m) return { codigo_dp: m.codigo_dp, metodo: 'ALIAS_NUTRICION', candidatos: [m] };
  }

  return null;
}

    function normalizarFechaIngreso(rawFecha) {
  const val = String(rawFecha || '').trim();
  if (!val) return null;
  const dmy = val.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/);
  if (dmy) {
    const dd = dmy[1].padStart(2, '0');
    const mm = dmy[2].padStart(2, '0');
    const yyyy = dmy[3];
    return `${yyyy}-${mm}-${dd}`;
  }
  return val;
}

function parsearCsvTexto(csvText) {
  const clean = String(csvText || '').replace(/^\uFEFF/, '').trim();
  if (!clean) return { headers: [], rows: [] };

  const lines = clean.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (!lines.length) return { headers: [], rows: [] };

  const firstLine = lines[0];
  const delim =
    (firstLine.match(/;/g) || []).length > (firstLine.match(/,/g) || []).length ? ';' : ',';

  const splitRow = (line) => {
    const out = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === delim && !inQuotes) {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };

  const normKey = (h) =>
    String(h || '')
      .toLowerCase()
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .replace(/[^a-z0-9]+/g, '_')
      .replace(/^_|_$/g, '');

  const rawHeaders = splitRow(lines[0]);
  const headers = rawHeaders.map(normKey);
  const rows = [];

  for (let r = 1; r < lines.length; r++) {
    const vals = splitRow(lines[r]);
    const obj = {};
    headers.forEach((h, idx) => {
      if (h) obj[h] = vals[idx] !== undefined ? String(vals[idx]).trim() : '';
    });
    rows.push({ fila: r + 1, data: obj });
  }

  return { headers, rows };
}

function extraerCampo(data, aliases) {
  for (const k of aliases) {
    if (data[k] !== undefined && String(data[k]).trim() !== '') {
      return String(data[k]).trim();
    }
  }
  return '';
}


function sumarDiasHabilesIso(fechaBase, diasHabiles) {
  const d = fechaBase ? new Date(fechaBase) : new Date();
  let n = 0;
  while (n < diasHabiles) {
    d.setDate(d.getDate() + 1);
    const day = d.getDay();
    if (day !== 0 && day !== 6) n++;
  }
  return d.toISOString().slice(0, 10);
}

function calcularResumen8020Backend(items, ahvItems) {
  const pts = { S: 100, A: 90, B: 80, C: 70, D: 60 };
  let sumaTec = 0, nTec = 0, actD = 0, actC = 0;
  for (const it of (Array.isArray(items) ? items : [])) {
    const h = String(it.calificacion_habilidades || '').trim().toUpperCase();
    const c = String(it.calificacion_conocimientos || '').trim().toUpperCase();
    const r = String(it.calificacion_resultados || '').trim().toUpperCase();
    if (pts[h] && pts[c] && pts[r]) {
      sumaTec += (pts[h] + pts[c] + pts[r]) / 3;
      nTec++;
    }
    const tieneD = (h === 'D' || c === 'D' || r === 'D');
    const tieneC = (h === 'C' || c === 'C' || r === 'C');
    if (tieneD) actD++;
    else if (tieneC) actC++;
  }
  let sumaAhv = 0, nAhv = 0;
  const ahvLimpio = [];
  for (const a of (Array.isArray(ahvItems) ? ahvItems : [])) {
    const cal = String(a.calificacion || '').trim().toUpperCase();
    if (pts[cal]) {
      sumaAhv += pts[cal];
      nAhv++;
    }
    ahvLimpio.push({
      codigo: String(a.codigo || '').trim(),
      nombre: String(a.nombre || '').trim(),
      calificacion: pts[cal] ? cal : null,
      observacion: String(a.observacion || '').trim() || null
    });
  }
  const promTec = nTec ? Number((sumaTec / nTec).toFixed(2)) : null;
  const promAhv = nAhv ? Number((sumaAhv / nAhv).toFixed(2)) : null;
  const promPond = (promTec !== null && promAhv !== null)
    ? Number((promTec * 0.80 + promAhv * 0.20).toFixed(2))
    : promTec;
  const letra = promPond === null ? null
    : promPond >= 95 ? 'S'
    : promPond >= 85 ? 'A'
    : promPond >= 75 ? 'B'
    : promPond >= 65 ? 'C' : 'D';
  const candado = (actD >= 1) || (actC >= 2);
  let motivo = null;
  if (actD >= 1 && actC >= 2) motivo = actD + ' actividad(es) técnica(s) en D y ' + actC + ' en C';
  else if (actD >= 1) motivo = actD + ' actividad(es) técnica(s) en nivel crítico D';
  else if (actC >= 2) motivo = actC + ' actividades técnicas en nivel C';
  return {
    ahv_detalle: ahvLimpio,
    promedio_tecnico: promTec,
    promedio_ahv: promAhv,
    promedio_ponderado: promPond,
    calificacion_global: letra,
    candado_seguridad: candado,
    motivo_candado: motivo
  };
}

function letraAPuntos(letra) {
  const map = { S: 100, A: 90, B: 80, C: 70, D: 60 };
  return map[String(letra || '').trim().toUpperCase()] ?? null;
}

function puntosALetra(promedio) {
  if (promedio === null || Number.isNaN(promedio)) return 'Sin calificar';
  if (promedio >= 95) return 'S';
  if (promedio >= 85) return 'A';
  if (promedio >= 75) return 'B';
  if (promedio >= 65) return 'C';
  return 'D';
}

app.get('/api/health', async (req, res) => {
  try {
    const r = await pool.query('SELECT COUNT(*) AS total_dp FROM descripciones_puesto');
    res.json({ status: 'ok', puestos_cargados: Number(r.rows[0].total_dp) });
  } catch (err) {
    console.error('[GET /api/health]', err);
    res.status(500).json({ status: 'error' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const cred = seg.validarCredenciales(req.body);
  if (!cred.ok) {
    return res.status(400).json({ error: cred.error });
  }
  const { username, password } = cred;
  const claveUsuario = `u:${username.toLowerCase()}`;
  const claveIp = `ip:${req.ip}`;

  const espera = Math.max(LIMITE_FALLOS_USUARIO.bloqueado(claveUsuario), LIMITE_FALLOS_IP.bloqueado(claveIp));
  if (espera > 0) {
    seg.bitacora('login_bloqueado', { ip: req.ip, usuario: username.slice(0, 64) });
    res.set('Retry-After', String(espera));
    return res.status(429).json({ error: 'Demasiados intentos fallidos. Intenta más tarde.' });
  }

  try {
    const result = await pool.query(
      'SELECT id, username, password_hash, nombre_completo, rol, activo FROM usuarios WHERE username = $1',
      [username]
    );
    const user = result.rows[0];

    // Siempre se ejecuta bcrypt (contra un hash falso si el usuario no existe o está inactivo):
    // el tiempo de respuesta no revela si el usuario existe.
    const valida = await seg.compararConstante(password, user && user.activo ? user.password_hash : null);
    if (!valida) {
      LIMITE_FALLOS_USUARIO.fallo(claveUsuario);
      LIMITE_FALLOS_IP.fallo(claveIp);
      seg.bitacora('login_fallido', { ip: req.ip, usuario: username.slice(0, 64) });
      return res.status(401).json({ error: 'Credenciales inválidas' });
    }
    LIMITE_FALLOS_USUARIO.exito(claveUsuario);

    // Re-hash transparente a coste 12 cuando el hash almacenado es más débil (best effort).
    if (seg.necesitaRehash(user.password_hash)) {
      try {
        const nuevo = await seg.hashear(password);
        await pool.query('UPDATE usuarios SET password_hash = $1 WHERE id = $2', [nuevo, user.id]);
        seg.bitacora('password_rehash', { usuario: username.slice(0, 64) });
      } catch (e) {
        console.error('[POST /api/auth/login] re-hash fallido:', e);
      }
    }

    await pool.query('UPDATE usuarios SET ultimo_acceso = NOW() WHERE id = $1', [user.id]);
    seg.bitacora('login_ok', { ip: req.ip, usuario: username.slice(0, 64), rol: user.rol });

    // HS256 fijado, emisor y vida corta (4 h); la validez real se confirma en BD en cada petición.
    const token = firmarToken(user);

    res.json({
      token,
      usuario: {
        id: user.id,
        username: user.username,
        nombre_completo: user.nombre_completo,
        rol: user.rol,
      },
    });
  } catch (err) {
    console.error('[POST /api/auth/login]', err);
    res.status(500).json({ error: 'Error interno en login' });
  }
});

// Confirma que el token sigue siendo válido (usuario activo y rol vigente en BD). Útil para que otros
// módulos (p. ej. el portal) validen la sesión en lugar de confiar solo en la firma.
app.get('/api/auth/sesion', verificarToken, (req, res) => {
  res.json({ ok: true, usuario: { id: req.usuario.id, username: req.usuario.username, rol: req.usuario.rol } });
});

app.get(
  '/api/areas',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    try {
      const result = await pool.query(
        'SELECT codigo_area, titulo_area, jefe_nombre FROM areas WHERE activa = TRUE OR activa IS NULL ORDER BY codigo_area'
      );
      res.json(result.rows);
    } catch (err) {
      try {
        const fallback = await pool.query('SELECT codigo_area, titulo_area FROM areas ORDER BY codigo_area');
        res.json(fallback.rows);
      } catch (e2) {
        console.error('[GET /api/areas]', e2);
        res.status(500).json({ error: seg.msgCliente(e2) });
      }
    }
  }
);

app.get(
  '/api/lotes',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    try {
      const r = await pool.query('SELECT * FROM lotes_evaluacion ORDER BY 1 DESC');
      const lotes = r.rows.map((row) => ({
        ...row,
        id: row.id !== undefined ? String(row.id) : '',
        titulo: row.titulo || row.nombre_lote || row.descripcion || `Corte #${row.id || ''}`,
      }));
      res.json(lotes);
    } catch (_) {
      res.json([]);
    }
  }
);

app.get(
  '/api/puestos',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    try {
      const result = await pool.query(
        'SELECT codigo_dp, titulo_puesto, version_dp FROM descripciones_puesto WHERE activo = TRUE ORDER BY codigo_dp'
      );
      res.json(result.rows);
    } catch (err) {
      console.error('[GET /api/puestos]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.get(
  '/api/puestos/siguiente-codigo',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'JEFE_SERVICIO'),
  async (req, res) => {
    try {
      const siguiente_codigo = await calcularSiguienteCodigoDp(pool);
      res.json({ siguiente_codigo });
    } catch (err) {
      console.error('[GET /api/puestos/siguiente-codigo]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.post(
  '/api/puestos',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'JEFE_SERVICIO'),
  async (req, res) => {
    const { codigo_dp, titulo_puesto, proposito_principal, perfiles_asignados } = req.body;
    const tituloLimpio = String(titulo_puesto || '').trim();

    if (!tituloLimpio) {
      return res.status(400).json({ error: 'El título del puesto es obligatorio' });
    }

    let client;
    try {
      client = await pool.connect();
      await asegurarTablasSoporte();
      await client.query('BEGIN');

      let codigoLimpio = String(codigo_dp || '').trim().toUpperCase();
      if (!codigoLimpio) {
        codigoLimpio = await calcularSiguienteCodigoDp(client);
      }

      const dup = await client.query(
        'SELECT codigo_dp FROM descripciones_puesto WHERE codigo_dp = $1',
        [codigoLimpio]
      );
      if (dup.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(409).json({ error: `El código de puesto "${codigoLimpio}" ya existe` });
      }

      const versionInicial = '1.0';
      await client.query(
        `INSERT INTO descripciones_puesto
           (codigo_dp, titulo_puesto, version_dp, proposito_principal, perfiles_asignados, activo)
         VALUES ($1, $2, $3, $4, $5, TRUE)`,
        [
          codigoLimpio,
          tituloLimpio,
          versionInicial,
          String(proposito_principal || '').trim() || null,
          String(perfiles_asignados || '').trim() || null,
        ]
      );

      const fcBase = `${codigoLimpio}-FC01`;
      await client.query(
        `INSERT INTO dp_funciones (codigo_dp, codigo_funcion, descripcion, estatus_aprobacion)
         VALUES ($1, $2, $3, 'APROBADA')`,
        [codigoLimpio, fcBase, `Función clave ${fcBase}`]
      );

      await client.query(
        `INSERT INTO historial_versiones_dp
           (codigo_dp, version_dp, tipo_cambio, detalle_cambio, usuario)
         VALUES ($1, $2, 'CREACION_DP', $3, $4)`,
        [codigoLimpio, versionInicial, `Creación inicial del puesto ${codigoLimpio}: ${tituloLimpio}`, req.usuario.username]
      );

      await client.query('COMMIT');
      res.status(201).json({
        codigo_dp: codigoLimpio,
        titulo_puesto: tituloLimpio,
        version_dp: versionInicial,
      });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[POST /api/puestos]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.get(
  '/api/puestos/:codigo_dp',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const { codigo_dp } = req.params;
    const codigoArea = (req.query.codigo_area || '').trim();
    try {
      const puestoRes = await pool.query(
        'SELECT * FROM descripciones_puesto WHERE codigo_dp = $1',
        [codigo_dp]
      );
      if (!puestoRes.rows.length) {
        return res.status(404).json({ error: 'Puesto no encontrado' });
      }

      const funcRes = await pool.query(
        `SELECT id, codigo_funcion, descripcion, estatus_aprobacion
         FROM dp_funciones
         WHERE codigo_dp = $1
         ORDER BY codigo_funcion, id`,
        [codigo_dp]
      );

      const actRes = await pool.query(
        `SELECT id, funcion_id, codigo_actividad, descripcion, estatus_aprobacion
         FROM dp_actividades
         WHERE codigo_dp = $1 AND activa = TRUE
         ORDER BY codigo_actividad, id`,
        [codigo_dp]
      );

      let areaActRows = [];
      if (codigoArea) {
        const areaRes = await pool.query(
          `SELECT id, funcion_id, codigo_funcion, codigo_actividad, codigo_area, descripcion, estatus_aprobacion
           FROM area_dp_actividades
           WHERE codigo_dp = $1 AND codigo_area = $2 AND activa = TRUE AND estatus_aprobacion <> 'RECHAZADA'
           ORDER BY codigo_actividad, id`,
          [codigo_dp, codigoArea]
        );
        areaActRows = areaRes.rows;
      }

      const ccRes = await pool.query(
        `SELECT id, actividad_id, codigo_actividad, descripcion_anterior, descripcion_propuesta, justificacion, solicitado_por, estatus, creado_en
         FROM control_cambios_dp
         WHERE codigo_dp = $1
         ORDER BY id DESC`,
        [codigo_dp]
      );

      const histRes = await pool.query(
        `SELECT id, codigo_dp, version_dp, tipo_cambio, detalle_cambio, usuario, creado_en
         FROM historial_versiones_dp
         WHERE codigo_dp = $1
         ORDER BY id DESC`,
        [codigo_dp]
      );

      let areasAsociadas = [];
      try {
        const empAreasRes = await pool.query(
          `SELECT e.codigo_area, a.titulo_area, COUNT(*)::int AS total_empleados
           FROM empleados e
           LEFT JOIN areas a ON a.codigo_area = e.codigo_area
           WHERE e.codigo_dp = $1 AND e.codigo_area IS NOT NULL AND TRIM(e.codigo_area) <> ''
           GROUP BY e.codigo_area, a.titulo_area
           ORDER BY e.codigo_area`,
          [codigo_dp]
        );
        areasAsociadas = empAreasRes.rows;
      } catch (_) {
        areasAsociadas = [];
      }

      const actPorFuncion = {};
      for (const row of actRes.rows) {
        if (!actPorFuncion[row.funcion_id]) actPorFuncion[row.funcion_id] = [];
        actPorFuncion[row.funcion_id].push({ ...row, alcance: 'GENERAL' });
      }

      const funcionesPorCodigo = new Map();
      for (const f of funcRes.rows) {
        funcionesPorCodigo.set(f.codigo_funcion, f);
      }

      for (const aRow of areaActRows) {
        let targetFuncId = aRow.funcion_id;
        if (!targetFuncId && aRow.codigo_funcion && funcionesPorCodigo.has(aRow.codigo_funcion)) {
          targetFuncId = funcionesPorCodigo.get(aRow.codigo_funcion).id;
        }
        if (!targetFuncId && funcRes.rows.length) {
          targetFuncId = funcRes.rows[0].id;
        }
        if (targetFuncId) {
          if (!actPorFuncion[targetFuncId]) actPorFuncion[targetFuncId] = [];
          actPorFuncion[targetFuncId].push({
            id: aRow.id,
            funcion_id: targetFuncId,
            codigo_actividad: aRow.codigo_actividad,
            descripcion: aRow.descripcion,
            estatus_aprobacion: aRow.estatus_aprobacion,
            codigo_area: aRow.codigo_area,
            alcance: 'AREA',
          });
        }
      }

      const funciones = funcRes.rows.map((f) => ({
        ...f,
        actividades: actPorFuncion[f.id] || [],
      }));

      const conocRes = await pool.query(
        `SELECT conocimiento_general, conocimiento_especifico, nivel
         FROM dp_conocimientos
         WHERE codigo_dp = $1
         ORDER BY id`,
        [codigo_dp]
      );

      res.json({
        puesto: puestoRes.rows[0],
        codigo_area: codigoArea || null,
        areas_asociadas: areasAsociadas,
        funciones,
        conocimientos: conocRes.rows,
        control_cambios: ccRes.rows,
        historial_versiones: histRes.rows,
      });
    } catch (err) {
      console.error('[GET /api/puestos/:codigo_dp]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.post(
  '/api/empleados/importar-csv',
  verificarToken,
  requerirRol('SUPER_ADMIN'),
  async (req, res) => {
    const { csv, dry_run } = req.body;
    const soloValidar = Boolean(dry_run);

    const { headers, rows } = parsearCsvTexto(csv);
    if (!headers.length || !rows.length) {
      return res.status(400).json({
        error: 'El CSV está vacío o no tiene encabezados y filas de datos.',
      });
    }

    let client;
    try {
      client = await pool.connect();
      const dpRes = await client.query('SELECT codigo_dp, titulo_puesto FROM descripciones_puesto');
      await asegurarTablasSoporte();
      const areasRes = await client.query('SELECT codigo_area FROM areas');
      const empExistRes = await client.query('SELECT * FROM empleados');
      const matExistRes = await client.query('SELECT id_empleado, persona_id, vigente FROM empleados_matriculas');
      const normP = (n, p, m, f) => normalizarTextoComparacion((n || p || m) ? `${n || ''} ${p || ''} ${m || ''}` : (f || ''));
      const empPorId = new Map(empExistRes.rows.map((e) => [String(e.id_empleado).trim(), e]));
      const empPorPid = new Map(empExistRes.rows.filter((e) => e.persona_id).map((e) => [String(e.persona_id), e]));
      const matPorId = new Map(matExistRes.rows.map((m) => [String(m.id_empleado).trim(), m]));
      const empPorNom = new Map();
      for (const e of empExistRes.rows) {
        const k = normP(e.nombre, e.apellido_paterno, e.apellido_materno, e.nombre_completo);
        if (k) { if (!empPorNom.has(k)) empPorNom.set(k, []); empPorNom.get(k).push(e); }
      }
      // Resolver empleados por search_path (está en rrhh_maestro, no en current_schema()).
      const empColsRes = await client.query(
        `SELECT attname AS column_name FROM pg_attribute
         WHERE attrelid = 'empleados'::regclass AND attnum > 0 AND NOT attisdropped`
      );

      const dpsValidos = new Set(['DP_PEND']);
      const catalogoDp = [];
      for (const r of dpRes.rows) {
        const cod = String(r.codigo_dp || '').trim().toUpperCase();
        const tit = String(r.titulo_puesto || '').trim();
        if (cod) {
          dpsValidos.add(cod);
          catalogoDp.push({
            codigo_dp: cod,
            titulo_puesto: tit,
            titulo_norm: normalizarTextoComparacion(tit),
          });
        }
      }

      const areasValidas = new Set(areasRes.rows.map((r) => String(r.codigo_area || '').trim()));
      const empCols = new Set(empColsRes.rows.map((r) => r.column_name));

      const resultados = [];
      const validosParaGuardar = [];

      for (const item of rows) {
        const d = item.data;
        const idEmp = extraerCampo(d, ['id_empleado', 'empleado_id', 'matricula', 'no_empleado', 'num_empleado', 'numero', 'id']);
        const nombre = extraerCampo(d, ['nombre', 'nombres', 'nombre_empleado']);
        const apPat = extraerCampo(d, ['apellido_paterno', 'apaterno', 'paterno', 'ape_paterno']);
        const apMat = extraerCampo(d, ['apellido_materno', 'amaterno', 'materno', 'ape_materno']);
        const codArea = extraerCampo(d, ['codigo_area', 'area', 'id_dpto', 'clave_depto', 'clave_departamento', 'depto', 'id_area']);
            const nomAreaCsv = extraerCampo(d, ['nom_dpto', 'titulo_area', 'nombre_area', 'departamento']);
            const jefeAreaCsv = extraerCampo(d, ['jefe_dpto', 'jefe_nombre', 'jefe']);
        let codDp = extraerCampo(d, ['codigo_dp', 'dp_codigo', 'dp', 'puesto', 'clave_dp', 'codigo_puesto']).toUpperCase();
        const dpTituloRaw = extraerCampo(d, ['dp_titulo', 'titulo_puesto', 'puesto_titulo', 'titulo_dp', 'descripcion_puesto']);
        const turno = extraerCampo(d, ['turno', 'tipo_nomina']);
        const fechaIngreso = normalizarFechaIngreso(extraerCampo(d, ['fecha_ingreso', 'fecingreso', 'ingreso', 'fecha_alta']));

        const errores = [];
        let observacion = 'OK';
        if (!idEmp) errores.push('Falta id_empleado');
        if (!nombre) errores.push('Falta nombre');

        if (!codDp && dpTituloRaw) {
          const aliasRes = resolverAliasDp(dpTituloRaw, catalogoDp);
          const matchRes = aliasRes || resolverCodigoDpPorTitulo(dpTituloRaw, catalogoDp);
          if (matchRes && matchRes.codigo_dp) {
            codDp = matchRes.codigo_dp;
            observacion = matchRes.metodo === 'EXACTO'
              ? `Unificado por DP_TITULO (${matchRes.metodo})`
              : `Empatado (${matchRes.metodo} -> ${matchRes.candidatos[0].titulo_puesto})`;
          } else {
            codDp = 'DP_PEND';
            observacion = `Asignado a PENDIENTE DE ASIGNAR (Original: "${dpTituloRaw}")`;
          }
        } else if (!codDp && !dpTituloRaw) {
          codDp = 'DP_PEND';
          observacion = 'Asignado a PENDIENTE DE ASIGNAR (Sin DP_TITULO en CSV)';
        } else if (codDp) {
          observacion = 'Código DP directo';
        }

        if (!codDp) {
          if (!dpTituloRaw) errores.push('Falta codigo_dp y DP_TITULO');
        } else if (!dpsValidos.has(codDp)) {
          errores.push(`El DP "${codDp}" no existe en descripciones_puesto`);
        }

        if (codArea && !areasValidas.has(codArea)) {
              observacion += ` | Área "${codArea}" (${nomAreaCsv || 'Sin nombre'}) se creará automáticamente`;
            }

        if (errores.length) {
          resultados.push({
            fila: item.fila,
            id_empleado: idEmp || '(vacío)',
            nombre: nombre || '(vacío)',
            codigo_area: codArea || '(vacío)',
            dp_titulo: dpTituloRaw || '(vacío)',
            codigo_dp: codDp || '(sin resolver)',
            estatus: 'ERROR',
            errores,
            observacion: errores.join('; '),
          });
        } else {
          const registro = {
            id_empleado: idEmp,
            nombre,
            apellido_paterno: apPat || null,
            apellido_materno: apMat || null,
            codigo_area: codArea || null,
                nom_area_csv: nomAreaCsv || null,
                jefe_area_csv: jefeAreaCsv || null,
            codigo_dp: codDp,
                dp_titulo_original: dpTituloRaw || null,
                excluido_evaluacion: String(codDp || '').toUpperCase().startsWith('DPM'),
            turno: turno || null,
            tipo_nomina: tipoNomina || null,
            es_transicion: esTransicion,
            es_matricula_historica: esMatriculaHistorica,
            emp_prev: empPrevObj,
            fecha_ingreso: fechaIngreso || null,
          };
          validosParaGuardar.push(registro);
          resultados.push({
            fila: item.fila,
            id_empleado: idEmp,
            nombre,
            codigo_area: codArea || '(sin área)',
            dp_titulo: dpTituloRaw || '(sin título)',
            codigo_dp: codDp,
            estatus: soloValidar ? 'VALIDO' : 'IMPORTADO',
            errores: [],
            observacion,
          });
        }
      }

      if (!soloValidar && validosParaGuardar.length) {
        await client.query('BEGIN');
        for (const reg of validosParaGuardar) {
              if (reg.codigo_area && !areasValidas.has(reg.codigo_area)) {
                await client.query(
                  `INSERT INTO areas (codigo_area, titulo_area, jefe_nombre, activa)
                   VALUES ($1, $2, $3, TRUE)
                   ON CONFLICT (codigo_area) DO NOTHING`,
                  [reg.codigo_area, reg.nom_area_csv || `Área ${reg.codigo_area}`, reg.jefe_area_csv || null]
                );
                areasValidas.add(reg.codigo_area);
              }
            if (reg.es_matricula_historica) continue;
            if (reg.es_transicion && reg.emp_prev) {
              await migrarMatriculaPersona(
                client, reg.emp_prev, reg.id_empleado,
                {
                  codigo_dp: reg.codigo_dp,
                  codigo_area: reg.codigo_area || reg.emp_prev.codigo_area || null,
                  turno: reg.turno || reg.emp_prev.turno || null,
                  tipo_nomina: reg.tipo_nomina || reg.emp_prev.tipo_nomina || null,
                  fecha_ingreso: reg.fecha_ingreso || reg.emp_prev.fecha_ingreso || null,
                  dp_titulo_original: reg.dp_titulo_original || reg.emp_prev.dp_titulo_original || null,
                  excluido_evaluacion: Boolean(reg.excluido_evaluacion),
                },
                empCols, 'Unificación automática CONTRATO → BASE en importación CSV', req.usuario.username
              );
              continue;
            }
          const insertCols = ['id_empleado', 'nombre'];
          const insertVals = [reg.id_empleado, reg.nombre];
          const updateSets = ['codigo_dp = EXCLUDED.codigo_dp'];

              if (empCols.has('nombre_completo')) {
                const nombreCompleto = [reg.nombre, reg.apellido_paterno, reg.apellido_materno]
                  .filter(Boolean)
                  .join(' ')
                  .trim();
                insertCols.push('nombre_completo');
                insertVals.push(nombreCompleto || reg.nombre);
                updateSets.push('nombre_completo = EXCLUDED.nombre_completo');
              }

          if (empCols.has('apellido_paterno')) {
            insertCols.push('apellido_paterno');
            insertVals.push(reg.apellido_paterno);
            updateSets.push('apellido_paterno = EXCLUDED.apellido_paterno');
          }
          if (empCols.has('apellido_materno')) {
            insertCols.push('apellido_materno');
            insertVals.push(reg.apellido_materno);
            updateSets.push('apellido_materno = EXCLUDED.apellido_materno');
          }
          if (empCols.has('codigo_area')) {
            insertCols.push('codigo_area');
            insertVals.push(reg.codigo_area);
            updateSets.push('codigo_area = EXCLUDED.codigo_area');
          }
          if (empCols.has('dp_titulo_original')) {
            insertCols.push('dp_titulo_original');
            insertVals.push(reg.dp_titulo_original);
            updateSets.push('dp_titulo_original = COALESCE(EXCLUDED.dp_titulo_original, empleados.dp_titulo_original)');
          }
          if (empCols.has('excluido_evaluacion')) {
                insertCols.push('excluido_evaluacion');
                insertVals.push(Boolean(reg.excluido_evaluacion));
                updateSets.push('excluido_evaluacion = (EXCLUDED.excluido_evaluacion OR COALESCE(empleados.exclusion_manual, FALSE))');
              }
              if (empCols.has('codigo_dp')) {
            insertCols.push('codigo_dp');
            insertVals.push(reg.codigo_dp);
            updateSets.push('codigo_dp = EXCLUDED.codigo_dp');
          }
          if (empCols.has('turno') && reg.turno !== null) {
            insertCols.push('turno');
            insertVals.push(reg.turno);
            updateSets.push('turno = EXCLUDED.turno');
          }
          if (empCols.has('fecha_ingreso') && reg.fecha_ingreso) {
            insertCols.push('fecha_ingreso');
            insertVals.push(reg.fecha_ingreso);
            updateSets.push('fecha_ingreso = EXCLUDED.fecha_ingreso');
          }

          const placeholders = insertCols.map((_, idx) => `$${idx + 1}`).join(', ');
          await client.query(
            `INSERT INTO empleados (${insertCols.join(', ')})
             VALUES (${placeholders})
             ON CONFLICT (id_empleado) DO UPDATE
             SET ${updateSets.join(', ')}`,
            insertVals
          );
        }
        await client.query('COMMIT');
      }

      const totalErrores = resultados.filter((r) => r.estatus === 'ERROR').length;
      res.json({
        dry_run: soloValidar,
        total_filas: resultados.length,
        total_validas: validosParaGuardar.length,
        total_errores: totalErrores,
        resultados,
      });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[POST /api/empleados/importar-csv]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.post(
  '/api/puestos/:codigo_dp/funciones',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'JEFE_SERVICIO'),
  async (req, res) => {
    const { codigo_dp } = req.params;
    const { descripcion, grupo_fc, codigo_area } = req.body;

    if (!descripcion || !descripcion.trim()) {
      return res.status(400).json({ error: 'La descripción de la actividad es obligatoria' });
    }
    if (!codigo_area || !String(codigo_area).trim()) {
      return res.status(400).json({ error: 'Debes seleccionar un código de área para guardar la función específica' });
    }

    const areaLimpia = String(codigo_area).trim();
    let client;

    try {
      client = await pool.connect();
      await asegurarTablasSoporte();
      await client.query('BEGIN');

      const puestoRes = await client.query(
        'SELECT codigo_dp FROM descripciones_puesto WHERE codigo_dp = $1',
        [codigo_dp]
      );
      if (!puestoRes.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(404).json({ error: 'Puesto no encontrado' });
      }

      const areaCheck = await client.query(
        'SELECT codigo_area FROM areas WHERE codigo_area = $1',
        [areaLimpia]
      );
      if (!areaCheck.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(400).json({ error: `El código de área "${areaLimpia}" no existe en el catálogo de áreas` });
      }

      const fcNum = String(grupo_fc || '1').replace(/^FC/i, '').padStart(2, '0');
      const codigoFc = `${codigo_dp}-FC${fcNum}`;
      const dpNum = codigo_dp.replace(/^DP/i, '');
      const prefijoAct = `DP-${dpNum}-FC${fcNum}-${areaLimpia}-`;

      let funcRes = await client.query(
        'SELECT id FROM dp_funciones WHERE codigo_dp = $1 AND codigo_funcion = $2',
        [codigo_dp, codigoFc]
      );
      let funcionId;
      if (funcRes.rows.length) {
        funcionId = funcRes.rows[0].id;
      } else {
        const nuevaFc = await client.query(
          `INSERT INTO dp_funciones (codigo_dp, codigo_funcion, descripcion, estatus_aprobacion)
           VALUES ($1, $2, $3, 'APROBADA')
           RETURNING id`,
          [codigo_dp, codigoFc, `Función clave ${codigoFc}`]
        );
        funcionId = nuevaFc.rows[0].id;
      }

      const existentes = await client.query(
        'SELECT codigo_actividad FROM area_dp_actividades WHERE codigo_area = $1 AND codigo_actividad LIKE $2',
        [areaLimpia, `${prefijoAct}%`]
      );

      let maxSeq = 0;
      for (const r of existentes.rows) {
        const partes = String(r.codigo_actividad || '').split('-');
        const ultimo = Number(partes[partes.length - 1]);
        if (!Number.isNaN(ultimo) && ultimo > maxSeq) maxSeq = ultimo;
      }

      const siguienteSeq = String(maxSeq + 1).padStart(2, '0');
      const nuevoCodigoAct = `${prefijoAct}${siguienteSeq}`;
      const estatus = req.usuario.rol === 'SUPER_ADMIN' ? 'APROBADA' : 'PENDIENTE';

      const insertAct = await client.query(
        `INSERT INTO area_dp_actividades
           (codigo_dp, codigo_area, funcion_id, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id, codigo_dp, codigo_area, funcion_id, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion`,
        [codigo_dp, areaLimpia, funcionId, codigoFc, nuevoCodigoAct, descripcion.trim(), estatus]
      );

      const nuevaVersion = await avanzarVersionYRegistrar(
        client,
        codigo_dp,
        'ALTA_ACTIVIDAD_AREA',
        `Alta de actividad ${nuevoCodigoAct} en área ${areaLimpia}: ${descripcion.trim()}`,
        req.usuario.username
      );

      await client.query('COMMIT');
      res.status(201).json({
        ...insertAct.rows[0],
        codigo_funcion: nuevoCodigoAct,
        funcion_clave: codigoFc,
        alcance: 'AREA',
        version_dp: nuevaVersion,
      });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[POST /api/puestos/:codigo_dp/funciones]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.patch(
  '/api/actividades/:id/descripcion',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'JEFE_SERVICIO'),
  async (req, res) => {
    const id = Number(req.params.id);
    const { descripcion, alcance } = req.body;

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID de actividad inválido' });
    }
    if (!descripcion || !String(descripcion).trim()) {
      return res.status(400).json({ error: 'La nueva redacción no puede estar vacía' });
    }
    if (alcance !== 'AREA') {
      return res.status(403).json({
        error: 'Las funciones generales no se editan directamente; usa Control de cambios.',
      });
    }

    let client;
    try {
      client = await pool.connect();
      await asegurarTablasSoporte();
      await client.query('BEGIN');

      const upd = await client.query(
        `UPDATE area_dp_actividades
         SET descripcion = $1
         WHERE id = $2
         RETURNING id, codigo_dp, codigo_area, codigo_actividad, descripcion`,
        [String(descripcion).trim(), id]
      );

      if (!upd.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(404).json({ error: 'Función específica del área no encontrada' });
      }

      const fila = upd.rows[0];
      const nuevaVersion = await avanzarVersionYRegistrar(
        client,
        fila.codigo_dp,
        'EDICION_ACTIVIDAD_AREA',
        `Edición de ${fila.codigo_actividad} (${fila.codigo_area}): ${fila.descripcion}`,
        req.usuario.username
      );

      await client.query('COMMIT');
      res.json({ ...fila, version_dp: nuevaVersion });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[PATCH /api/actividades/:id/descripcion]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.post(
  '/api/actividades/:id/control-cambios',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'JEFE_SERVICIO'),
  async (req, res) => {
    const id = Number(req.params.id);
    const { descripcion_propuesta, justificacion } = req.body;

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID de actividad inválido' });
    }
    if (!descripcion_propuesta || !String(descripcion_propuesta).trim()) {
      return res.status(400).json({ error: 'Indica la redacción propuesta para la función general' });
    }
    if (!justificacion || !String(justificacion).trim()) {
      return res.status(400).json({ error: 'La justificación es obligatoria para el control de cambios' });
    }

    try {
      await asegurarTablasSoporte();
      const actRes = await pool.query(
        'SELECT id, codigo_dp, codigo_actividad, descripcion FROM dp_actividades WHERE id = $1',
        [id]
      );
      if (!actRes.rows.length) {
        return res.status(404).json({ error: 'Función general no encontrada' });
      }

      const act = actRes.rows[0];
      const ins = await pool.query(
        `INSERT INTO control_cambios_dp
           (codigo_dp, actividad_id, codigo_actividad, descripcion_anterior, descripcion_propuesta, justificacion, solicitado_por, estatus)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'PENDIENTE')
         RETURNING *`,
        [
          act.codigo_dp,
          act.id,
          act.codigo_actividad,
          act.descripcion,
          String(descripcion_propuesta).trim(),
          String(justificacion).trim(),
          req.usuario.username,
        ]
      );

      res.status(201).json(ins.rows[0]);
    } catch (err) {
      console.error('[POST /api/actividades/:id/control-cambios]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.patch(
  '/api/control-cambios/:ccId/resolver',
  verificarToken,
  requerirRol('SUPER_ADMIN'),
  async (req, res) => {
    const ccId = Number(req.params.ccId);
    const { decision } = req.body;

    if (!Number.isInteger(ccId) || ccId <= 0) {
      return res.status(400).json({ error: 'ID de control de cambios inválido' });
    }
    if (!['APROBADO', 'RECHAZADO'].includes(decision)) {
      return res.status(400).json({ error: 'La decisión debe ser APROBADO o RECHAZADO' });
    }

    let client;
    try {
      client = await pool.connect();
      await asegurarTablasSoporte();
      await client.query('BEGIN');
      const ccRes = await client.query('SELECT * FROM control_cambios_dp WHERE id = $1', [ccId]);
      if (!ccRes.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(404).json({ error: 'Solicitud de control de cambios no encontrada' });
      }
      const cc = ccRes.rows[0];

      let nuevaVersion = null;
      if (decision === 'APROBADO') {
        await client.query(
          'UPDATE dp_actividades SET descripcion = $1 WHERE id = $2',
          [cc.descripcion_propuesta, cc.actividad_id]
        );
        nuevaVersion = await avanzarVersionYRegistrar(
          client,
          cc.codigo_dp,
          'CONTROL_CAMBIOS_APROBADO',
          `Cambio en ${cc.codigo_actividad}: "${cc.descripcion_propuesta}" (Motivo: ${cc.justificacion})`,
          req.usuario.username
        );
      }

      const updCc = await client.query(
        'UPDATE control_cambios_dp SET estatus = $1 WHERE id = $2 RETURNING *',
        [decision, ccId]
      );

      await client.query('COMMIT');
      res.json({ ...updCc.rows[0], version_dp: nuevaVersion });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[PATCH /api/control-cambios/:ccId/resolver]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.patch(
  '/api/actividades/:id/estatus',
  verificarToken,
  requerirRol('SUPER_ADMIN'),
  async (req, res) => {
    const id = Number(req.params.id);
    const { estatus, alcance } = req.body;

    if (!Number.isInteger(id) || id <= 0) {
      return res.status(400).json({ error: 'ID de actividad inválido' });
    }

    if (!['APROBADA', 'RECHAZADA'].includes(estatus)) {
      return res.status(400).json({ error: 'Estatus debe ser APROBADA o RECHAZADA' });
    }

    let client;
    try {
      client = await pool.connect();
      await asegurarTablasSoporte();
      await client.query('BEGIN');
      const activaFlag = estatus === 'APROBADA';
      const tabla = alcance === 'AREA' ? 'area_dp_actividades' : 'dp_actividades';
      const upd = await client.query(
        `UPDATE ${tabla}
         SET estatus_aprobacion = $1, activa = $2
         WHERE id = $3
         RETURNING id, codigo_dp, codigo_actividad, estatus_aprobacion, activa`,
        [estatus, activaFlag, id]
      );

      if (!upd.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(404).json({ error: 'Actividad no encontrada' });
      }

      const act = upd.rows[0];
      const nuevaVersion = await avanzarVersionYRegistrar(
        client,
        act.codigo_dp,
        'ESTATUS_ACTIVIDAD',
        `${act.codigo_actividad} marcada como ${act.estatus_aprobacion}`,
        req.usuario.username
      );

      await client.query('COMMIT');
      res.json({ ...act, version_dp: nuevaVersion });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[PATCH /api/actividades/:id/estatus]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.get(
  '/api/empleados/:id_empleado/evaluacion',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const { id_empleado } = req.params;
    const areaFiltro = (req.query.codigo_area || '').trim();
    try {
      const empRes = await pool.query(
        `SELECT e.*, d.titulo_puesto, d.proposito_principal
         FROM empleados e
         LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
         WHERE e.id_empleado = $1`,
        [id_empleado]
      );
      if (!empRes.rows.length) {
        return res.status(404).json({ error: 'Empleado no encontrado' });
      }

      const emp = empRes.rows[0];
      const areaActiva = areaFiltro || emp.codigo_area || '';

      let lote = null;
      try {
        const loteRes = await pool.query(
          `SELECT * FROM lotes_evaluacion ORDER BY 1 DESC LIMIT 1`
        );
        if (loteRes.rows.length) {
          const row = loteRes.rows[0];
          lote = {
            ...row,
            titulo: row.titulo || row.nombre_lote || row.descripcion || `Lote #${row.id || ''}`,
          };
        }
      } catch (_) {
        lote = null;
      }

      const actRes = await pool.query(
        `SELECT a.id, a.codigo_actividad, a.descripcion, a.estatus_aprobacion, f.codigo_funcion, f.descripcion AS funcion_clave_desc
         FROM dp_actividades a
         LEFT JOIN dp_funciones f ON f.id = a.funcion_id
         WHERE a.codigo_dp = $1 AND a.activa = TRUE AND a.estatus_aprobacion = 'APROBADA'
         ORDER BY a.codigo_actividad, a.id`,
        [emp.codigo_dp]
      );

      let areaActs = [];
      if (areaActiva) {
        const areaRes = await pool.query(
          `SELECT aa.id, aa.codigo_actividad, aa.descripcion, aa.estatus_aprobacion, aa.codigo_area,
                  COALESCE(aa.codigo_funcion, f.codigo_funcion, 'FEA-' || aa.codigo_area) AS codigo_funcion,
                  COALESCE(f.descripcion, 'Funciones Específicas del Servicio ' || aa.codigo_area) AS funcion_clave_desc
           FROM area_dp_actividades aa
           LEFT JOIN dp_funciones f ON f.id = aa.funcion_id
           WHERE aa.codigo_dp = $1 AND aa.codigo_area = $2 AND aa.activa = TRUE AND aa.estatus_aprobacion = 'APROBADA'
           ORDER BY aa.codigo_actividad, aa.id`,
          [emp.codigo_dp, areaActiva]
        );
        areaActs = areaRes.rows.map((r) => ({ ...r, alcance: 'AREA' }));
      }

      const combinadas = [
        ...actRes.rows.map((r) => ({ ...r, alcance: 'GENERAL' })),
        ...areaActs,
      ];

      let prevMap = {};
      if (lote && lote.id) {
        const prevRes = await pool.query(
          `SELECT codigo_actividad, calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones
           FROM evaluaciones_detalle
           WHERE lote_id = $1::integer AND id_empleado = $2`,
          [Number(lote.id), emp.id_empleado]
        );
        for (const r of prevRes.rows) {
          prevMap[r.codigo_actividad] = r;
        }
      }

      let feaAsigSet = new Set();
      if (areaActiva) {
        try {
          await asegurarTablaFeaAsignadas();
          const asigRes = await pool.query(
            `SELECT codigo_actividad FROM empleado_fea_asignadas
             WHERE codigo_area = $1 AND activa = TRUE
               AND (id_empleado = $2 OR ($3::int IS NOT NULL AND persona_id = $3::int))`,
            [areaActiva, emp.id_empleado, emp.persona_id || null]
          );
          feaAsigSet = new Set(asigRes.rows.map(x => x.codigo_actividad));
        } catch (_) {}
      }

      const perfilMem = await obtenerPerfilMemoriaEmpleado(pool, emp, areaActiva);
      const actividades = combinadas.map((a) => {
        const esAsigFea = a.alcance === 'AREA' && (typeof feaAsigSet !== 'undefined' && feaAsigSet.has(a.codigo_actividad));
        const enMemoria = Object.prototype.hasOwnProperty.call(perfilMem.mapa, a.codigo_actividad);
        let incluida;
        if (enMemoria) {
          incluida = Boolean(perfilMem.mapa[a.codigo_actividad]);
        } else if (perfilMem.configurado) {
          incluida = true;
        } else if (Object.keys(prevMap).length > 0) {
          incluida = Boolean(prevMap[a.codigo_actividad]) || esAsigFea;
        } else {
          incluida = true;
        }
        return {
          ...a,
          asignada_trabajador: esAsigFea,
          incluida_perfil: incluida,
          evaluacion: prevMap[a.codigo_actividad] || {
            calificacion_habilidades: '',
            calificacion_conocimientos: '',
            calificacion_resultados: '',
            observaciones: '',
          },
          indispensable: incluida,
        };
      });

      let folio_actual = null;
      try {
        const fRes = await pool.query(
          `SELECT * FROM evaluaciones_folios WHERE id_empleado = $1 AND COALESCE(lote_id, '') = COALESCE($2, '') ORDER BY actualizado_en DESC LIMIT 1`,
          [emp.id_empleado, lote ? String(lote.id) : '']
        );
        if (fRes.rows.length) folio_actual = fRes.rows[0];
      } catch (_) {}
      res.json({ empleado: emp, area_activa: areaActiva || null, lote, actividades, folio_actual, perfil_memoria: { configurado: perfilMem.configurado, actualizado_en: perfilMem.actualizado_en, actualizado_por: perfilMem.actualizado_por } });
    } catch (err) {
      console.error('[GET /api/empleados/:id_empleado/evaluacion]', req.params.id_empleado, err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.post(
  '/api/evaluaciones',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'JEFE_SERVICIO'),
  async (req, res) => {
    const { id_empleado, lote_id, items, ahv, negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre } = req.body;
    if (!id_empleado || !Array.isArray(items)) {
      return res.status(400).json({ error: 'id_empleado e items son obligatorios' });
    }

    let client;
    try {
      client = await pool.connect();
      await asegurarTablasSoporte();
      await client.query('BEGIN');
      const empRes = await client.query(
        'SELECT id_empleado, persona_id, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1',
        [id_empleado]
      );
      if (!empRes.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(404).json({ error: 'Empleado no encontrado' });
      }
      const codigoDp = empRes.rows[0].codigo_dp;
      const codigoArea = empRes.rows[0].codigo_area || null;
      const loteVal = lote_id ? String(lote_id) : null;

      if (loteVal === null) {
        await client.query(
          'DELETE FROM evaluaciones_detalle WHERE lote_id IS NULL AND id_empleado = $1',
          [id_empleado]
        );
      } else {
        await client.query(
          'DELETE FROM evaluaciones_detalle WHERE lote_id = $1 AND id_empleado = $2',
          [loteVal, id_empleado]
        );
      }

      for (const it of items) {
        await client.query(
          `INSERT INTO evaluaciones_detalle
             (lote_id, id_empleado, codigo_dp, codigo_actividad, calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [
            loteVal,
            id_empleado,
            codigoDp,
            it.codigo_actividad,
            it.calificacion_habilidades || null,
            it.calificacion_conocimientos || null,
            it.calificacion_resultados || null,
            it.observaciones || null,
          ]
        );
      }

      const folioBase = `EVAL-${loteVal || 'G'}-${id_empleado}`;
      const folioExistente = await client.query(
        `SELECT folio FROM evaluaciones_folios
         WHERE id_empleado = $1 AND COALESCE(lote_id, '') = COALESCE($2, '')`,
        [id_empleado, loteVal || '']
      );
      const folioAsignado = folioExistente.rows.length
        ? folioExistente.rows[0].folio
        : `${folioBase}-${Date.now().toString().slice(-4)}`;

      const res8020 = calcularResumen8020Backend(items, ahv);
      const negFlag = Boolean(negativa_firma);
      const fRetro = fecha_retroalimentacion ? String(fecha_retroalimentacion).slice(0, 10) : null;
      const t1 = testigo1_nombre ? String(testigo1_nombre).trim() : null;
      const t2 = testigo2_nombre ? String(testigo2_nombre).trim() : null;
      await client.query(
        `INSERT INTO evaluaciones_folios
           (folio, id_empleado, lote_id, codigo_dp, codigo_area, evaluado_por,
            ahv_detalle, promedio_tecnico, promedio_ahv, promedio_ponderado, calificacion_global,
            candado_seguridad, motivo_candado, negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre, actualizado_en)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, NOW())
         ON CONFLICT (folio) DO UPDATE
         SET evaluado_por = EXCLUDED.evaluado_por,
             ahv_detalle = EXCLUDED.ahv_detalle,
             promedio_tecnico = EXCLUDED.promedio_tecnico,
             promedio_ahv = EXCLUDED.promedio_ahv,
             promedio_ponderado = EXCLUDED.promedio_ponderado,
             calificacion_global = EXCLUDED.calificacion_global,
             candado_seguridad = EXCLUDED.candado_seguridad,
             motivo_candado = EXCLUDED.motivo_candado,
             negativa_firma = EXCLUDED.negativa_firma,
             fecha_retroalimentacion = EXCLUDED.fecha_retroalimentacion,
             testigo1_nombre = EXCLUDED.testigo1_nombre,
             testigo2_nombre = EXCLUDED.testigo2_nombre,
             actualizado_en = NOW()`,
        [
          folioAsignado, id_empleado, loteVal, codigoDp, codigoArea, req.usuario.username,
          JSON.stringify(res8020.ahv_detalle), res8020.promedio_tecnico, res8020.promedio_ahv,
          res8020.promedio_ponderado, res8020.calificacion_global, res8020.candado_seguridad,
          res8020.motivo_candado, negFlag, fRetro, t1, t2
        ]
      );

      if (Array.isArray(req.body && req.body.perfil_actividades) && req.body.perfil_actividades.length) {
        await guardarPerfilMemoriaEmpleado(client, empRes.rows[0], codigoArea || '', req.body.perfil_actividades, req.usuario.username);
      }
      await client.query('COMMIT');
      res.json({ ok: true, guardados: items.length, folio: folioAsignado, resumen: res8020 });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[POST /api/evaluaciones]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.get(
  '/api/evaluaciones/corte-firmas',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const codigoArea = (req.query.codigo_area || '').trim();
    const loteId = (req.query.lote_id || '').trim();

    try {
      await asegurarTablasSoporte();

      let areaInfo = null;
      if (codigoArea) {
        const ar = await pool.query(
          'SELECT codigo_area, titulo_area, jefe_nombre FROM areas WHERE codigo_area = $1',
          [codigoArea]
        );
        if (ar.rows.length) areaInfo = ar.rows[0];
      }

      const params = [];
      let whereSql = 'WHERE 1=1';
      if (codigoArea) {
        params.push(codigoArea);
        whereSql += ` AND e.codigo_area = $${params.length}`;
      }

      const empRes = await pool.query(
        `SELECT e.id_empleado, e.nombre, e.apellido_paterno, e.apellido_materno,
                e.codigo_area, e.codigo_dp, e.turno, d.titulo_puesto,
                a.titulo_area, a.jefe_nombre
         FROM empleados e
         LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
         LEFT JOIN areas a ON a.codigo_area = e.codigo_area
         ${whereSql}
         ORDER BY e.apellido_paterno, e.apellido_materno, e.nombre, e.id_empleado`,
        params
      );

      const detRes = loteId
        ? await pool.query(
            `SELECT id_empleado, calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones
             FROM evaluaciones_detalle
             WHERE lote_id = $1`,
            [loteId]
          )
        : await pool.query(
            `SELECT id_empleado, calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones
             FROM evaluaciones_detalle`
          );

      const folRes = loteId
        ? await pool.query(
            `SELECT id_empleado, folio, actualizado_en
             FROM evaluaciones_folios
             WHERE lote_id = $1`,
            [loteId]
          )
        : await pool.query(
            `SELECT id_empleado, folio, actualizado_en
             FROM evaluaciones_folios
             ORDER BY id DESC`
          );

      const folioPorEmp = new Map();
      for (const f of folRes.rows) {
        if (!folioPorEmp.has(f.id_empleado)) {
          folioPorEmp.set(f.id_empleado, f.folio);
        }
      }

      const puntosPorEmp = new Map();
      const obsPorEmp = new Map();
      for (const dRow of detRes.rows) {
        if (!puntosPorEmp.has(dRow.id_empleado)) puntosPorEmp.set(dRow.id_empleado, []);
        for (const c of [dRow.calificacion_habilidades, dRow.calificacion_conocimientos, dRow.calificacion_resultados]) {
          const pts = letraAPuntos(c);
          if (pts !== null) puntosPorEmp.get(dRow.id_empleado).push(pts);
        }
        if (dRow.observaciones && String(dRow.observaciones).trim()) {
          if (!obsPorEmp.has(dRow.id_empleado)) obsPorEmp.set(dRow.id_empleado, []);
          obsPorEmp.get(dRow.id_empleado).push(String(dRow.observaciones).trim());
        }
      }

      const filas = empRes.rows.map((e) => {
        const nombreCompleto = [e.apellido_paterno, e.apellido_materno, e.nombre]
          .map((x) => String(x || '').trim())
          .filter(Boolean)
          .join(' ');
        const arrPts = puntosPorEmp.get(e.id_empleado) || [];
        const promedio = arrPts.length
          ? arrPts.reduce((acc, v) => acc + v, 0) / arrPts.length
          : null;
        const nivel = puntosALetra(promedio);
        const calificacionTexto = promedio !== null
          ? `${nivel} (${promedio.toFixed(1)})`
          : 'Pendiente';

        return {
          id_empleado: e.id_empleado,
          nombre_trabajador: nombreCompleto || e.nombre || '',
          codigo_area: e.codigo_area || '',
          titulo_area: e.titulo_area || '',
          jefe_nombre: e.jefe_nombre || '',
          codigo_dp: e.codigo_dp || '',
          titulo_puesto: e.titulo_puesto || '',
          folio: folioPorEmp.get(e.id_empleado) || '',
          calificacion: calificacionTexto,
          promedio: promedio !== null ? Number(promedio.toFixed(1)) : null,
          observaciones: (obsPorEmp.get(e.id_empleado) || []).join(' | '),
        };
      });

      res.json({
        codigo_area: codigoArea || null,
        lote_id: loteId || null,
        area: areaInfo,
        total_trabajadores: filas.length,
        filas,
      });
    } catch (err) {
      console.error('[GET /api/evaluaciones/corte-firmas]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);




app.patch('/api/empleados/:id_empleado/exclusion', verificarToken, requerirRol('SUPER_ADMIN'), async (req, res) => {
  const idEmp = String(req.params.id_empleado || '').trim();
  const excluir = Boolean(req.body && req.body.excluir);
  const motivo = String((req.body && req.body.motivo) || '').trim() || (excluir ? 'Marcado como NO EVALUABLE desde Plantilla por Área' : null);
  const tipoExclusion = excluir ? (String((req.body && req.body.tipo_exclusion) || 'OTRA_TEMPORAL').trim().toUpperCase()) : null;
  const fechaReinc = (excluir && req.body && req.body.fecha_reincorporacion) ? String(req.body.fecha_reincorporacion).slice(0, 10) : null;
  try {
    await asegurarTablasSoporte();
    const empRes = await pool.query('SELECT id_empleado, persona_id, codigo_dp, excluido_evaluacion, exclusion_manual FROM empleados WHERE id_empleado = $1', [idEmp]);
    if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no encontrado' });
    const emp = empRes.rows[0];
    const esDpm = String(emp.codigo_dp || '').toUpperCase().startsWith('DPM');
    if (!excluir && esDpm) {
      return res.status(400).json({ error: 'Los médicos especialistas (DPM) están excluidos automáticamente por regla general.' });
    }
    const nuevoExcl = excluir ? true : esDpm;
    await asegurarTablasFase2();
    await pool.query(
      'UPDATE empleados SET excluido_evaluacion = $1, exclusion_manual = $2, motivo_exclusion = $3, tipo_exclusion = $4, fecha_reincorporacion = $5 WHERE id_empleado = $6',
      [nuevoExcl, excluir, excluir ? motivo : null, tipoExclusion, fechaReinc, idEmp]
    );
    await pool.query(
      'INSERT INTO historial_cambios_empleado (id_empleado, persona_id, detalle_cambio, motivo, usuario) VALUES ($1, $2, $3, $4, $5)',
      [idEmp, emp.persona_id || null, excluir ? 'Estatus Evaluación: Evaluable -> NO EVALUABLE (Excluido)' : 'Estatus Evaluación: NO EVALUABLE -> Evaluable (Reactivado)', motivo, req.usuario.username]
    );
    res.json({ ok: true, id_empleado: idEmp, excluido_evaluacion: nuevoExcl, exclusion_manual: excluir });
  } catch (err) {
    console.error('[PATCH /api/empleados/:id_empleado/exclusion]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});


// ==============================================================================
// MÓDULO DE CORTES Y PAQUETES DE ENLACES POR ÁREA
// ==============================================================================

// ==============================================================================
// DIRECTORIO DE SERVICIOS, JEFATURAS Y CORREOS (HASTA 3 POR ÁREA)
// ==============================================================================
app.get('/api/areas/directorio', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  try {
    await asegurarTablasSoporte();
    const r = await pool.query(`
      SELECT a.codigo_area, a.titulo_area, a.jefe_nombre,
        a.correo_1, a.correo_2, a.correo_3, a.activa,
        COUNT(e.id_empleado)::int AS total_empleados,
        COUNT(e.id_empleado) FILTER (
          WHERE UPPER(COALESCE(e.codigo_dp,'')) NOT LIKE 'DPM%'
            AND COALESCE(e.excluido_evaluacion,FALSE) = FALSE
            AND COALESCE(e.codigo_dp,'') <> 'DP_PEND'
        )::int AS total_evaluables
      FROM areas a
      LEFT JOIN empleados e ON e.codigo_area = a.codigo_area
      GROUP BY a.codigo_area, a.titulo_area, a.jefe_nombre, a.correo_1, a.correo_2, a.correo_3, a.activa
      ORDER BY a.codigo_area
    `);
    res.json(r.rows);
  } catch (err) {
    console.error('[GET /api/areas/directorio]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.patch('/api/areas/:codigo_area', verificarToken, requerirRol('SUPER_ADMIN'), async (req, res) => {
  const cod = String(req.params.codigo_area || '').trim();
  if (!cod) return res.status(400).json({ error: 'Código de área requerido' });
  const body = req.body || {};
  const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  const normMail = (v) => {
    if (v === undefined) return undefined;
    const s = String(v || '').trim().toLowerCase();
    return s || null;
  };

  const c1 = normMail(body.correo_1);
  const c2 = normMail(body.correo_2);
  const c3 = normMail(body.correo_3);

  for (const [idx, mail] of [[1, c1], [2, c2], [3, c3]]) {
    if (mail && !emailRe.test(mail)) {
      return res.status(400).json({ error: `El Correo ${idx} ("${mail}") no tiene un formato válido.` });
    }
  }

  try {
    await asegurarTablasSoporte();
    const curRes = await pool.query('SELECT * FROM areas WHERE codigo_area = $1', [cod]);
    if (!curRes.rows.length) return res.status(404).json({ error: 'Área no encontrada' });
    const cur = curRes.rows[0];

    const nuevoTitulo = body.titulo_area !== undefined ? (String(body.titulo_area || '').trim() || cur.titulo_area) : cur.titulo_area;
    const nuevoJefe = body.jefe_nombre !== undefined ? (String(body.jefe_nombre || '').trim() || null) : cur.jefe_nombre;
    const nuevoC1 = c1 !== undefined ? c1 : cur.correo_1;
    const nuevoC2 = c2 !== undefined ? c2 : cur.correo_2;
    const nuevoC3 = c3 !== undefined ? c3 : cur.correo_3;

    await pool.query(
      `UPDATE areas
       SET titulo_area = $1, jefe_nombre = $2, correo_1 = $3, correo_2 = $4, correo_3 = $5, actualizado_en = NOW()
       WHERE codigo_area = $6`,
      [nuevoTitulo, nuevoJefe, nuevoC1, nuevoC2, nuevoC3, cod]
    );

    if (body.jefe_nombre !== undefined) {
      await pool.query(
        'UPDATE paquetes_area_enlaces SET jefe_asignado = $1 WHERE codigo_area = $2 AND activo = TRUE',
        [nuevoJefe, cod]
      );
    }

    res.json({
      ok: true,
      area: {
        codigo_area: cod,
        titulo_area: nuevoTitulo,
        jefe_nombre: nuevoJefe,
        correo_1: nuevoC1,
        correo_2: nuevoC2,
        correo_3: nuevoC3
      }
    });
  } catch (err) {
    console.error('[PATCH /api/areas/:codigo_area]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});





// ==============================================================================
// MODULO DE PLANES DE MEJORAMIENTO INDIVIDUAL DEL DESEMPENO (PMID - C / D)
// ==============================================================================
app.get('/api/planes-mejoramiento', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  const estatus = String(req.query.estatus || 'TODOS').trim().toUpperCase();
  const area = String(req.query.codigo_area || '').trim();
  const idEmp = String(req.query.id_empleado || '').trim();
  const q = String(req.query.q || '').trim();

  try {
    await asegurarTablasSoporte();
    const conds = [];
    const vals = [];
    if (estatus && estatus !== 'TODOS') {
      vals.push(estatus);
      conds.push(`UPPER(pm.estatus) = $${vals.length}`);
    }
    if (area) {
      vals.push(area);
      conds.push(`pm.codigo_area = $${vals.length}`);
    }
    if (idEmp) {
      vals.push(idEmp);
      conds.push(`pm.id_empleado = $${vals.length}`);
    }
    if (q) {
      vals.push(`%${q}%`);
      conds.push(`(pm.id_empleado ILIKE $${vals.length} OR pm.folio_plan ILIKE $${vals.length} OR COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) ILIKE $${vals.length} OR COALESCE(a.titulo_area, '') ILIKE $${vals.length})`);
    }
    const whereSql = conds.length ? 'WHERE ' + conds.join(' AND ') : '';

    const r = await pool.query(`
      SELECT pm.*,
        COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_empleado,
        e.turno, e.fecha_ingreso::text AS fecha_ingreso,
        a.titulo_area, d.titulo_puesto
      FROM planes_mejoramiento pm
      LEFT JOIN empleados e ON e.id_empleado = pm.id_empleado
      LEFT JOIN areas a ON a.codigo_area = pm.codigo_area
      LEFT JOIN descripciones_puesto d ON d.codigo_dp = pm.codigo_dp
      ${whereSql}
      ORDER BY pm.creado_en DESC, pm.id DESC
      LIMIT 300
    `, vals);
    res.json(r.rows);
  } catch (err) {
    console.error('[GET /api/planes-mejoramiento]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.post('/api/planes-mejoramiento', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  const b = req.body || {};
  const idEmp = String(b.id_empleado || '').trim();
  const letra = String(b.calificacion_letra || '').trim().toUpperCase();
  const acciones = String(b.acciones_mejora || '').trim();
  const plazo = Math.max(parseInt(b.plazo_dias || '60', 10) || 60, 1);

  if (!idEmp) return res.status(400).json({ error: 'id_empleado es requerido.' });
  if (!['C', 'D'].includes(letra) && !b.candado_seguridad && b.motivo_disparo !== 'CANDADO_SEGURIDAD') return res.status(400).json({ error: 'El Plan de Mejoramiento aplica para calificaciones globales C/D o por Candado de Seguridad del Paciente.' });
  if (!acciones) return res.status(400).json({ error: 'Describe las acciones de mejora y capacitacion acordadas.' });

  try {
    await asegurarTablasSoporte();
    const empRes = await pool.query('SELECT id_empleado, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1', [idEmp]);
    const emp = empRes.rows[0] || {};
    const codDp = String(b.codigo_dp || emp.codigo_dp || '').trim() || null;
    const codArea = String(b.codigo_area || emp.codigo_area || '').trim() || null;
    const prom = b.promedio_puntos !== undefined && b.promedio_puntos !== null ? Number(b.promedio_puntos) : null;
    const brechasJson = JSON.stringify(Array.isArray(b.brechas) ? b.brechas : []);
    const fechaComp = b.fecha_compromiso
      ? String(b.fecha_compromiso).slice(0, 10)
      : new Date(Date.now() + plazo * 86400000).toISOString().slice(0, 10);

    const ins = await pool.query(
      `INSERT INTO planes_mejoramiento
        (folio_evaluacion, lote_id, id_empleado, codigo_dp, codigo_area, calificacion_letra, promedio_puntos, brechas, acciones_mejora, apoyo_requerido, plazo_dias, fecha_compromiso, responsable_seguimiento, estatus, creado_por,
         motivo_disparo, fecha_limite_apertura, negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,'ACTIVO',$14,
               $15,$16,$17,$18,$19,$20)
       RETURNING *`,
      [
        b.folio_evaluacion ? String(b.folio_evaluacion).trim() : null,
        b.lote_id ? parseInt(b.lote_id, 10) : null,
        idEmp,
        codDp,
        codArea,
        letra,
        prom,
        brechasJson,
        acciones,
        b.apoyo_requerido ? String(b.apoyo_requerido).trim() : null,
        plazo,
        fechaComp,
        b.responsable_seguimiento ? String(b.responsable_seguimiento).trim() : null,
        req.usuario.username,
        (b.motivo_disparo || (b.candado_seguridad ? 'CANDADO_SEGURIDAD' : 'GLOBAL_CD')),
        sumarDiasHabilesIso(new Date(), 15),
        Boolean(b.negativa_firma),
        b.fecha_retroalimentacion ? String(b.fecha_retroalimentacion).slice(0, 10) : null,
        b.testigo1_nombre ? String(b.testigo1_nombre).trim() : null,
        b.testigo2_nombre ? String(b.testigo2_nombre).trim() : null
      ]
    );
    const row = ins.rows[0];
    const folioPlan = `PMID-${new Date().getFullYear()}-${idEmp}-${row.id}`;
    const upd = await pool.query('UPDATE planes_mejoramiento SET folio_plan = $1 WHERE id = $2 RETURNING *', [folioPlan, row.id]);
    res.json({ ok: true, plan: upd.rows[0] });
  } catch (err) {
    console.error('[POST /api/planes-mejoramiento]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.patch('/api/planes-mejoramiento/:id', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  const idPlan = parseInt(req.params.id, 10);
  if (!idPlan) return res.status(400).json({ error: 'ID invalido' });
  const b = req.body || {};
  try {
    await asegurarTablasSoporte();
    const curRes = await pool.query('SELECT * FROM planes_mejoramiento WHERE id = $1', [idPlan]);
    if (!curRes.rows.length) return res.status(404).json({ error: 'Plan de mejoramiento no encontrado' });
    const cur = curRes.rows[0];

    const nuevoEst = b.estatus ? String(b.estatus).trim().toUpperCase() : cur.estatus;
    const nuevasAcc = b.acciones_mejora !== undefined ? (String(b.acciones_mejora || '').trim() || cur.acciones_mejora) : cur.acciones_mejora;
    const nuevoApoyo = b.apoyo_requerido !== undefined ? (String(b.apoyo_requerido || '').trim() || null) : cur.apoyo_requerido;
    const nuevaFecha = b.fecha_compromiso ? String(b.fecha_compromiso).slice(0, 10) : cur.fecha_compromiso;
    const obsCierre = b.observaciones_cierre !== undefined ? (String(b.observaciones_cierre || '').trim() || null) : cur.observaciones_cierre;

    const r = await pool.query(
      `UPDATE planes_mejoramiento
       SET estatus = $1, acciones_mejora = $2, apoyo_requerido = $3, fecha_compromiso = $4, observaciones_cierre = $5, actualizado_en = NOW()
       WHERE id = $6 RETURNING *`,
      [nuevoEst, nuevasAcc, nuevoApoyo, nuevaFecha, obsCierre, idPlan]
    );
    res.json({ ok: true, plan: r.rows[0] });
  } catch (err) {
    console.error('[PATCH /api/planes-mejoramiento/:id]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.post('/api/public/paquete/:token/plan-mejoramiento', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const b = req.body || {};
  const idEmp = String(b.id_empleado || '').trim();
  const letra = String(b.calificacion_letra || '').trim().toUpperCase();
  const acciones = String(b.acciones_mejora || '').trim();
  const plazo = Math.max(parseInt(b.plazo_dias || '60', 10) || 60, 1);

  if (!token || !idEmp) return res.status(400).json({ error: 'Token e id_empleado requeridos.' });
  if (!['C', 'D'].includes(letra) && !b.candado_seguridad && b.motivo_disparo !== 'CANDADO_SEGURIDAD') return res.status(400).json({ error: 'Solo aplica para calificación C/D o Candado de Seguridad del Paciente.' });
  if (!acciones) return res.status(400).json({ error: 'Ingresa las acciones de mejora.' });

  try {
    await asegurarTablasSoporte();
    const vig = await obtenerPaquetePublicoVigente(pool, token);
    if (vig.error) return res.status(403).json({ error: vig.error });
    const paq = vig.paq;

    const empRes = await pool.query('SELECT id_empleado, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1 AND codigo_area = $2', [idEmp, paq.codigo_area]);
    if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no pertenece a esta area.' });
    const emp = empRes.rows[0];

    // Tras la negativa de firma solo se admite el PMID que acompaña a ese acto (el primero); no planes adicionales.
    if (await folioBloqueadoPorFirma(pool, paq.lote_id, idEmp)) {
      const pmPrev = await pool.query('SELECT 1 FROM planes_mejoramiento WHERE lote_id = $1 AND id_empleado = $2 LIMIT 1', [paq.lote_id, idEmp]);
      if (pmPrev.rows.length) {
        return res.status(409).json({ error: 'La evaluación ya tiene registrada la constancia de firma y su plan de mejoramiento; no puede modificarse.' });
      }
    }

    const prom = b.promedio_puntos !== undefined && b.promedio_puntos !== null ? Number(b.promedio_puntos) : null;
    const brechasJson = JSON.stringify(Array.isArray(b.brechas) ? b.brechas : []);
    const fechaComp = b.fecha_compromiso
      ? String(b.fecha_compromiso).slice(0, 10)
      : new Date(Date.now() + plazo * 86400000).toISOString().slice(0, 10);
    const respSeg = String(b.responsable_seguimiento || paq.evaluador_confirmado || paq.jefe_asignado || 'Jefe de Servicio').trim();

    const ins = await pool.query(
      `INSERT INTO planes_mejoramiento
        (folio_evaluacion, lote_id, id_empleado, codigo_dp, codigo_area, calificacion_letra, promedio_puntos, brechas, acciones_mejora, apoyo_requerido, plazo_dias, fecha_compromiso, responsable_seguimiento, estatus, creado_por,
         motivo_disparo, fecha_limite_apertura, negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,'ACTIVO',$14,
               $15,$16,$17,$18,$19,$20)
       RETURNING *`,
      [
        b.folio_evaluacion ? String(b.folio_evaluacion).trim() : `EV-${paq.lote_id}-${paq.codigo_area}-${idEmp}`,
        paq.lote_id,
        idEmp,
        emp.codigo_dp,
        paq.codigo_area,
        letra,
        prom,
        brechasJson,
        acciones,
        b.apoyo_requerido ? String(b.apoyo_requerido).trim() : null,
        plazo,
        fechaComp,
        respSeg,
        respSeg,
        (b.motivo_disparo || (b.candado_seguridad ? 'CANDADO_SEGURIDAD' : 'GLOBAL_CD')),
        sumarDiasHabilesIso(new Date(), 15),
        Boolean(b.negativa_firma),
        b.fecha_retroalimentacion ? String(b.fecha_retroalimentacion).slice(0, 10) : null,
        b.testigo1_nombre ? String(b.testigo1_nombre).trim() : null,
        b.testigo2_nombre ? String(b.testigo2_nombre).trim() : null
      ]
    );
    const row = ins.rows[0];
    const folioPlan = `PMID-${new Date().getFullYear()}-${idEmp}-${row.id}`;
    const upd = await pool.query('UPDATE planes_mejoramiento SET folio_plan = $1 WHERE id = $2 RETURNING *', [folioPlan, row.id]);
    res.json({ ok: true, plan: upd.rows[0] });
  } catch (err) {
    console.error('[POST /api/public/paquete/:token/plan-mejoramiento]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});


// ==============================================================================
// PROPUESTAS DE ACTIVIDADES ESPECIFICAS POR AREA: FEA-{CODIGO_AREA}-{NUMERO}
// ==============================================================================
async function generarCodigoFeaArea(client, areaLimpia) {
  const prefijoAct = `FEA-${areaLimpia}-`;
  const existentes = await client.query(
    'SELECT codigo_actividad FROM area_dp_actividades WHERE codigo_area = $1 AND codigo_actividad LIKE $2',
    [areaLimpia, `${prefijoAct}%`]
  );
  let maxSeq = 0;
  for (const r of existentes.rows) {
    const partes = String(r.codigo_actividad || '').split('-');
    const ultimo = Number(partes[partes.length - 1]);
    if (!Number.isNaN(ultimo) && ultimo > maxSeq) maxSeq = ultimo;
  }
  const siguienteSeq = String(maxSeq + 1).padStart(2, '0');
  return {
    codigoGrupo: `FEA-${areaLimpia}`,
    codigoActividad: `${prefijoAct}${siguienteSeq}`
  };
}

app.post('/api/public/paquete/:token/proponer-actividad', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const b = req.body || {};
  const codigoDp = String(b.codigo_dp || '').trim().toUpperCase();
  const descripcion = String(b.descripcion || '').trim();

  if (!token || !codigoDp) return res.status(400).json({ error: 'Token y código de puesto (DP) son requeridos.' });
  if (descripcion.length < 8) return res.status(400).json({ error: 'Describe la función específica con al menos 8 caracteres.' });

  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const vig = await obtenerPaquetePublicoVigente(client, token);
    if (vig.error) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(403).json({ error: vig.error });
    }
    const paq = vig.paq;
    const areaLimpia = String(paq.codigo_area || '').trim();

    const dpRes = await client.query('SELECT codigo_dp FROM descripciones_puesto WHERE codigo_dp = $1', [codigoDp]);
    if (!dpRes.rows.length) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(404).json({ error: `El puesto ${codigoDp} no existe en el catálogo.` });
    }

    const gen = await generarCodigoFeaArea(client, areaLimpia);

    const ins = await client.query(
      `INSERT INTO area_dp_actividades
         (codigo_dp, codigo_area, funcion_id, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion, activa)
       VALUES ($1, $2, NULL, $3, $4, $5, 'PENDIENTE', TRUE)
       RETURNING id, codigo_dp, codigo_area, funcion_id, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion`,
      [codigoDp, areaLimpia, gen.codigoGrupo, gen.codigoActividad, descripcion]
    );

    const autor = String(b.propuesto_por || paq.evaluador_confirmado || paq.jefe_asignado || `Jefe Área ${areaLimpia}`).trim();
    if (typeof avanzarVersionYRegistrar === 'function') {
      await avanzarVersionYRegistrar(
        client,
        codigoDp,
        'PROPUESTA_ACTIVIDAD_AREA',
        `Propuesta ${gen.codigoActividad} en área ${areaLimpia}: ${descripcion}`,
        autor
      );
    }

    await client.query('COMMIT');
    res.status(201).json({
      ok: true,
      actividad: {
        ...ins.rows[0],
        funcion_clave_desc: `Funciones Específicas del Servicio ${areaLimpia}`,
        alcance: 'AREA',
        calificacion_habilidades: 'B',
        calificacion_conocimientos: 'B',
        calificacion_resultados: 'B',
        observaciones: ''
      }
    });
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('[POST /api/public/paquete/:token/proponer-actividad]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  } finally {
    if (client) client.release();
  }
});

app.post('/api/propuestas-area', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  const b = req.body || {};
  const codigoDp = String(b.codigo_dp || '').trim().toUpperCase();
  const areaLimpia = String(b.codigo_area || '').trim();
  const descripcion = String(b.descripcion || '').trim();

  if (!codigoDp || !areaLimpia) return res.status(400).json({ error: 'Puesto (DP) y código de área son requeridos.' });
  if (descripcion.length < 8) return res.status(400).json({ error: 'Describe la función específica con al menos 8 caracteres.' });

  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const gen = await generarCodigoFeaArea(client, areaLimpia);

    const ins = await client.query(
      `INSERT INTO area_dp_actividades
         (codigo_dp, codigo_area, funcion_id, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion, activa)
       VALUES ($1, $2, NULL, $3, $4, $5, 'PENDIENTE', TRUE)
       RETURNING id, codigo_dp, codigo_area, funcion_id, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion`,
      [codigoDp, areaLimpia, gen.codigoGrupo, gen.codigoActividad, descripcion]
    );

    if (typeof avanzarVersionYRegistrar === 'function') {
      await avanzarVersionYRegistrar(
        client,
        codigoDp,
        'PROPUESTA_ACTIVIDAD_AREA',
        `Propuesta ${gen.codigoActividad} en área ${areaLimpia}: ${descripcion}`,
        req.usuario.username
      );
    }

    await client.query('COMMIT');
    res.status(201).json({ ok: true, actividad: ins.rows[0] });
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('[POST /api/propuestas-area]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  } finally {
    if (client) client.release();
  }
});


app.get('/api/pendientes-dp', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH'), async (req, res) => {
  try {
    const r = await pool.query(`
      SELECT e.id_empleado, e.persona_id,
             COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_completo,
             e.codigo_area, a.titulo_area, e.dp_titulo_original, e.turno
      FROM empleados e
      LEFT JOIN areas a ON a.codigo_area = e.codigo_area
      WHERE e.codigo_dp = 'DP_PEND'
        AND COALESCE(e.excluido_evaluacion, FALSE) = FALSE
      ORDER BY e.codigo_area NULLS LAST, nombre_completo, e.id_empleado
    `);
    res.json({ total: r.rows.length, empleados: r.rows });
  } catch (err) {
    console.error('[GET /api/pendientes-dp]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.get('/api/propuestas-area', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  const est = String(req.query.estatus || 'PENDIENTE').trim().toUpperCase();
  try {
    const whereSql = est && est !== 'TODOS' ? 'WHERE UPPER(aa.estatus_aprobacion) = $1' : '';
    const vals = est && est !== 'TODOS' ? [est] : [];
    const r = await pool.query(`
      SELECT aa.id, aa.codigo_dp, d.titulo_puesto, aa.codigo_area, a.titulo_area, a.jefe_nombre,
             aa.funcion_id, aa.codigo_funcion, aa.codigo_actividad, aa.descripcion,
             aa.estatus_aprobacion, aa.activa, aa.creado_en
      FROM area_dp_actividades aa
      LEFT JOIN descripciones_puesto d ON d.codigo_dp = aa.codigo_dp
      LEFT JOIN areas a ON a.codigo_area = aa.codigo_area
      ${whereSql}
      ORDER BY aa.creado_en DESC, aa.id DESC
      LIMIT 300
    `, vals);
    res.json(r.rows);
  } catch (err) {
    console.error('[GET /api/propuestas-area]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.patch('/api/propuestas-area/:id', verificarToken, requerirRol('SUPER_ADMIN'), async (req, res) => {
  const idAct = parseInt(req.params.id, 10);
  if (!idAct) return res.status(400).json({ error: 'ID inválido' });
  const b = req.body || {};
  const accion = String(b.accion || 'APROBAR_AREA').trim().toUpperCase();

  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const curRes = await client.query('SELECT * FROM area_dp_actividades WHERE id = $1', [idAct]);
    if (!curRes.rows.length) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(404).json({ error: 'Propuesta no encontrada' });
    }
    const cur = curRes.rows[0];
    const descFinal = b.descripcion !== undefined ? (String(b.descripcion || '').trim() || cur.descripcion) : cur.descripcion;

    if (accion === 'RECHAZAR') {
      await client.query(
        `UPDATE area_dp_actividades SET estatus_aprobacion = 'RECHAZADA', activa = FALSE, descripcion = $1 WHERE id = $2`,
        [descFinal, idAct]
      );
      await client.query('COMMIT');
      return res.json({ ok: true, estatus: 'RECHAZADA' });
    }

    if (accion === 'PROMOVER_GENERAL') {
      let funcionId = cur.funcion_id;
      let fcCode = cur.codigo_funcion && cur.codigo_funcion.includes('-FC') ? cur.codigo_funcion : `${cur.codigo_dp}-FC01`;
      if (!funcionId) {
        const fcRes = await client.query(
          'SELECT id, codigo_funcion FROM dp_funciones WHERE codigo_dp = $1 ORDER BY codigo_funcion, id LIMIT 1',
          [cur.codigo_dp]
        );
        if (fcRes.rows.length) {
          funcionId = fcRes.rows[0].id;
          fcCode = fcRes.rows[0].codigo_funcion;
        } else {
          const insFc = await client.query(
            `INSERT INTO dp_funciones (codigo_dp, codigo_funcion, descripcion, estatus_aprobacion)
             VALUES ($1, $2, 'Funciones generales del puesto', 'APROBADA') RETURNING id`,
            [cur.codigo_dp, fcCode]
          );
          funcionId = insFc.rows[0].id;
        }
      }
      const dpNum = String(cur.codigo_dp || '').replace(/^DP/i, '');
      const fcNum = fcCode.replace(/^.*FC/i, '').replace(/\D/g, '').padStart(2, '0') || '01';
      const prefGen = `DP-${dpNum}-FC${fcNum}-`;

      const exGen = await client.query(
        'SELECT codigo_actividad FROM dp_actividades WHERE codigo_dp = $1 AND codigo_actividad LIKE $2',
        [cur.codigo_dp, `${prefGen}%`]
      );
      let maxG = 0;
      for (const r of exGen.rows) {
        const parts = String(r.codigo_actividad || '').split('-');
        const last = Number(parts[parts.length - 1]);
        if (!Number.isNaN(last) && last > maxG) maxG = last;
      }
      const codGen = `${prefGen}${String(maxG + 1).padStart(2, '0')}`;

      await client.query(
        `INSERT INTO dp_actividades (codigo_dp, funcion_id, codigo_actividad, descripcion, estatus_aprobacion, activa)
         VALUES ($1, $2, $3, $4, 'APROBADA', TRUE)`,
        [cur.codigo_dp, funcionId, codGen, descFinal]
      );
      await client.query(
        `UPDATE area_dp_actividades SET estatus_aprobacion = 'APROBADA', activa = FALSE, descripcion = $1 WHERE id = $2`,
        [descFinal, idAct]
      );
      await client.query('COMMIT');
      return res.json({ ok: true, estatus: 'PROMOVIDA_GENERAL', codigo_general: codGen });
    }

    await client.query(
      `UPDATE area_dp_actividades SET estatus_aprobacion = 'APROBADA', activa = TRUE, descripcion = $1 WHERE id = $2`,
      [descFinal, idAct]
    );
    await client.query('COMMIT');
    res.json({ ok: true, estatus: 'APROBADA' });
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('[PATCH /api/propuestas-area/:id]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  } finally {
    if (client) client.release();
  }
});

app.get('/api/cortes', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  try {
    await asegurarTablasSoporte();
    const r = await pool.query(`
      SELECT l.id, l.titulo, l.periodo, l.activo, l.creado_por, l.creado_en,
        (SELECT COUNT(*)::int FROM paquetes_area_enlaces p WHERE p.lote_id = l.id) AS total_areas,
        (SELECT COUNT(DISTINCT f.id_empleado)::int FROM evaluaciones_folios f WHERE f.lote_id = l.id::text) AS total_evaluados
      FROM lotes_evaluacion l
      ORDER BY l.id DESC
    `);
    res.json(r.rows);
  } catch (err) {
    console.error('[GET /api/cortes]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.post('/api/cortes', verificarToken, requerirRol('SUPER_ADMIN'), async (req, res) => {
  const titulo = String((req.body && req.body.titulo) || '').trim();
  const periodo = String((req.body && req.body.periodo) || '').trim() || null;
  if (!titulo) return res.status(400).json({ error: 'Debes indicar el título del corte (ej. Evaluación Anual 2026).' });

  let client;
  try {
    client = await pool.connect();
    await asegurarTablasSoporte();
    await client.query('BEGIN');

    const insLote = await client.query(
      `INSERT INTO lotes_evaluacion (titulo, periodo, activo, creado_por)
       VALUES ($1, $2, TRUE, $3) RETURNING id, titulo, periodo, activo, creado_en`,
      [titulo, periodo, req.usuario.username]
    );
    const lote = insLote.rows[0];

    const areasEval = await client.query(`
      SELECT a.codigo_area, a.titulo_area, NULLIF(TRIM(a.jefe_nombre), '') AS jefe_nombre,
        COUNT(e.id_empleado) FILTER (
          WHERE UPPER(COALESCE(e.codigo_dp,'')) NOT LIKE 'DPM%'
            AND COALESCE(e.excluido_evaluacion,FALSE) = FALSE
            AND COALESCE(e.codigo_dp,'') <> 'DP_PEND'
        )::int AS evaluables
      FROM areas a
      LEFT JOIN empleados e ON e.codigo_area = a.codigo_area
      GROUP BY a.codigo_area, a.titulo_area, a.jefe_nombre
      HAVING COUNT(e.id_empleado) FILTER (
        WHERE UPPER(COALESCE(e.codigo_dp,'')) NOT LIKE 'DPM%'
          AND COALESCE(e.excluido_evaluacion,FALSE) = FALSE
          AND COALESCE(e.codigo_dp,'') <> 'DP_PEND'
      ) > 0
      ORDER BY a.codigo_area
    `);

    let creados = 0;
    for (const a of areasEval.rows) {
      const token = crypto.randomBytes(20).toString('hex');
      await client.query(
        `INSERT INTO paquetes_area_enlaces (lote_id, codigo_area, token, jefe_asignado, activo)
         VALUES ($1, $2, $3, $4, TRUE)
         ON CONFLICT (lote_id, codigo_area) DO NOTHING`,
        [lote.id, a.codigo_area, token, a.jefe_nombre || null]
      );
      creados++;
    }

    await client.query('COMMIT');
    res.json({ ok: true, corte: lote, paquetes_generados: creados });
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('[POST /api/cortes]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  } finally {
    if (client) client.release();
  }
});

app.get('/api/cortes/:lote_id/paquetes', verificarToken, requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'), async (req, res) => {
  const loteId = parseInt(req.params.lote_id, 10);
  if (!loteId) return res.status(400).json({ error: 'lote_id inválido' });
  try {
    await asegurarTablasSoporte();
    const lRes = await pool.query('SELECT * FROM lotes_evaluacion WHERE id = $1', [loteId]);
    if (!lRes.rows.length) return res.status(404).json({ error: 'Corte no encontrado' });

    const pRes = await pool.query(`
      SELECT p.id, p.lote_id, p.codigo_area, a.titulo_area, a.jefe_nombre, a.correo_1, a.correo_2, a.correo_3,
        p.jefe_asignado, p.evaluador_confirmado, p.evaluador_matricula, p.evaluador_cargo,
        p.token, p.activo, p.ultimo_acceso,
        (SELECT COUNT(*)::int FROM empleados e
         WHERE e.codigo_area = p.codigo_area
           AND UPPER(COALESCE(e.codigo_dp,'')) NOT LIKE 'DPM%'
           AND COALESCE(e.excluido_evaluacion,FALSE) = FALSE
           AND COALESCE(e.codigo_dp,'') <> 'DP_PEND') AS total_evaluables,
        (SELECT COUNT(*)::int FROM empleados e
         WHERE e.codigo_area = p.codigo_area AND e.codigo_dp = 'DP_PEND') AS total_pendientes_dp,
        (SELECT COUNT(DISTINCT f.id_empleado)::int FROM evaluaciones_folios f
         JOIN empleados e2 ON e2.id_empleado = f.id_empleado
         WHERE f.lote_id = p.lote_id::text AND e2.codigo_area = p.codigo_area) AS total_evaluados
      FROM paquetes_area_enlaces p
      LEFT JOIN areas a ON a.codigo_area = p.codigo_area
      WHERE p.lote_id = $1
      ORDER BY p.codigo_area
    `, [loteId]);

    // A1: el token del paquete da acceso público a la evaluación del área; solo SUPER_ADMIN lo ve.
    const esSuperAdmin = req.usuario && req.usuario.rol === 'SUPER_ADMIN';
    const corte = { ...lRes.rows[0] };
    const paquetes = pRes.rows.map((p) => (esSuperAdmin ? p : { ...p, token: null }));
    if (!esSuperAdmin) corte.token = null;
    res.json({ corte, paquetes });
  } catch (err) {
    console.error('[GET /api/cortes/:lote_id/paquetes]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.patch('/api/paquetes/:id', verificarToken, requerirRol('SUPER_ADMIN'), async (req, res) => {
  const idPaq = parseInt(req.params.id, 10);
  if (!idPaq) return res.status(400).json({ error: 'ID de paquete inválido' });
  const { jefe_asignado, activo, regenerar_token } = req.body || {};
  try {
    await asegurarTablasSoporte();
    const curRes = await pool.query('SELECT * FROM paquetes_area_enlaces WHERE id = $1', [idPaq]);
    if (!curRes.rows.length) return res.status(404).json({ error: 'Paquete no encontrado' });
    const cur = curRes.rows[0];

    const nuevoJefe = jefe_asignado !== undefined ? (String(jefe_asignado || '').trim() || null) : cur.jefe_asignado;
    const nuevoActivo = activo !== undefined ? Boolean(activo) : cur.activo;
    const nuevoToken = regenerar_token ? crypto.randomBytes(20).toString('hex') : cur.token;

    await pool.query(
      `UPDATE paquetes_area_enlaces
       SET jefe_asignado = $1, activo = $2, token = $3
       WHERE id = $4`,
      [nuevoJefe, nuevoActivo, nuevoToken, idPaq]
    );
    if (jefe_asignado !== undefined && nuevoJefe) {
      await pool.query('UPDATE areas SET jefe_nombre = $1 WHERE codigo_area = $2', [nuevoJefe, cur.codigo_area]);
    }
    res.json({ ok: true, id: idPaq, jefe_asignado: nuevoJefe, activo: nuevoActivo, token: nuevoToken });
  } catch (err) {
    console.error('[PATCH /api/paquetes/:id]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

// --- RUTAS PÚBLICAS POR TOKEN ÚNICO DE ÁREA (PARA EVALUADORES / JEFES) ---
app.get('/api/public/paquete/:token', async (req, res) => {
  const token = String(req.params.token || '').trim();
  if (!token) return res.status(400).json({ error: 'Token requerido' });
  try {
    await asegurarTablasSoporte();
    const pRes = await pool.query(`
      SELECT p.*, l.titulo AS lote_titulo, l.periodo AS lote_periodo, l.activo AS lote_activo, l.estatus AS lote_estatus,
        a.titulo_area, a.jefe_nombre
      FROM paquetes_area_enlaces p
      JOIN lotes_evaluacion l ON l.id::text = p.lote_id::text
      LEFT JOIN areas a ON a.codigo_area = p.codigo_area
      WHERE p.token = $1
    `, [token]);
    if (!pRes.rows.length) return res.status(404).json({ error: 'Enlace de evaluación no válido o inexistente.' });
    const paq = pRes.rows[0];
    if (!paq.activo || !paq.lote_activo || String(paq.lote_estatus || '').trim().toUpperCase() !== 'ABIERTO') {
      return res.status(403).json({ error: 'Este enlace de evaluación se encuentra cerrado o desactivado por Recursos Humanos.' });
    }

    await pool.query('UPDATE paquetes_area_enlaces SET ultimo_acceso = NOW() WHERE id = $1', [paq.id]);

    const empRes = await pool.query(`
      SELECT e.persona_id, e.id_empleado,
        COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_completo,
        e.codigo_dp, d.titulo_puesto, e.turno, e.tipo_nomina,
        f.folio, f.actualizado_en AS fecha_evaluacion
      FROM empleados e
      LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
      LEFT JOIN evaluaciones_folios f ON f.lote_id = $1 AND f.id_empleado = e.id_empleado
      WHERE e.codigo_area = $2
        AND UPPER(COALESCE(e.codigo_dp,'')) NOT LIKE 'DPM%'
        AND COALESCE(e.excluido_evaluacion,FALSE) = FALSE
        AND COALESCE(e.codigo_dp,'') <> 'DP_PEND'
      ORDER BY e.apellido_paterno NULLS LAST, e.apellido_materno NULLS LAST, e.nombre NULLS LAST
    `, [paq.lote_id, paq.codigo_area]);

    res.json({
      paquete: {
        id: paq.id,
        lote_id: paq.lote_id,
        lote_titulo: paq.lote_titulo,
        lote_periodo: paq.lote_periodo,
        codigo_area: paq.codigo_area,
        titulo_area: paq.titulo_area,
        jefe_asignado: paq.jefe_asignado || paq.jefe_nombre || '',
        evaluador_confirmado: paq.evaluador_confirmado || '',
        evaluador_matricula: paq.evaluador_matricula || '',
        evaluador_cargo: paq.evaluador_cargo || ''
      },
      empleados: empRes.rows
    });
  } catch (err) {
    console.error('[GET /api/public/paquete/:token]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.patch('/api/public/paquete/:token/evaluador', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const nombre = String((req.body && req.body.evaluador_confirmado) || '').trim();
  const matricula = String((req.body && req.body.evaluador_matricula) || '').trim() || null;
  const cargo = String((req.body && req.body.evaluador_cargo) || '').trim() || null;
  if (!nombre) return res.status(400).json({ error: 'Ingresa el nombre completo del evaluador.' });
  try {
    const vig = await obtenerPaquetePublicoVigente(pool, token);
    if (vig.error) return res.status(403).json({ error: vig.error });
    const r = await pool.query(
      `UPDATE paquetes_area_enlaces
       SET evaluador_confirmado = $1, evaluador_matricula = $2, evaluador_cargo = $3, ultimo_acceso = NOW()
       WHERE token = $4 AND activo = TRUE RETURNING id`,
      [nombre, matricula, cargo, token]
    );
    if (!r.rows.length) return res.status(404).json({ error: 'Enlace no válido o inactivo.' });
    res.json({ ok: true });
  } catch (err) {
    console.error('[PATCH /api/public/paquete/:token/evaluador]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

// A10: un enlace público solo es utilizable si el paquete y su corte están activos y el corte sigue ABIERTO.
async function obtenerPaquetePublicoVigente(db, token) {
  const r = await db.query(
    `SELECT p.*, l.activo AS lote_activo, l.estatus AS lote_estatus
     FROM paquetes_area_enlaces p
     JOIN lotes_evaluacion l ON l.id::text = p.lote_id::text
     WHERE p.token = $1`,
    [token]
  );
  if (!r.rows.length) return { error: 'Enlace no válido o inactivo.' };
  const paq = r.rows[0];
  if (!paq.activo || !paq.lote_activo) return { error: 'Enlace no válido o inactivo.' };
  if (String(paq.lote_estatus || '').trim().toUpperCase() !== 'ABIERTO') {
    return { error: 'El corte de evaluación está cerrado o expirado.' };
  }
  return { paq };
}

// A10: tras registrar la negativa de firma ante testigos (Política 5.7) el folio queda bloqueado.
async function folioBloqueadoPorFirma(db, loteId, idEmp) {
  const r = await db.query(
    'SELECT negativa_firma FROM evaluaciones_folios WHERE lote_id = $1::text AND id_empleado = $2',
    [String(loteId), idEmp]
  );
  return r.rows.some((f) => f.negativa_firma === true);
}

// A11: catálogo de actividades evaluables del trabajador (mismas reglas que se muestran al evaluador).
async function obtenerActividadesPublicas(db, codigoArea, codigoDp) {
  const actGen = await db.query(
    `SELECT a.codigo_actividad, a.descripcion, a.estatus_aprobacion, f.codigo_funcion, f.descripcion AS funcion_clave_desc, 'GENERAL' AS alcance
     FROM dp_actividades a
     LEFT JOIN dp_funciones f ON f.id = a.funcion_id
     WHERE a.codigo_dp = $1 AND a.activa = TRUE AND a.estatus_aprobacion = 'APROBADA'
     ORDER BY a.codigo_actividad, a.id`,
    [codigoDp]
  );
  let actAreaRows = [];
  try {
    const actArea = await db.query(
      `SELECT aa.codigo_actividad, aa.descripcion, aa.estatus_aprobacion,
              COALESCE(aa.codigo_funcion, f.codigo_funcion) AS codigo_funcion,
              f.descripcion AS funcion_clave_desc, 'AREA' AS alcance
       FROM area_dp_actividades aa
       LEFT JOIN dp_funciones f ON f.id = aa.funcion_id
       WHERE aa.codigo_area = $1 AND aa.codigo_dp = $2 AND aa.activa = TRUE AND aa.estatus_aprobacion IN ('APROBADA', 'PENDIENTE')
       ORDER BY aa.codigo_actividad, aa.id`,
      [codigoArea, codigoDp]
    );
    actAreaRows = actArea.rows;
  } catch (_) {}
  return [...actGen.rows, ...actAreaRows];
}

const CALIFICACIONES_VALIDAS = new Set(['S', 'A', 'B', 'C', 'D']);

app.get('/api/public/paquete/:token/empleado/:id_empleado', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const idEmp = String(req.params.id_empleado || '').trim();
  try {
    const vig = await obtenerPaquetePublicoVigente(pool, token);
    if (vig.error) return res.status(403).json({ error: vig.error });
    const paq = vig.paq;

    const empRes = await pool.query(`
      SELECT e.*, d.titulo_puesto, a.titulo_area
      FROM empleados e
      LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
      LEFT JOIN areas a ON a.codigo_area = e.codigo_area
      WHERE e.id_empleado = $1 AND e.codigo_area = $2
    `, [idEmp, paq.codigo_area]);
    if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no pertenece a esta área.' });
    const emp = empRes.rows[0];

    const funcRes = await pool.query(
      `SELECT id, codigo_funcion, descripcion FROM dp_funciones WHERE codigo_dp = $1 ORDER BY codigo_funcion, id`,
      [emp.codigo_dp]
    );
    const actividades = await obtenerActividadesPublicas(pool, paq.codigo_area, emp.codigo_dp);

    const detRes = await pool.query(
      `SELECT codigo_actividad, calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones
       FROM evaluaciones_detalle WHERE lote_id = $1 AND id_empleado = $2`,
      [paq.lote_id, idEmp]
    );
    const detMap = new Map(detRes.rows.map((d) => [d.codigo_actividad, d]));

    const folRes = await pool.query('SELECT folio, evaluado_por, actualizado_en FROM evaluaciones_folios WHERE lote_id = $1 AND id_empleado = $2', [paq.lote_id, idEmp]);

    let folio_actual = null;
    try {
      const fRes = await pool.query('SELECT * FROM evaluaciones_folios WHERE lote_id = $1::text AND id_empleado = $2 ORDER BY actualizado_en DESC LIMIT 1', [String(paq.lote_id), idEmp]);
      if (fRes.rows.length) folio_actual = fRes.rows[0];
    } catch (_) {}
    const perfilMem = await obtenerPerfilMemoriaEmpleado(pool, emp, paq.codigo_area);
    const bloqueadoFirma = await folioBloqueadoPorFirma(pool, paq.lote_id, idEmp);
    res.json({
      empleado: emp,
      bloqueado_firma: bloqueadoFirma,
      folio: folRes.rows[0] || null,
      funciones_clave: funcRes.rows,
      actividades: actividades.map((a) => ({
        ...a,
        ...(detMap.get(a.codigo_actividad) || {
          calificacion_habilidades: 'B',
          calificacion_conocimientos: 'B',
          calificacion_resultados: 'B',
          observaciones: ''
        })
      })), folio_actual, perfil_memoria: { configurado: perfilMem.configurado, actualizado_en: perfilMem.actualizado_en, actualizado_por: perfilMem.actualizado_por }, perfil_mapa: perfilMem.mapa });
  } catch (err) {
    console.error('[GET /api/public/paquete/:token/empleado/:id_empleado]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.post('/api/public/paquete/:token/empleado/:id_empleado', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const idEmp = String(req.params.id_empleado || '').trim();
  const { evaluaciones, evaluador_nombre, ahv, negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre } = req.body || {};
  if (!Array.isArray(evaluaciones) || !evaluaciones.length) {
    return res.status(400).json({ error: 'No se recibieron calificaciones de actividades.' });
  }

  let client;
  try {
    client = await pool.connect();
    await client.query('BEGIN');
    const vig = await obtenerPaquetePublicoVigente(client, token);
    if (vig.error) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(403).json({ error: vig.error });
    }
    const paq = vig.paq;

    const empRes = await client.query('SELECT id_empleado, persona_id, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1 AND codigo_area = $2', [idEmp, paq.codigo_area]);
    if (!empRes.rows.length) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(404).json({ error: 'Trabajador no encontrado en esta área.' });
    }
    const emp = empRes.rows[0];

    if (await folioBloqueadoPorFirma(client, paq.lote_id, idEmp)) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(409).json({ error: 'La evaluación ya tiene registrada la constancia de firma y no puede modificarse.' });
    }

    // A11: solo actividades asignadas al trabajador, sin duplicados, con calificaciones del catálogo S/A/B/C/D,
    // y sin omitir ninguna actividad indispensable (evita esquivar el candado de seguridad).
    const actividadesPermitidas = await obtenerActividadesPublicas(client, paq.codigo_area, emp.codigo_dp);
    const codigosPermitidos = new Set(actividadesPermitidas.map((a) => String(a.codigo_actividad)));
    const excluidas = new Set();
    const perfilBody = req.body && req.body.perfil_actividades;
    if (Array.isArray(perfilBody) && perfilBody.length) {
      for (const p of perfilBody) {
        const cod = String((p && p.codigo_actividad) || '').trim();
        if (codigosPermitidos.has(cod) && p.incluida === false) excluidas.add(cod);
      }
    } else {
      const perfilMem = await obtenerPerfilMemoriaEmpleado(client, emp, paq.codigo_area);
      for (const [cod, inc] of Object.entries(perfilMem.mapa)) {
        if (codigosPermitidos.has(cod) && !inc) excluidas.add(cod);
      }
    }

    const evaluacionesLimpias = [];
    const vistos = new Set();
    for (const item of evaluaciones) {
      const cod = String((item && item.codigo_actividad) || '').trim();
      if (!codigosPermitidos.has(cod)) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(400).json({ error: `La actividad "${cod}" no está asignada a este trabajador.` });
      }
      if (excluidas.has(cod)) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(400).json({ error: `La actividad "${cod}" está marcada como no indispensable y no debe calificarse.` });
      }
      if (vistos.has(cod)) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(400).json({ error: `La actividad "${cod}" viene duplicada.` });
      }
      vistos.add(cod);
      const cals = ['calificacion_habilidades', 'calificacion_conocimientos', 'calificacion_resultados']
        .map((k) => String((item && item[k]) || '').trim().toUpperCase());
      if (!cals.every((c) => CALIFICACIONES_VALIDAS.has(c))) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(400).json({ error: `Calificación inválida en "${cod}": solo se admiten S, A, B, C o D.` });
      }
      evaluacionesLimpias.push({
        codigo_actividad: cod,
        calificacion_habilidades: cals[0],
        calificacion_conocimientos: cals[1],
        calificacion_resultados: cals[2],
        observaciones: String((item && item.observaciones) || '').trim() || null
      });
    }
    const faltantes = [...codigosPermitidos].filter((c) => !excluidas.has(c) && !vistos.has(c));
    if (faltantes.length) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      return res.status(400).json({ error: `Faltan calificar actividades asignadas: ${faltantes.join(', ')}` });
    }

    const nombreEval = String(evaluador_nombre || paq.evaluador_confirmado || paq.jefe_asignado || 'Jefe de Servicio').trim();
    if (evaluador_nombre && !paq.evaluador_confirmado) {
      await client.query('UPDATE paquetes_area_enlaces SET evaluador_confirmado = $1 WHERE id = $2', [nombreEval, paq.id]);
    }

    await client.query('DELETE FROM evaluaciones_detalle WHERE lote_id = $1 AND id_empleado = $2', [paq.lote_id, idEmp]);
    for (const item of evaluacionesLimpias) {
      await client.query(
        `INSERT INTO evaluaciones_detalle (lote_id, id_empleado, codigo_dp, codigo_actividad, calificacion_habilidades, calificacion_conocimientos, calificacion_resultados, observaciones)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [
          paq.lote_id,
          idEmp,
          emp.codigo_dp,
          item.codigo_actividad,
          item.calificacion_habilidades,
          item.calificacion_conocimientos,
          item.calificacion_resultados,
          item.observaciones
        ]
      );
    }

    const folExist = await client.query('SELECT folio FROM evaluaciones_folios WHERE lote_id = $1 AND id_empleado = $2', [paq.lote_id, idEmp]);
    let folio = folExist.rows[0] ? folExist.rows[0].folio : `EV-${paq.lote_id}-${paq.codigo_area}-${idEmp}`;
    const res8020 = calcularResumen8020Backend(evaluacionesLimpias, ahv);
    const negFlag = Boolean(negativa_firma);
    const fRetro = fecha_retroalimentacion ? String(fecha_retroalimentacion).slice(0, 10) : null;
    const t1 = testigo1_nombre ? String(testigo1_nombre).trim() : null;
    const t2 = testigo2_nombre ? String(testigo2_nombre).trim() : null;
    if (folExist.rows.length) {
      await client.query(
        `UPDATE evaluaciones_folios
         SET evaluado_por = $1, codigo_dp = $2, codigo_area = $3,
             ahv_detalle = $4::jsonb, promedio_tecnico = $5, promedio_ahv = $6, promedio_ponderado = $7,
             calificacion_global = $8, candado_seguridad = $9, motivo_candado = $10,
             negativa_firma = $11, fecha_retroalimentacion = $12, testigo1_nombre = $13, testigo2_nombre = $14,
             actualizado_en = NOW()
         WHERE lote_id = $15::text AND id_empleado = $16`,
        [nombreEval, emp.codigo_dp, paq.codigo_area, JSON.stringify(res8020.ahv_detalle),
         res8020.promedio_tecnico, res8020.promedio_ahv, res8020.promedio_ponderado, res8020.calificacion_global,
         res8020.candado_seguridad, res8020.motivo_candado, negFlag, fRetro, t1, t2, String(paq.lote_id), idEmp]
      );
    } else {
      await client.query(
        `INSERT INTO evaluaciones_folios
           (folio, lote_id, id_empleado, codigo_dp, codigo_area, evaluado_por,
            ahv_detalle, promedio_tecnico, promedio_ahv, promedio_ponderado, calificacion_global,
            candado_seguridad, motivo_candado, negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre, actualizado_en)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, NOW())`,
        [folio, String(paq.lote_id), idEmp, emp.codigo_dp, paq.codigo_area, nombreEval,
         JSON.stringify(res8020.ahv_detalle), res8020.promedio_tecnico, res8020.promedio_ahv,
         res8020.promedio_ponderado, res8020.calificacion_global, res8020.candado_seguridad,
         res8020.motivo_candado, negFlag, fRetro, t1, t2]
      );
    }

    if (Array.isArray(req.body && req.body.perfil_actividades) && req.body.perfil_actividades.length) {
      await guardarPerfilMemoriaEmpleado(client, emp, paq.codigo_area, req.body.perfil_actividades, nombreEval);
    }
    await client.query('COMMIT');
    res.json({ ok: true, folio, evaluado_por: nombreEval, resumen: res8020 });
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_) {}
    console.error('[POST /api/public/paquete/:token/empleado/:id_empleado]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  } finally {
    if (client) client.release();
  }
});

app.get('/api/empleados/directorio',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const codigoArea = String(req.query.codigo_area || '').trim();
    const q = String(req.query.q || '').trim();
    const estatus = String(req.query.estatus || 'TODOS').trim().toUpperCase();
    const limit = Math.min(Math.max(parseInt(req.query.limit || '150', 10) || 150, 1), 500);
    const offset = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);

    try {
      await asegurarTablasSoporte();

      const baseParams = [];
      let baseWhere = 'WHERE 1=1';
      if (codigoArea) {
        baseParams.push(codigoArea);
        baseWhere += ` AND e.codigo_area = $${baseParams.length}`;
      }
      if (q) {
        const qSinNum = q.replace(/^#/, '');
        const like = `%${qSinNum}%`;
        baseParams.push(like);
        const pLike = `$${baseParams.length}`;
        baseParams.push(qSinNum);
        const pExact = `$${baseParams.length}`;
        baseWhere += ` AND (
          CAST(e.persona_id AS TEXT) = ${pExact}
          OR e.id_empleado ILIKE ${pLike}
          OR COALESCE(e.nombre, '') ILIKE ${pLike}
          OR COALESCE(e.apellido_paterno, '') ILIKE ${pLike}
          OR COALESCE(e.apellido_materno, '') ILIKE ${pLike}
          OR COALESCE(e.nombre_completo, '') ILIKE ${pLike}
          OR CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno) ILIKE ${pLike}
          OR COALESCE(e.dp_titulo_original, '') ILIKE ${pLike}
          OR EXISTS (
            SELECT 1 FROM empleados_matriculas m2
            WHERE m2.persona_id = e.persona_id AND m2.id_empleado ILIKE ${pLike}
          )
        )`;
      }

      const resResumen = await pool.query(
        `SELECT
           COUNT(*)::int AS total_filtro,
           COUNT(*) FILTER (WHERE UPPER(COALESCE(e.codigo_dp, '')) NOT LIKE 'DPM%' AND COALESCE(e.excluido_evaluacion, FALSE) = FALSE AND COALESCE(e.codigo_dp, '') <> 'DP_PEND')::int AS evaluables,
           COUNT(*) FILTER (WHERE e.codigo_dp = 'DP_PEND')::int AS pendientes_dp,
           COUNT(*) FILTER (WHERE UPPER(COALESCE(e.codigo_dp, '')) LIKE 'DPM%' OR COALESCE(e.excluido_evaluacion, FALSE) = TRUE)::int AS excluidos_dpm
         FROM empleados e
         ${baseWhere}`,
        baseParams
      );

      let extraWhere = '';
      if (estatus === 'EVALUABLES') {
        extraWhere = ` AND UPPER(COALESCE(e.codigo_dp, '')) NOT LIKE 'DPM%' AND COALESCE(e.excluido_evaluacion, FALSE) = FALSE AND COALESCE(e.codigo_dp, '') <> 'DP_PEND'`;
      } else if (estatus === 'PENDIENTES') {
        extraWhere = ` AND e.codigo_dp = 'DP_PEND'`;
      } else if (estatus === 'EXCLUIDOS') {
        extraWhere = ` AND (UPPER(COALESCE(e.codigo_dp, '')) LIKE 'DPM%' OR COALESCE(e.excluido_evaluacion, FALSE) = TRUE)`;
      }

      const listParams = [...baseParams, limit, offset];
      const pLim = `$${listParams.length - 1}`;
      const pOff = `$${listParams.length}`;

      const resFilas = await pool.query(
        `SELECT
           e.persona_id,
           e.id_empleado,
           e.nombre,
           e.apellido_paterno,
           e.apellido_materno,
           COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_completo,
           e.codigo_area,
           a.titulo_area,
           e.codigo_dp,
           d.titulo_puesto,
           e.dp_titulo_original,
           e.turno,
           e.tipo_nomina,
           e.fecha_ingreso,
           (COALESCE(e.excluido_evaluacion, FALSE) OR UPPER(COALESCE(e.codigo_dp, '')) LIKE 'DPM%') AS excluido_evaluacion,
           (SELECT STRING_AGG(m.id_empleado, ', ' ORDER BY m.id)
            FROM empleados_matriculas m
            WHERE m.persona_id = e.persona_id AND m.vigente = FALSE) AS matriculas_anteriores
         FROM empleados e
         LEFT JOIN areas a ON a.codigo_area = e.codigo_area
         LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
         ${baseWhere}
         ${extraWhere}
         ORDER BY e.codigo_area NULLS LAST, e.apellido_paterno NULLS LAST, e.apellido_materno NULLS LAST, e.nombre NULLS LAST
         LIMIT ${pLim} OFFSET ${pOff}`,
        listParams
      );

      const resConteoAreas = await pool.query(
        `SELECT COALESCE(codigo_area, '') AS codigo_area, COUNT(*)::int AS total
         FROM empleados
         GROUP BY COALESCE(codigo_area, '')`
      );
      const conteoPorArea = {};
      for (const r of resConteoAreas.rows) {
        conteoPorArea[r.codigo_area] = r.total;
      }

      res.json({
        resumen: resResumen.rows[0] || { total_filtro: 0, evaluables: 0, pendientes_dp: 0, excluidos_dpm: 0 },
        conteo_por_area: conteoPorArea,
        limit,
        offset,
        filas: resFilas.rows,
      });
    } catch (err) {
      console.error('[GET /api/empleados/directorio]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.get(
  '/api/empleados/auditoria-dp',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const soloPendientes = req.query.solo_pendientes === '1';
    try {
      const whereClause = soloPendientes ? "WHERE e.codigo_dp = 'DP_PEND'" : '';
      const r = await pool.query(
        `SELECT e.id_empleado,
                COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_completo,
                e.codigo_area,
                e.dp_titulo_original,
                e.codigo_dp,
                d.titulo_puesto AS titulo_dp_catalogo
         FROM empleados e
         LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
         ${whereClause}
         ORDER BY (e.codigo_dp = 'DP_PEND') DESC, e.codigo_area, e.id_empleado`
      );
      res.json({ total: r.rows.length, filas: r.rows });
    } catch (err) {
      console.error('[GET /api/empleados/auditoria-dp]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);


    app.get(
      '/api/empleados/buscar',
      verificarToken,
      requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
      async (req, res) => {
        const q = String(req.query.q || '').trim();
        if (!q) return res.json([]);
        try {
          const like = `%${q}%`;
          const r = await pool.query(
            `SELECT e.id_empleado,
                    COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_completo,
                    e.codigo_area,
                    a.titulo_area,
                    e.codigo_dp,
                    d.titulo_puesto,
                    e.dp_titulo_original,
                    (COALESCE(e.excluido_evaluacion, FALSE) OR UPPER(COALESCE(e.codigo_dp, '')) LIKE 'DPM%') AS excluido_evaluacion
             FROM empleados e
             LEFT JOIN areas a ON a.codigo_area = e.codigo_area
             LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
             LEFT JOIN empleados_matriculas m ON m.persona_id = e.persona_id
             WHERE e.id_empleado ILIKE $1 OR COALESCE(m.id_empleado, '') ILIKE $1
                OR COALESCE(e.nombre_completo, '') ILIKE $1
                OR CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno) ILIKE $1
                OR COALESCE(e.dp_titulo_original, '') ILIKE $1
             ORDER BY (e.id_empleado = $2) DESC, e.apellido_paterno, e.nombre
             LIMIT 25`,
            [like, q]
          );
          res.json(r.rows);
        } catch (err) {
          console.error('[GET /api/empleados/buscar]', err);
          res.status(500).json({ error: seg.msgCliente(err) });
        }
      }
    );

    app.get(
      '/api/empleados/:id_empleado/historial',
      verificarToken,
      requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
      async (req, res) => {
        const idEmp = String(req.params.id_empleado || '').trim();
        try {
          await asegurarTablasSoporte();

          const empRes = await pool.query(
            `SELECT e.*,
                    d.titulo_puesto,
                    a.titulo_area,
                    a.jefe_nombre
             FROM empleados e
             LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
             LEFT JOIN areas a ON a.codigo_area = e.codigo_area
             WHERE e.id_empleado = $1 OR e.persona_id = (SELECT persona_id FROM empleados_matriculas WHERE id_empleado = $1 LIMIT 1)
             ORDER BY (e.id_empleado = $1) DESC LIMIT 1`,
            [idEmp]
          );
          if (!empRes.rows.length) {
            return res.status(404).json({ error: 'Trabajador no encontrado' });
          }

          const emp = empRes.rows[0];
          emp.excluido_evaluacion = Boolean(emp.excluido_evaluacion) || String(emp.codigo_dp || '').toUpperCase().startsWith('DPM');

          // Lotes disponibles para etiquetar cada corte
          const lotesMap = new Map();
          try {
            const lRes = await pool.query('SELECT * FROM lotes_evaluacion');
            for (const row of lRes.rows) {
              const lid = String(row.id);
              lotesMap.set(lid, row.titulo || row.nombre_lote || row.descripcion || `Corte #${lid}`);
            }
          } catch (_) {}

          // Folios registrados del trabajador
          const folRes = await pool.query(
            `SELECT id, folio, lote_id, codigo_dp, codigo_area, evaluado_por, actualizado_en
             FROM evaluaciones_folios
             WHERE id_empleado = $1
             ORDER BY actualizado_en DESC, id DESC`,
            [idEmp]
          );

          // Detalle de actividades evaluadas
          const detRes = await pool.query(
            `SELECT ed.id,
                    COALESCE(ed.lote_id::text, 'SIN_LOTE') AS lote_key,
                    ed.lote_id,
                    ed.codigo_dp,
                    ed.codigo_actividad,
                    COALESCE(da.descripcion, aa.descripcion, ed.codigo_actividad) AS descripcion_actividad,
                    ed.calificacion_habilidades,
                    ed.calificacion_conocimientos,
                    ed.calificacion_resultados,
                    ed.observaciones
             FROM evaluaciones_detalle ed
             LEFT JOIN dp_actividades da
               ON da.codigo_dp = ed.codigo_dp AND da.codigo_actividad = ed.codigo_actividad
             LEFT JOIN area_dp_actividades aa
               ON aa.codigo_dp = ed.codigo_dp AND aa.codigo_actividad = ed.codigo_actividad
             WHERE ed.id_empleado = $1
             ORDER BY ed.lote_id DESC NULLS LAST, ed.codigo_actividad, ed.id`,
            [idEmp]
          );

          const gruposEval = new Map();
          for (const f of folRes.rows) {
            const key = f.lote_id ? String(f.lote_id) : 'SIN_LOTE';
            if (!gruposEval.has(key)) {
              gruposEval.set(key, {
                lote_id: f.lote_id || null,
                lote_titulo: f.lote_id ? (lotesMap.get(String(f.lote_id)) || `Corte #${f.lote_id}`) : 'Evaluación General',
                folio: f.folio,
                codigo_dp: f.codigo_dp || emp.codigo_dp,
                codigo_area: f.codigo_area || emp.codigo_area,
                evaluado_por: f.evaluado_por || 'N/D',
                fecha: f.actualizado_en,
                actividades: [],
              });
            }
          }

          for (const d of detRes.rows) {
            const key = d.lote_key;
            if (!gruposEval.has(key)) {
              gruposEval.set(key, {
                lote_id: d.lote_id || null,
                lote_titulo: d.lote_id ? (lotesMap.get(String(d.lote_id)) || `Corte #${d.lote_id}`) : 'Evaluación General',
                folio: 'Sin folio',
                codigo_dp: d.codigo_dp || emp.codigo_dp,
                codigo_area: emp.codigo_area,
                evaluado_por: 'N/D',
                fecha: null,
                actividades: [],
              });
            }
            gruposEval.get(key).actividades.push(d);
          }

          const evaluaciones = [...gruposEval.values()].map((g) => {
            const pts = [];
            for (const act of g.actividades) {
              for (const c of [act.calificacion_habilidades, act.calificacion_conocimientos, act.calificacion_resultados]) {
                const v = letraAPuntos(c);
                if (v !== null) pts.push(v);
              }
            }
            const promedio = pts.length ? pts.reduce((a, b) => a + b, 0) / pts.length : null;
            const nivel = puntosALetra(promedio);
            return {
              ...g,
              total_actividades: g.actividades.length,
              promedio: promedio !== null ? Number(promedio.toFixed(1)) : null,
              calificacion: promedio !== null ? `${nivel} (${promedio.toFixed(1)})` : 'Sin calificar',
            };
          });

          const cambiosRes = await pool.query(
            `SELECT id, detalle_cambio, motivo, usuario, creado_en
             FROM historial_cambios_empleado
             WHERE persona_id = $1 OR id_empleado = $2
             ORDER BY id DESC`,
            [emp.persona_id, idEmp]
          );

          const matRes = await pool.query(
            `SELECT id, id_empleado, tipo_nomina, fecha_ingreso, vigente, creado_en
             FROM empleados_matriculas WHERE persona_id = $1
             ORDER BY vigente DESC, fecha_ingreso DESC NULLS LAST, id DESC`,
            [emp.persona_id]
          );
          let planesMejora = [];
          try {
            const idsMat = matRes.rows.map((m) => String(m.id_empleado));
            if (!idsMat.includes(String(emp.id_empleado))) idsMat.push(String(emp.id_empleado));
            const pmRes = await pool.query(
              `SELECT pm.*, a.titulo_area, d.titulo_puesto
               FROM planes_mejoramiento pm
               LEFT JOIN areas a ON a.codigo_area = pm.codigo_area
               LEFT JOIN descripciones_puesto d ON d.codigo_dp = pm.codigo_dp
               WHERE pm.id_empleado = ANY($1::text[])
               ORDER BY pm.creado_en DESC, pm.id DESC`,
              [idsMat]
            );
            planesMejora = pmRes.rows;
          } catch (_) {}

          emp.matricula_consultada_anterior = (idEmp !== String(emp.id_empleado)) ? idEmp : null;
          res.json({
            empleado: emp,
            matriculas: matRes.rows,
            evaluaciones,
            planes_mejoramiento: planesMejora,
            cambios: cambiosRes.rows,
          });
        } catch (err) {
          console.error('[GET /api/empleados/:id_empleado/historial]', req.params.id_empleado, err);
          res.status(500).json({ error: seg.msgCliente(err) });
        }
      }
    );

    app.patch(
      '/api/empleados/:id_empleado',
      verificarToken,
      requerirRol('SUPER_ADMIN'),
      async (req, res) => {
        const idEmp = String(req.params.id_empleado || '').trim();
        const { codigo_dp, codigo_area, turno, tipo_nomina, nuevo_id_empleado, fecha_ingreso, ubicacion_expediente, motivo, admin_password } = req.body;

        if (!seg.validarPassword(admin_password)) {
          return res.status(400).json({ error: 'Debes confirmar con la contraseña de SUPER_ADMIN para aplicar cambios.' });
        }
        const claveReauth = `reauth:${req.usuario.id}`;
        const esperaReauth = LIMITE_REAUTH.bloqueado(claveReauth);
        if (esperaReauth > 0) {
          seg.bitacora('reauth_bloqueada', { usuario: String(req.usuario.username || '').slice(0, 64) });
          res.set('Retry-After', String(esperaReauth));
          return res.status(429).json({ error: 'Demasiados intentos fallidos. Intenta más tarde.' });
        }

        try {
          const authRes = await pool.query(
            'SELECT id, username, password_hash, rol, activo FROM usuarios WHERE id = $1',
            [req.usuario.id]
          );
          const adminUser = authRes.rows[0];
          if (!adminUser || !adminUser.activo || adminUser.rol !== 'SUPER_ADMIN') {
            return res.status(403).json({ error: 'Solo una cuenta SUPER_ADMIN activa puede modificar el perfil del trabajador.' });
          }
          const claveValida = await seg.compararConstante(admin_password, adminUser.password_hash);
          if (!claveValida) {
            LIMITE_REAUTH.fallo(claveReauth);
            seg.bitacora('reauth_fallida', { usuario: String(req.usuario.username || '').slice(0, 64) });
            return res.status(401).json({ error: 'Contraseña de SUPER_ADMIN incorrecta. No se guardó ningún cambio.' });
          }
          LIMITE_REAUTH.exito(claveReauth);
        } catch (authErr) {
          console.error('[PATCH /api/empleados/:id_empleado]', authErr);
          return res.status(500).json({ error: 'Error validando credenciales de SUPER_ADMIN' });
        }

        let client;
        try {
          client = await pool.connect();
          await asegurarTablasSoporte();
          await client.query('BEGIN');

          const empRes = await client.query(
            'SELECT * FROM empleados WHERE id_empleado = $1 FOR UPDATE',
            [idEmp]
          );
          if (!empRes.rows.length) {
            try { await client.query('ROLLBACK'); } catch (_) {}
            return res.status(404).json({ error: 'Trabajador no encontrado' });
          }

          const actual = empRes.rows[0];
          // M1: resolver la tabla igual que el resto de consultas (search_path); current_schema() no es
          // el esquema de empleados (rrhh_maestro), lo que dejaba empCols vacío y "sets" sin columnas.
          const colsRes = await client.query(
            `SELECT attname AS column_name FROM pg_attribute
             WHERE attrelid = 'empleados'::regclass AND attnum > 0 AND NOT attisdropped`
          );
          const empCols = new Set(colsRes.rows.map((r) => r.column_name));

          const sets = [];
          const vals = [];
          const cambios = [];

          if (ubicacion_expediente !== undefined && empCols.has('ubicacion_expediente')) {
            const nuevaUbic = String(ubicacion_expediente || '').trim() || null;
            const prevUbic = String(actual.ubicacion_expediente || '').trim() || null;
            if (nuevaUbic !== prevUbic) {
              vals.push(nuevaUbic);
              sets.push(`ubicacion_expediente = $${vals.length}`);
              cambios.push(`Ubicación expediente: ${prevUbic || 'Sin asignar'} -> ${nuevaUbic || 'Sin asignar'}`);
            }
          }

          if (codigo_dp !== undefined) {
            const nuevoDp = String(codigo_dp || '').trim().toUpperCase();
            if (!nuevoDp) {
              try { await client.query('ROLLBACK'); } catch (_) {}
              return res.status(400).json({ error: 'El código DP no puede quedar vacío' });
            }
            const dpCheck = await client.query(
              'SELECT codigo_dp, titulo_puesto FROM descripciones_puesto WHERE codigo_dp = $1',
              [nuevoDp]
            );
            if (!dpCheck.rows.length) {
              try { await client.query('ROLLBACK'); } catch (_) {}
              return res.status(400).json({ error: `El puesto "${nuevoDp}" no existe en descripciones_puesto` });
            }
            if (nuevoDp !== String(actual.codigo_dp || '').trim().toUpperCase()) {
              vals.push(nuevoDp);
              sets.push(`codigo_dp = $${vals.length}`);
              cambios.push(`DP: ${actual.codigo_dp || 'N/D'} -> ${nuevoDp} (${dpCheck.rows[0].titulo_puesto})`);

              if (empCols.has('excluido_evaluacion')) {
                const excl = nuevoDp.startsWith('DPM');
                vals.push(excl);
                sets.push(`excluido_evaluacion = $${vals.length}`);
              }
            }
          }

          if (codigo_area !== undefined && empCols.has('codigo_area')) {
            const nuevaArea = String(codigo_area || '').trim();
            if (nuevaArea) {
              const areaCheck = await client.query(
                'SELECT codigo_area, titulo_area FROM areas WHERE codigo_area = $1',
                [nuevaArea]
              );
              if (!areaCheck.rows.length) {
                try { await client.query('ROLLBACK'); } catch (_) {}
                return res.status(400).json({ error: `El área "${nuevaArea}" no existe en el catálogo` });
              }
              if (nuevaArea !== String(actual.codigo_area || '').trim()) {
                vals.push(nuevaArea);
                sets.push(`codigo_area = $${vals.length}`);
                cambios.push(`Área: ${actual.codigo_area || 'N/D'} -> ${nuevaArea} (${areaCheck.rows[0].titulo_area || ''})`);
              }
            } else if (actual.codigo_area) {
              vals.push(null);
              sets.push(`codigo_area = $${vals.length}`);
              cambios.push(`Área: ${actual.codigo_area} -> (sin área)`);
            }
          }

          if (turno !== undefined && empCols.has('turno')) {
            const nuevoTurno = String(turno || '').trim() || null;
            if ((nuevoTurno || '') !== (actual.turno || '')) {
              vals.push(nuevoTurno);
              sets.push(`turno = $${vals.length}`);
              cambios.push(`Turno: ${actual.turno || 'N/D'} -> ${nuevoTurno || 'N/D'}`);
            }
          }

          if (fecha_ingreso !== undefined && empCols.has('fecha_ingreso')) {
            const nuevaFecha = normalizarFechaIngreso(fecha_ingreso);
            const actualFecha = actual.fecha_ingreso ? String(actual.fecha_ingreso).slice(0, 10) : null;
            if ((nuevaFecha || '') !== (actualFecha || '')) {
              vals.push(nuevaFecha || null);
              sets.push(`fecha_ingreso = $${vals.length}`);
              cambios.push(`Ingreso: ${actualFecha || 'N/D'} -> ${nuevaFecha || 'N/D'}`);
            }
          }

          const nuevoIdLimpio = String(nuevo_id_empleado || '').trim();
          let idFinal = idEmp;
          if (tipo_nomina !== undefined && empCols.has('tipo_nomina')) {
            const nNom = String(tipo_nomina || '').trim() || null;
            if ((nNom || '') !== (actual.tipo_nomina || '')) {
              vals.push(nNom);
              sets.push(`tipo_nomina = $${vals.length}`);
              cambios.push(`Nómina: ${actual.tipo_nomina || 'N/D'} -> ${nNom || 'N/D'}`);
            }
          }
          if (!sets.length && (!nuevoIdLimpio || nuevoIdLimpio === idEmp)) {
            try { await client.query('ROLLBACK'); } catch (_) {}
            return res.json({ ok: true, sin_cambios: true });
          }

          // M1: si solo cambia la matrícula no hay columnas que actualizar; evitar "UPDATE ... SET  WHERE".
          if (sets.length) {
            vals.push(idEmp);
            await client.query(
              `UPDATE empleados SET ${sets.join(', ')} WHERE id_empleado = $${vals.length}`,
              vals
            );
          }

          if (nuevoIdLimpio && nuevoIdLimpio !== idEmp) {
            const actUpd = (await client.query('SELECT * FROM empleados WHERE id_empleado = $1', [idEmp])).rows[0];
            await migrarMatriculaPersona(client, actUpd, nuevoIdLimpio, {}, empCols, String(motivo || '').trim() || 'Cambio manual de matrícula (CONTRATO → BASE)', req.usuario.username);
            cambios.unshift(`Matrícula: ${idEmp} -> ${nuevoIdLimpio}`);
            idFinal = nuevoIdLimpio;
          }
          await client.query(
            `INSERT INTO historial_cambios_empleado (id_empleado, persona_id, detalle_cambio, motivo, usuario) VALUES ($1, $2, $3, $4, $5)`,
            [idFinal, actual.persona_id, cambios.join(' | '), String(motivo || '').trim() || null, req.usuario.username]
          );
          await client.query('COMMIT');
          res.json({ ok: true, id_empleado_vigente: idFinal, cambios });
        } catch (err) {
          try { await client.query('ROLLBACK'); } catch (_) {}
          console.error('[PATCH /api/empleados/:id_empleado]', err);
          res.status(500).json({ error: seg.msgCliente(err) });
        } finally {
          if (client) client.release();
        }
      }
    );

    // ============================================================================
// FASE 2 SGC (MOP-HU-512-SQE-PR-01 Rev. 4):
// - Exclusiones temporales tipificadas (Politica 5.4)
// - Evaluacion Inicial de Competencias 1er Mes (MOP-HU-536-SQE-RC-13)
// - Reporte Consolidado de Cierre de Corte y DNC (MOP-HU-536-SQE-RC-17)
// ============================================================================
let __promise_asegurarTablasFase2 = null;
async function asegurarTablasFase2() {
  if (__promise_asegurarTablasFase2) return __promise_asegurarTablasFase2;
  __promise_asegurarTablasFase2 = (async () => {

  await pool.query(`
    
    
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
  `);

  })().catch((err) => { __promise_asegurarTablasFase2 = null; throw err; });
  return __promise_asegurarTablasFase2;
}

// 2.1 Evaluaciones Iniciales de Competencias (RC-13)
app.get(
  '/api/evaluaciones-iniciales',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const area = String(req.query.codigo_area || '').trim();
    const dictamen = String(req.query.dictamen || '').trim().toUpperCase();
    const q = String(req.query.q || '').trim();
    const idEmp = String(req.query.id_empleado || '').trim();
    try {
      await asegurarTablasFase2();
      const conds = [];
      const vals = [];
      if (area) { vals.push(area); conds.push(`ei.codigo_area = $${vals.length}`); }
      if (dictamen && dictamen !== 'TODOS') { vals.push(dictamen); conds.push(`UPPER(ei.dictamen) = $${vals.length}`); }
      if (idEmp) { vals.push(idEmp); conds.push(`ei.id_empleado = $${vals.length}`); }
      if (q) {
        vals.push(`%${q}%`);
        conds.push(`(ei.id_empleado ILIKE $${vals.length} OR ei.folio_inicial ILIKE $${vals.length} OR COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) ILIKE $${vals.length})`);
      }
      const whereSql = conds.length ? 'WHERE ' + conds.join(' AND ') : '';

      const regRes = await pool.query(`
        SELECT ei.*,
               COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_empleado,
               e.turno, e.ubicacion_expediente,
               d.titulo_puesto, a.titulo_area, a.jefe_nombre
        FROM evaluaciones_iniciales ei
        LEFT JOIN empleados e ON e.id_empleado = ei.id_empleado
        LEFT JOIN descripciones_puesto d ON d.codigo_dp = COALESCE(ei.codigo_dp, e.codigo_dp)
        LEFT JOIN areas a ON a.codigo_area = COALESCE(ei.codigo_area, e.codigo_area)
        ${whereSql}
        ORDER BY ei.creado_en DESC, ei.id DESC
      `, vals);

      const pendVals = [];
      let pendAreaSql = '';
      if (area) { pendVals.push(area); pendAreaSql = ` AND e.codigo_area = $${pendVals.length}`; }
      const pendRes = await pool.query(`
        SELECT e.id_empleado, e.persona_id,
               COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_empleado,
               e.codigo_dp, d.titulo_puesto, e.codigo_area, a.titulo_area, e.fecha_ingreso::text AS fecha_ingreso,
               (CURRENT_DATE - e.fecha_ingreso) AS dias_desde_ingreso
        FROM empleados e
        LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
        LEFT JOIN areas a ON a.codigo_area = e.codigo_area
        WHERE UPPER(COALESCE(e.codigo_dp, '')) NOT LIKE 'DPM%'
          AND e.fecha_ingreso IS NOT NULL
          AND e.fecha_ingreso >= (CURRENT_DATE - INTERVAL '120 days')
          AND NOT EXISTS (SELECT 1 FROM evaluaciones_iniciales ei WHERE ei.id_empleado = e.id_empleado)
          ${pendAreaSql}
        ORDER BY e.fecha_ingreso DESC
        LIMIT 80
      `, pendVals);

      const totalReg = regRes.rows.length;
      const oportunos = regRes.rows.filter(r => {
        if (!r.fecha_ingreso || !r.fecha_evaluacion) return true;
        const diff = (new Date(r.fecha_evaluacion) - new Date(r.fecha_ingreso)) / 86400000;
        return diff <= 30;
      }).length;
      const kpiOportunidad = totalReg ? Number(((oportunos / totalReg) * 100).toFixed(1)) : 100;

      res.json({
        evaluaciones: regRes.rows,
        pendientes: pendRes.rows,
        kpi_ed_02: { total: totalReg, oportunos, porcentaje: kpiOportunidad, meta: 95 }
      });
    } catch (err) {
      console.error('[GET /api/evaluaciones-iniciales]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.post(
  '/api/evaluaciones-iniciales',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const b = req.body || {};
    const idEmp = String(b.id_empleado || '').trim();
    const instructor = String(b.instructor_nombre || '').trim();
    if (!idEmp) return res.status(400).json({ error: 'id_empleado es obligatorio.' });
    if (!instructor) return res.status(400).json({ error: 'El nombre del instructor asignado es obligatorio.' });

    try {
      await asegurarTablasFase2();
      const empRes = await pool.query(
        'SELECT id_empleado, persona_id, codigo_dp, codigo_area, fecha_ingreso FROM empleados WHERE id_empleado = $1',
        [idEmp]
      );
      if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no encontrado.' });
      const emp = empRes.rows[0];
      if (String(emp.codigo_dp || '').toUpperCase().startsWith('DPM')) {
        return res.status(400).json({ error: 'Los médicos especialistas (DPM) están excluidos de este procedimiento (solo Personal Operativo del Hospital).' });
      }

      const dom1 = Boolean(b.dom1_funciones_ok);
      const dom2 = Boolean(b.dom2_normativa_ok);
      const dom3 = Boolean(b.dom3_seguridad_epp_ok);
      const dictamen = (dom1 && dom2 && dom3) ? 'COMPETENTE' : 'NO_COMPETENTE';
      const resolucion = dictamen === 'COMPETENTE'
        ? 'PROGRAMAR_EID_3M'
        : (['REFORZAMIENTO', 'REASIGNACION_PL02', 'TERMINO_CONTRACTUAL'].includes(b.resolucion) ? b.resolucion : 'REFORZAMIENTO');

      const fIng = b.fecha_ingreso
        ? String(b.fecha_ingreso).slice(0, 10)
        : (emp.fecha_ingreso ? new Date(emp.fecha_ingreso).toISOString().slice(0, 10) : null);
      const fLim = fIng ? new Date(new Date(fIng).getTime() + 30 * 86400000).toISOString().slice(0, 10) : null;
      const fEval = b.fecha_evaluacion ? String(b.fecha_evaluacion).slice(0, 10) : new Date().toISOString().slice(0, 10);
      const fProx3m = dictamen === 'COMPETENTE'
        ? new Date(new Date(fEval).getTime() + 90 * 86400000).toISOString().slice(0, 10)
        : null;

      const negFlag = Boolean(b.negativa_firma);
      if (negFlag && (!String(b.testigo1_nombre || '').trim() || !String(b.testigo2_nombre || '').trim())) {
        return res.status(400).json({ error: 'La constancia de negativa de firma requiere el nombre completo de ambos testigos de asistencia.' });
      }

      const ins = await pool.query(`
        INSERT INTO evaluaciones_iniciales
          (id_empleado, persona_id, codigo_dp, codigo_area, motivo, fecha_ingreso, fecha_limite, fecha_evaluacion,
           instructor_nombre, dom1_funciones_ok, dom1_evidencia, dom2_normativa_ok, dom2_metodo, dom2_evidencia,
           dom3_seguridad_epp_ok, dom3_evidencia, dictamen, resolucion, fecha_proxima_eid_3m, observaciones,
           negativa_firma, fecha_retroalimentacion, testigo1_nombre, testigo2_nombre, creado_por)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
        RETURNING *
      `, [
        idEmp,
        emp.persona_id || null,
        emp.codigo_dp || null,
        String(b.codigo_area || emp.codigo_area || '').trim() || null,
        ['NUEVO_INGRESO', 'CAMBIO_PUESTO', 'REASIGNACION'].includes(b.motivo) ? b.motivo : 'NUEVO_INGRESO',
        fIng, fLim, fEval,
        instructor,
        dom1, String(b.dom1_evidencia || '').trim() || null,
        dom2, String(b.dom2_metodo || 'CAMPO').trim().toUpperCase(), String(b.dom2_evidencia || '').trim() || null,
        dom3, String(b.dom3_evidencia || '').trim() || null,
        dictamen, resolucion, fProx3m,
        String(b.observaciones || '').trim() || null,
        negFlag,
        b.fecha_retroalimentacion ? String(b.fecha_retroalimentacion).slice(0, 10) : fEval,
        b.testigo1_nombre ? String(b.testigo1_nombre).trim() : null,
        b.testigo2_nombre ? String(b.testigo2_nombre).trim() : null,
        req.usuario.username
      ]);
      const row = ins.rows[0];
      const folio = `EIC-${new Date().getFullYear()}-${idEmp}-${row.id}`;
      const upd = await pool.query('UPDATE evaluaciones_iniciales SET folio_inicial = $1 WHERE id = $2 RETURNING *', [folio, row.id]);
      res.json({ ok: true, evaluacion: upd.rows[0] });
    } catch (err) {
      console.error('[POST /api/evaluaciones-iniciales]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

// 2.2 Reporte Consolidado de Cierre de Corte y DNC (MOP-HU-536-SQE-RC-17)
app.get(
  '/api/reportes/cierre-dnc',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const loteId = String(req.query.lote_id || '').trim();
    const codigoArea = String(req.query.codigo_area || '').trim();
    try {
      await asegurarTablasSoporte();
      await asegurarTablasFase2();

      let loteInfo = null;
      if (loteId) {
        const lr = await pool.query('SELECT * FROM lotes_evaluacion WHERE id::text = $1 LIMIT 1', [loteId]);
        if (lr.rows.length) loteInfo = lr.rows[0];
      }

      const empVals = [];
      let empWhere = 'WHERE 1=1';
      if (codigoArea) { empVals.push(codigoArea); empWhere += ` AND e.codigo_area = $${empVals.length}`; }

      const empRes = await pool.query(`
        SELECT e.id_empleado, e.persona_id,
               COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_completo,
               e.codigo_dp, e.codigo_area, e.excluido_evaluacion, e.exclusion_manual,
               e.tipo_exclusion, e.motivo_exclusion, e.fecha_reincorporacion::text AS fecha_reincorporacion,
               e.fecha_ingreso::text AS fecha_ingreso, a.titulo_area, d.titulo_puesto
        FROM empleados e
        LEFT JOIN areas a ON a.codigo_area = e.codigo_area
        LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
        ${empWhere}
      `, empVals);

      const empMap = new Map();
      let plantillaTotal = 0, excluidosDpm = 0, excluidosTemporales = 0, pendientesDp = 0;
      const detalleExclusiones = [];
      const exclPorTipo = {};

      for (const e of empRes.rows) {
        empMap.set(e.id_empleado, e);
        plantillaTotal++;
        const dp = String(e.codigo_dp || '').toUpperCase();
        if (dp.startsWith('DPM')) {
          excluidosDpm++;
        } else if (e.excluido_evaluacion) {
          excluidosTemporales++;
          const tKey = e.tipo_exclusion || 'EXCLUSION_TEMPORAL';
          exclPorTipo[tKey] = (exclPorTipo[tKey] || 0) + 1;
          detalleExclusiones.push({
            id_empleado: e.id_empleado,
            nombre_completo: e.nombre_completo,
            codigo_area: e.codigo_area,
            titulo_area: e.titulo_area,
            codigo_dp: e.codigo_dp,
            tipo_exclusion: tKey,
            motivo_exclusion: e.motivo_exclusion || '',
            fecha_reincorporacion: e.fecha_reincorporacion || null
          });
        } else if (dp === 'DP_PEND' || !dp) {
          pendientesDp++;
        }
      }
      const plantillaElegible = Math.max(plantillaTotal - excluidosDpm - excluidosTemporales, 0);

      const fVals = [];
      let fWhere = 'WHERE 1=1';
      if (loteId) { fVals.push(loteId); fWhere += ` AND ef.lote_id::text = $${fVals.length}`; }
      if (codigoArea) { fVals.push(codigoArea); fWhere += ` AND ef.codigo_area = $${fVals.length}`; }
      const folRes = await pool.query(`SELECT * FROM evaluaciones_folios ef ${fWhere}`, fVals);

      const dVals = [];
      let dWhere = 'WHERE 1=1';
      if (loteId) { dVals.push(loteId); dWhere += ` AND ed.lote_id::text = $${dVals.length}`; }
      if (codigoArea) { dVals.push(codigoArea); dWhere += ` AND e.codigo_area = $${dVals.length}`; }
      const detRes = await pool.query(`
        SELECT ed.id_empleado, ed.codigo_dp, ed.codigo_actividad,
               ed.calificacion_habilidades, ed.calificacion_conocimientos, ed.calificacion_resultados, ed.observaciones,
               COALESCE(e.codigo_area, '') AS codigo_area,
               COALESCE(a.titulo_area, '') AS titulo_area,
               COALESCE(da.descripcion, aa.descripcion, ed.codigo_actividad) AS desc_actividad
        FROM evaluaciones_detalle ed
        LEFT JOIN empleados e ON e.id_empleado = ed.id_empleado
        LEFT JOIN areas a ON a.codigo_area = e.codigo_area
        LEFT JOIN dp_actividades da ON da.codigo_dp = ed.codigo_dp AND da.codigo_actividad = ed.codigo_actividad
        LEFT JOIN area_dp_actividades aa ON aa.codigo_dp = ed.codigo_dp AND aa.codigo_area = e.codigo_area AND aa.codigo_actividad = ed.codigo_actividad
        ${dWhere}
      `, dVals);

      const detPorEmp = new Map();
      for (const d of detRes.rows) {
        if (!detPorEmp.has(d.id_empleado)) detPorEmp.set(d.id_empleado, []);
        detPorEmp.get(d.id_empleado).push(d);
      }

      const evaluadosSet = new Set();
      const dist = { S: 0, A: 0, B: 0, C: 0, D: 0 };
      let candadosCount = 0, negativasCount = 0, casosRequierenPmid = 0;

      const folMap = new Map();
      for (const f of folRes.rows) { folMap.set(f.id_empleado, f); }
      const idsEvaluadosTodos = new Set([...folMap.keys(), ...detPorEmp.keys()]);

      for (const idEmp of idsEvaluadosTodos) {
        const empObj = empMap.get(idEmp);
        if (empObj && String(empObj.codigo_dp || '').toUpperCase().startsWith('DPM')) continue;
        evaluadosSet.add(idEmp);

        const f = folMap.get(idEmp);
        let letra = f && f.calificacion_global ? String(f.calificacion_global).toUpperCase() : null;
        let candado = Boolean(f && f.candado_seguridad);
        if (f && f.negativa_firma) negativasCount++;

        if (!letra) {
          const itemsEmp = detPorEmp.get(idEmp) || [];
          const calc = calcularResumen8020Backend(itemsEmp, f ? f.ahv_detalle : []);
          letra = calc.calificacion_global;
          if (!candado) candado = calc.candado_seguridad;
        }
        if (letra && dist[letra] !== undefined) dist[letra]++;
        if (candado) candadosCount++;
        if (letra === 'C' || letra === 'D' || candado) casosRequierenPmid++;
      }

      const evaluadosCount = evaluadosSet.size;
      const coberturaPct = plantillaElegible ? Number(((evaluadosCount / plantillaElegible) * 100).toFixed(1)) : 0;

      const pVals = [];
      let pWhere = 'WHERE 1=1';
      if (loteId) { pVals.push(loteId); pWhere += ` AND pm.lote_id::text = $${pVals.length}`; }
      if (codigoArea) { pVals.push(codigoArea); pWhere += ` AND pm.codigo_area = $${pVals.length}`; }
      const pmRes = await pool.query(`
        SELECT pm.*, COALESCE(e.nombre_completo, CONCAT_WS(' ', e.nombre, e.apellido_paterno, e.apellido_materno)) AS nombre_empleado,
               a.titulo_area
        FROM planes_mejoramiento pm
        LEFT JOIN empleados e ON e.id_empleado = pm.id_empleado
        LEFT JOIN areas a ON a.codigo_area = pm.codigo_area
        ${pWhere}
        ORDER BY pm.creado_en DESC
      `, pVals);

      const pmidTotal = pmRes.rows.length;
      const pmidCumplidos = pmRes.rows.filter(p => String(p.estatus || '').toUpperCase() === 'CUMPLIDO').length;
      const pmidNoCumplidos = pmRes.rows.filter(p => String(p.estatus || '').toUpperCase() === 'NO_CUMPLIDO').length;
      const pmidActivos = pmRes.rows.filter(p => String(p.estatus || '').toUpperCase() === 'ACTIVO').length;
      const pmidCerrados = pmidCumplidos + pmidNoCumplidos;
      const kpiEd04 = casosRequierenPmid ? Number((Math.min(pmidTotal / casosRequierenPmid, 1) * 100).toFixed(1)) : 100;
      const kpiEd05 = pmidCerrados ? Number(((pmidCumplidos / pmidCerrados) * 100).toFixed(1)) : 100;

      const dncMap = new Map();
      for (const d of detRes.rows) {
        const h = String(d.calificacion_habilidades || '').toUpperCase();
        const c = String(d.calificacion_conocimientos || '').toUpperCase();
        const r = String(d.calificacion_resultados || '').toUpperCase();
        const esD = (h === 'D' || c === 'D' || r === 'D');
        const esC = (h === 'C' || c === 'C' || r === 'C');
        if (!esD && !esC) continue;

        const key = `${d.codigo_area}|${d.codigo_dp}|${d.codigo_actividad}`;
        if (!dncMap.has(key)) {
          dncMap.set(key, {
            codigo_area: d.codigo_area || 'N/D',
            titulo_area: d.titulo_area || d.codigo_area || 'Sin área',
            codigo_dp: d.codigo_dp || 'N/D',
            codigo_actividad: d.codigo_actividad || '',
            tema_competencia: d.desc_actividad || d.codigo_actividad || '',
            empleados_d: new Set(),
            empleados_c: new Set(),
            observaciones: []
          });
        }
        const entry = dncMap.get(key);
        if (esD) entry.empleados_d.add(d.id_empleado);
        else entry.empleados_c.add(d.id_empleado);
        if (d.observaciones && entry.observaciones.length < 4 && !entry.observaciones.includes(d.observaciones)) {
          entry.observaciones.push(d.observaciones);
        }
      }

      const dncMatriz = [...dncMap.values()].map(x => {
        const nD = x.empleados_d.size;
        const nC = x.empleados_c.size;
        return {
          codigo_area: x.codigo_area,
          titulo_area: x.titulo_area,
          codigo_dp: x.codigo_dp,
          codigo_actividad: x.codigo_actividad,
          tema_competencia: x.tema_competencia,
          trabajadores_d: nD,
          trabajadores_c: nC,
          total_trabajadores: nD + nC,
          prioridad: nD > 0 ? 'ALTA (Seguridad / Nivel D)' : 'MEDIA (Oportunidad / Nivel C)',
          dnc_observaciones: x.observaciones.join(' | ')
        };
      }).sort((a, b) => (b.trabajadores_d - a.trabajadores_d) || (b.total_trabajadores - a.total_trabajadores));

      res.json({
        codigo_sgc: 'MOP-HU-536-SQE-RC-17',
        lote: loteInfo,
        codigo_area: codigoArea || 'TODAS',
        generado_en: new Date().toISOString(),
        resumen_plantilla: {
          plantilla_total: plantillaTotal,
          excluidos_dpm: excluidosDpm,
          excluidos_temporales: excluidosTemporales,
          pendientes_dp: pendientesDp,
          plantilla_elegible: plantillaElegible,
          evaluados: evaluadosCount,
          cobertura_pct: coberturaPct,
          meta_kpi_ed_01: 95,
          exclusiones_por_tipo: exclPorTipo
        },
        distribucion: dist,
        control_calidad: {
          candados_seguridad: candadosCount,
          negativas_firma: negativasCount,
          casos_requieren_pmid: casosRequierenPmid,
          pmid_abiertos: pmidTotal,
          pmid_activos: pmidActivos,
          pmid_cumplidos: pmidCumplidos,
          pmid_no_cumplidos: pmidNoCumplidos,
          kpi_ed_04_pct: kpiEd04,
          kpi_ed_05_pct: kpiEd05
        },
        planes_resumen: pmRes.rows.slice(0, 60),
        detalle_exclusiones: detalleExclusiones,
        dnc_matriz: dncMatriz
      });
    } catch (err) {
      console.error('[GET /api/reportes/cierre-dnc]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);


// ============================================================================
// MODULO FEA DUAL (MOP-HU-512-SQE-PR-01 Rev. 4 / MOP-HU-536-SQE-RC-16):
// Opcion 1: Proponer nueva FEA (PENDIENTE de aprobacion RH/Calidad)
// Opcion 2: Asignar FEA ya APROBADA del mismo DP dentro de la misma area
// ============================================================================
let __promise_asegurarTablaFeaAsignadas = null;
async function asegurarTablaFeaAsignadas() {
  if (__promise_asegurarTablaFeaAsignadas) return __promise_asegurarTablaFeaAsignadas;
  __promise_asegurarTablaFeaAsignadas = (async () => {

  await pool.query(`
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
  `);

  })().catch((err) => { __promise_asegurarTablaFeaAsignadas = null; throw err; });
  return __promise_asegurarTablaFeaAsignadas;
}

app.get(
  '/api/fea-aprobadas',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const codigoArea = String(req.query.codigo_area || '').trim();
    const codigoDp = String(req.query.codigo_dp || '').trim().toUpperCase();
    const idEmp = String(req.query.id_empleado || '').trim();
    if (!codigoArea || !codigoDp) {
      return res.status(400).json({ error: 'codigo_area y codigo_dp son requeridos.' });
    }
    try {
      await asegurarTablaFeaAsignadas();
      let personaId = null;
      if (idEmp) {
        const er = await pool.query('SELECT persona_id FROM empleados WHERE id_empleado = $1', [idEmp]);
        if (er.rows.length) personaId = er.rows[0].persona_id;
      }

      const aprobRes = await pool.query(`
        SELECT aa.id, aa.codigo_dp, aa.codigo_area, aa.codigo_funcion, aa.codigo_actividad, aa.descripcion, aa.estatus_aprobacion,
               CASE WHEN efa.id IS NOT NULL THEN TRUE ELSE FALSE END AS asignada_trabajador
        FROM area_dp_actividades aa
        LEFT JOIN empleado_fea_asignadas efa
          ON efa.codigo_actividad = aa.codigo_actividad
         AND efa.codigo_area = aa.codigo_area
         AND efa.activa = TRUE
         AND (efa.id_empleado = $3 OR ($4::int IS NOT NULL AND efa.persona_id = $4::int))
        WHERE aa.codigo_area = $1
          AND UPPER(aa.codigo_dp) = $2
          AND aa.activa = TRUE
          AND aa.estatus_aprobacion = 'APROBADA'
        ORDER BY aa.codigo_actividad, aa.id
      `, [codigoArea, codigoDp, idEmp || '', personaId]);

      const pendRes = await pool.query(`
        SELECT id, codigo_dp, codigo_area, codigo_actividad, descripcion, estatus_aprobacion
        FROM area_dp_actividades
        WHERE codigo_area = $1 AND UPPER(codigo_dp) = $2 AND activa = TRUE AND estatus_aprobacion = 'PENDIENTE'
        ORDER BY id DESC
      `, [codigoArea, codigoDp]);

      res.json({
        codigo_area: codigoArea,
        codigo_dp: codigoDp,
        aprobadas: aprobRes.rows,
        pendientes: pendRes.rows
      });
    } catch (err) {
      console.error('[GET /api/fea-aprobadas]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.post(
  '/api/empleados/:id_empleado/fea-asignadas',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const idEmp = String(req.params.id_empleado || '').trim();
    const b = req.body || {};
    const codigoArea = String(b.codigo_area || '').trim();
    const codigoActividad = String(b.codigo_actividad || '').trim();
    const asignar = b.asignar !== false;
    if (!idEmp || !codigoArea || !codigoActividad) {
      return res.status(400).json({ error: 'id_empleado, codigo_area y codigo_actividad son obligatorios.' });
    }
    try {
      await asegurarTablaFeaAsignadas();
      const empRes = await pool.query('SELECT id_empleado, persona_id, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1', [idEmp]);
      if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no encontrado.' });
      const emp = empRes.rows[0];
      const empDp = String(emp.codigo_dp || '').trim().toUpperCase();

      const feaRes = await pool.query(`
        SELECT id, codigo_dp, codigo_area, codigo_actividad, descripcion, estatus_aprobacion
        FROM area_dp_actividades
        WHERE codigo_area = $1 AND codigo_actividad = $2 AND activa = TRUE
        LIMIT 1
      `, [codigoArea, codigoActividad]);
      if (!feaRes.rows.length) return res.status(404).json({ error: 'FEA no encontrada en esta área.' });
      const fea = feaRes.rows[0];

      if (String(fea.estatus_aprobacion || '').toUpperCase() !== 'APROBADA') {
        return res.status(400).json({ error: 'Solo se pueden asignar FEA que ya estén APROBADAS por Recursos Humanos.' });
      }
      if (String(fea.codigo_dp || '').trim().toUpperCase() !== empDp) {
        return res.status(400).json({ error: `Esta FEA pertenece al puesto ${fea.codigo_dp} y solo puede asignarse a trabajadores con el mismo DP (${empDp}) dentro del área ${codigoArea}.` });
      }

      if (asignar) {
        await pool.query(`
          INSERT INTO empleado_fea_asignadas
            (persona_id, id_empleado, codigo_area, codigo_dp, area_actividad_id, codigo_actividad, asignado_por, activa, actualizado_en)
          VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, NOW())
          ON CONFLICT (id_empleado, codigo_area, codigo_actividad)
          DO UPDATE SET activa = TRUE, persona_id = EXCLUDED.persona_id, asignado_por = EXCLUDED.asignado_por, actualizado_en = NOW()
        `, [emp.persona_id || null, idEmp, codigoArea, empDp, fea.id, codigoActividad, req.usuario.username]);
      } else {
        await pool.query(`
          UPDATE empleado_fea_asignadas
          SET activa = FALSE, actualizado_en = NOW()
          WHERE codigo_area = $1 AND codigo_actividad = $2
            AND (id_empleado = $3 OR ($4::int IS NOT NULL AND persona_id = $4::int))
        `, [codigoArea, codigoActividad, idEmp, emp.persona_id || null]);
      }

      await guardarPerfilMemoriaEmpleado(pool, emp, codigoArea, [{ codigo_actividad: codigoActividad, alcance: 'AREA', incluida: asignar }], req.usuario.username);
      res.json({ ok: true, asignada: asignar, fea });
    } catch (err) {
      console.error('[POST /api/empleados/:id_empleado/fea-asignadas]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.get('/api/public/paquete/:token/empleado/:id_empleado/fea-aprobadas', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const idEmp = String(req.params.id_empleado || '').trim();
  try {
    await asegurarTablaFeaAsignadas();
    const vig = await obtenerPaquetePublicoVigente(pool, token);
    if (vig.error) return res.status(403).json({ error: vig.error });
    const paq = vig.paq;

    const empRes = await pool.query('SELECT id_empleado, persona_id, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1 AND codigo_area = $2', [idEmp, paq.codigo_area]);
    if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no pertenece a esta área.' });
    const emp = empRes.rows[0];
    const empDp = String(emp.codigo_dp || '').trim().toUpperCase();

    const aprobRes = await pool.query(`
      SELECT aa.id, aa.codigo_dp, aa.codigo_area, aa.codigo_funcion, aa.codigo_actividad, aa.descripcion, aa.estatus_aprobacion,
             CASE WHEN efa.id IS NOT NULL THEN TRUE ELSE FALSE END AS asignada_trabajador
      FROM area_dp_actividades aa
      LEFT JOIN empleado_fea_asignadas efa
        ON efa.codigo_actividad = aa.codigo_actividad
       AND efa.codigo_area = aa.codigo_area
       AND efa.activa = TRUE
       AND (efa.id_empleado = $3 OR ($4::int IS NOT NULL AND efa.persona_id = $4::int))
      WHERE aa.codigo_area = $1
        AND UPPER(aa.codigo_dp) = $2
        AND aa.activa = TRUE
        AND aa.estatus_aprobacion = 'APROBADA'
      ORDER BY aa.codigo_actividad, aa.id
    `, [paq.codigo_area, empDp, idEmp, emp.persona_id || null]);

    const pendRes = await pool.query(`
      SELECT id, codigo_dp, codigo_area, codigo_actividad, descripcion, estatus_aprobacion
      FROM area_dp_actividades
      WHERE codigo_area = $1 AND UPPER(codigo_dp) = $2 AND activa = TRUE AND estatus_aprobacion = 'PENDIENTE'
      ORDER BY id DESC
    `, [paq.codigo_area, empDp]);

    res.json({ codigo_area: paq.codigo_area, codigo_dp: empDp, aprobadas: aprobRes.rows, pendientes: pendRes.rows });
  } catch (err) {
    console.error('[GET /api/public/paquete/:token/empleado/:id_empleado/fea-aprobadas]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});

app.post('/api/public/paquete/:token/empleado/:id_empleado/fea-asignadas', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const idEmp = String(req.params.id_empleado || '').trim();
  const b = req.body || {};
  const codigoActividad = String(b.codigo_actividad || '').trim();
  const asignar = b.asignar !== false;
  if (!codigoActividad) return res.status(400).json({ error: 'codigo_actividad es obligatorio.' });

  try {
    await asegurarTablaFeaAsignadas();
    const vig = await obtenerPaquetePublicoVigente(pool, token);
    if (vig.error) return res.status(403).json({ error: vig.error });
    const paq = vig.paq;

    const empRes = await pool.query('SELECT id_empleado, persona_id, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1 AND codigo_area = $2', [idEmp, paq.codigo_area]);
    if (!empRes.rows.length) return res.status(404).json({ error: 'Trabajador no pertenece a esta área.' });
    const emp = empRes.rows[0];
    if (await folioBloqueadoPorFirma(pool, paq.lote_id, idEmp)) {
      return res.status(409).json({ error: 'La evaluación ya tiene registrada la constancia de firma y no puede modificarse.' });
    }
    const empDp = String(emp.codigo_dp || '').trim().toUpperCase();

    const feaRes = await pool.query(`
      SELECT id, codigo_dp, codigo_area, codigo_actividad, descripcion, estatus_aprobacion
      FROM area_dp_actividades
      WHERE codigo_area = $1 AND codigo_actividad = $2 AND activa = TRUE
      LIMIT 1
    `, [paq.codigo_area, codigoActividad]);
    if (!feaRes.rows.length) return res.status(404).json({ error: 'FEA no encontrada en esta área.' });
    const fea = feaRes.rows[0];

    if (String(fea.estatus_aprobacion || '').toUpperCase() !== 'APROBADA') {
      return res.status(400).json({ error: 'Solo se pueden asignar FEA que ya estén APROBADAS por Recursos Humanos.' });
    }
    if (String(fea.codigo_dp || '').trim().toUpperCase() !== empDp) {
      return res.status(400).json({ error: `Esta FEA solo aplica para el puesto ${fea.codigo_dp} en el área ${paq.codigo_area}.` });
    }

    const quien = String(b.asignado_por || paq.evaluador_confirmado || paq.jefe_asignado || 'Evaluador de Área').trim();
    if (asignar) {
      await pool.query(`
        INSERT INTO empleado_fea_asignadas
          (persona_id, id_empleado, codigo_area, codigo_dp, area_actividad_id, codigo_actividad, asignado_por, activa, actualizado_en)
        VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, NOW())
        ON CONFLICT (id_empleado, codigo_area, codigo_actividad)
        DO UPDATE SET activa = TRUE, persona_id = EXCLUDED.persona_id, asignado_por = EXCLUDED.asignado_por, actualizado_en = NOW()
      `, [emp.persona_id || null, idEmp, paq.codigo_area, empDp, fea.id, codigoActividad, quien]);
    } else {
      await pool.query(`
        UPDATE empleado_fea_asignadas
        SET activa = FALSE, actualizado_en = NOW()
        WHERE codigo_area = $1 AND codigo_actividad = $2
          AND (id_empleado = $3 OR ($4::int IS NOT NULL AND persona_id = $4::int))
      `, [paq.codigo_area, codigoActividad, idEmp, emp.persona_id || null]);
    }

    await guardarPerfilMemoriaEmpleado(pool, emp, paq.codigo_area, [{ codigo_actividad: codigoActividad, alcance: 'AREA', incluida: asignar }], quien);
    res.json({ ok: true, asignada: asignar, fea });
  } catch (err) {
    console.error('[POST /api/public/paquete/:token/empleado/:id_empleado/fea-asignadas]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});


// ============================================================================
// MEMORIA DE EVALUACIONES (FC / FEA) + DP PERSONALIZADA DEL TRABAJADOR
// ============================================================================
let __promise_asegurarTablaPerfilActividades = null;
async function asegurarTablaPerfilActividades() {
  if (__promise_asegurarTablaPerfilActividades) return __promise_asegurarTablaPerfilActividades;
  __promise_asegurarTablaPerfilActividades = (async () => {

  await pool.query(`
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
  `);

  })().catch((err) => { __promise_asegurarTablaPerfilActividades = null; throw err; });
  return __promise_asegurarTablaPerfilActividades;
}

async function obtenerPerfilMemoriaEmpleado(db, emp, codigoArea) {
  await asegurarTablaPerfilActividades();
  const codDp = String((emp && emp.codigo_dp) || '').trim().toUpperCase();
  const codArea = String(codigoArea || (emp && emp.codigo_area) || '').trim();
  const idEmp = String((emp && emp.id_empleado) || '').trim();
  const personaId = emp && emp.persona_id ? Number(emp.persona_id) : null;
  if (!idEmp || !codDp) {
    return { configurado: false, mapa: {}, actualizado_en: null, actualizado_por: null };
  }

  const r = await db.query(
    `SELECT codigo_actividad, alcance, incluida, actualizado_por, actualizado_en
     FROM empleado_perfil_actividades
     WHERE UPPER(codigo_dp) = $1
       AND codigo_area = $2
       AND (id_empleado = $3 OR ($4::int IS NOT NULL AND persona_id = $4::int))
     ORDER BY actualizado_en ASC, id ASC`,
    [codDp, codArea, idEmp, personaId]
  );

  const mapa = {};
  let lastDate = null;
  let lastUser = null;
  for (const row of r.rows) {
    mapa[row.codigo_actividad] = Boolean(row.incluida);
    lastDate = row.actualizado_en;
    lastUser = row.actualizado_por;
  }
  return {
    configurado: r.rows.length > 0,
    mapa,
    actualizado_en: lastDate,
    actualizado_por: lastUser
  };
}

async function guardarPerfilMemoriaEmpleado(db, emp, codigoArea, perfilLista, usuario) {
  if (!Array.isArray(perfilLista) || !perfilLista.length) return 0;
  await asegurarTablaPerfilActividades();
  const codDp = String((emp && emp.codigo_dp) || '').trim().toUpperCase();
  const codArea = String(codigoArea || (emp && emp.codigo_area) || '').trim();
  const idEmp = String((emp && emp.id_empleado) || '').trim();
  const personaId = emp && emp.persona_id ? Number(emp.persona_id) : null;
  const quien = String(usuario || 'Evaluador').trim();
  if (!idEmp || !codDp) return 0;

  let count = 0;
  for (const item of perfilLista) {
    const codAct = String((item && item.codigo_actividad) || '').trim();
    if (!codAct) continue;
    const alcance = String((item && item.alcance) || (codAct.toUpperCase().startsWith('FEA-') ? 'AREA' : 'GENERAL')).trim().toUpperCase();
    const incluida = Boolean(item.incluida);

    await db.query(
      `INSERT INTO empleado_perfil_actividades
         (persona_id, id_empleado, codigo_dp, codigo_area, codigo_actividad, alcance, incluida, actualizado_por, actualizado_en)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
       ON CONFLICT (id_empleado, codigo_dp, codigo_area, codigo_actividad)
       DO UPDATE SET
         persona_id = COALESCE(EXCLUDED.persona_id, empleado_perfil_actividades.persona_id),
         alcance = EXCLUDED.alcance,
         incluida = EXCLUDED.incluida,
         actualizado_por = EXCLUDED.actualizado_por,
         actualizado_en = NOW()`,
      [personaId, idEmp, codDp, codArea, codAct, alcance, incluida, quien]
    );

    if (alcance === 'AREA' && codArea) {
      try {
        await db.query(
          `INSERT INTO empleado_fea_asignadas
             (persona_id, id_empleado, codigo_area, codigo_dp, codigo_actividad, asignado_por, activa, actualizado_en)
           VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
           ON CONFLICT (id_empleado, codigo_area, codigo_actividad)
           DO UPDATE SET activa = EXCLUDED.activa, persona_id = COALESCE(EXCLUDED.persona_id, empleado_fea_asignadas.persona_id), asignado_por = EXCLUDED.asignado_por, actualizado_en = NOW()`,
          [personaId, idEmp, codArea, codDp, codAct, quien, incluida]
        );
      } catch (_) {}
    }
    count++;
  }
  return count;
}

async function construirDpPersonalizada(db, idEmp, areaOverride) {
  const empRes = await db.query(
    `SELECT e.*, d.titulo_puesto, d.version_dp, d.perfiles_asignados, d.proposito_principal,
            a.titulo_area, a.jefe_nombre
     FROM empleados e
     LEFT JOIN descripciones_puesto d ON d.codigo_dp = e.codigo_dp
     LEFT JOIN areas a ON a.codigo_area = COALESCE(NULLIF($2, ''), e.codigo_area)
     WHERE e.id_empleado = $1`,
    [idEmp, String(areaOverride || '').trim()]
  );
  if (!empRes.rows.length) return null;
  const emp = empRes.rows[0];
  const areaActiva = String(areaOverride || emp.codigo_area || '').trim();
  const perfilInfo = await obtenerPerfilMemoriaEmpleado(db, emp, areaActiva);

  const actGen = await db.query(
    `SELECT a.codigo_actividad, a.descripcion, f.codigo_funcion, f.descripcion AS funcion_clave_desc
     FROM dp_actividades a
     LEFT JOIN dp_funciones f ON f.id = a.funcion_id
     WHERE a.codigo_dp = $1 AND a.activa = TRUE AND a.estatus_aprobacion = 'APROBADA'
     ORDER BY f.codigo_funcion, a.codigo_actividad, a.id`,
    [emp.codigo_dp]
  );

  let actArea = [];
  if (areaActiva) {
    const ar = await db.query(
      `SELECT aa.codigo_actividad, aa.descripcion,
              COALESCE(aa.codigo_funcion, 'FEA-' || aa.codigo_area) AS codigo_funcion
       FROM area_dp_actividades aa
       WHERE UPPER(aa.codigo_dp) = UPPER($1) AND aa.codigo_area = $2 AND aa.activa = TRUE AND aa.estatus_aprobacion = 'APROBADA'
       ORDER BY aa.codigo_actividad, aa.id`,
      [emp.codigo_dp, areaActiva]
    );
    actArea = ar.rows;
  }

  let excluidasCount = 0;
  const gruposMap = new Map();
  for (const a of actGen.rows) {
    const incluida = Object.prototype.hasOwnProperty.call(perfilInfo.mapa, a.codigo_actividad)
      ? perfilInfo.mapa[a.codigo_actividad]
      : true;
    if (!incluida) {
      excluidasCount++;
      continue;
    }
    const fc = a.codigo_funcion || 'FC-GENERAL';
    if (!gruposMap.has(fc)) {
      gruposMap.set(fc, { codigo_funcion: fc, descripcion: a.funcion_clave_desc || '', actividades: [] });
    }
    gruposMap.get(fc).actividades.push({ codigo_actividad: a.codigo_actividad, descripcion: a.descripcion });
  }

  const feaActivas = [];
  for (const fa of actArea) {
    const incluida = Object.prototype.hasOwnProperty.call(perfilInfo.mapa, fa.codigo_actividad)
      ? perfilInfo.mapa[fa.codigo_actividad]
      : true;
    if (!incluida) {
      excluidasCount++;
      continue;
    }
    feaActivas.push({ codigo_actividad: fa.codigo_actividad, descripcion: fa.descripcion, codigo_funcion: fa.codigo_funcion });
  }

  return {
    empleado: {
      id_empleado: emp.id_empleado,
      persona_id: emp.persona_id || null,
      nombre_completo: emp.nombre_completo || [emp.nombre, emp.apellido_paterno, emp.apellido_materno].filter(Boolean).join(' '),
      codigo_dp: emp.codigo_dp,
      titulo_puesto: emp.titulo_puesto || '',
      version_dp: emp.version_dp || '1.0',
      perfiles_asignados: emp.perfiles_asignados || '',
      proposito_principal: emp.proposito_principal || '',
      codigo_area: areaActiva,
      titulo_area: emp.titulo_area || '',
      jefe_nombre: emp.jefe_nombre || '',
      turno: emp.turno || 'N/D',
      fecha_ingreso: emp.fecha_ingreso ? (emp.fecha_ingreso instanceof Date ? emp.fecha_ingreso.toISOString().slice(0, 10) : String(emp.fecha_ingreso).slice(0, 10)) : 'N/D',
      ubicacion_expediente: emp.ubicacion_expediente || ''
    },
    perfil_memoria: {
      configurado: perfilInfo.configurado,
      actualizado_en: perfilInfo.actualizado_en,
      actualizado_por: perfilInfo.actualizado_por,
      actividades_excluidas: excluidasCount
    },
    grupos_generales: [...gruposMap.values()],
    fea_activas: feaActivas
  };
}

app.put(
  '/api/empleados/:id_empleado/perfil-actividades',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const idEmp = String(req.params.id_empleado || '').trim();
    const b = req.body || {};
    if (!Array.isArray(b.perfil_actividades) || !b.perfil_actividades.length) {
      return res.status(400).json({ error: 'perfil_actividades es obligatorio.' });
    }
    let client;
    try {
      client = await pool.connect();
      await client.query('BEGIN');
      const er = await client.query('SELECT id_empleado, persona_id, codigo_dp, codigo_area FROM empleados WHERE id_empleado = $1', [idEmp]);
      if (!er.rows.length) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        return res.status(404).json({ error: 'Trabajador no encontrado.' });
      }
      const emp = er.rows[0];
      const codArea = String(b.codigo_area || emp.codigo_area || '').trim();
      const n = await guardarPerfilMemoriaEmpleado(client, emp, codArea, b.perfil_actividades, req.usuario.username);
      await client.query('COMMIT');
      res.json({ ok: true, guardadas: n });
    } catch (err) {
      try { await client.query('ROLLBACK'); } catch (_) {}
      console.error('[PUT /api/empleados/:id_empleado/perfil-actividades]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    } finally {
      if (client) client.release();
    }
  }
);

app.get(
  '/api/empleados/:id_empleado/dp-personalizada',
  verificarToken,
  requerirRol('SUPER_ADMIN', 'CONSULTA_RRHH', 'JEFE_SERVICIO'),
  async (req, res) => {
    const idEmp = String(req.params.id_empleado || '').trim();
    const area = String(req.query.codigo_area || '').trim();
    try {
      const dp = await construirDpPersonalizada(pool, idEmp, area);
      if (!dp) return res.status(404).json({ error: 'Trabajador no encontrado.' });
      res.json(dp);
    } catch (err) {
      console.error('[GET /api/empleados/:id_empleado/dp-personalizada]', err);
      res.status(500).json({ error: seg.msgCliente(err) });
    }
  }
);

app.get('/api/public/paquete/:token/empleado/:id_empleado/dp-personalizada', async (req, res) => {
  const token = String(req.params.token || '').trim();
  const idEmp = String(req.params.id_empleado || '').trim();
  try {
    const vig = await obtenerPaquetePublicoVigente(pool, token);
    if (vig.error) return res.status(403).json({ error: vig.error });
    const paq = vig.paq;
    const dp = await construirDpPersonalizada(pool, idEmp, paq.codigo_area);
    if (!dp) return res.status(404).json({ error: 'Trabajador no encontrado.' });
    res.json(dp);
  } catch (err) {
    console.error('[GET /api/public/paquete/:token/empleado/:id_empleado/dp-personalizada]', err);
    res.status(500).json({ error: seg.msgCliente(err) });
  }
});


// Manejador global: nunca filtra trazas ni mensajes internos (JSON malformado, body demasiado grande, etc.).
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err && (err.status === 400 || err.status === 413) ? err.status : 500;
  if (status === 500) console.error('[ERROR_NO_CONTROLADO]', err);
  const textos = { 400: 'Solicitud inválida', 413: 'Solicitud demasiado grande', 500: 'Error interno del servidor' };
  res.status(status).json({ error: textos[status] });
});

const PORT = process.env.PORT || 4001;
if (require.main === module) {
  // Fail-fast: sin secretos válidos el servicio no arranca (los valores nunca se imprimen).
  const faltas = seg.validarConfiguracion();
  if (faltas.length) {
    console.error(`Configuración inválida, el servicio no arranca. Revisar: ${faltas.join(', ')}`);
    process.exit(1);
  }
  inicializarEsquemaAlArrancar();
  app.listen(PORT, () => {
    console.log(`API Evaluación de Desempeño corriendo en puerto ${PORT}`);
  });
}

module.exports = { app };
