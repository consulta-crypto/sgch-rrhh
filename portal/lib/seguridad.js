'use strict';
// Utilidades de seguridad del portal (sin dependencias externas, testeables sin BD).
const crypto = require('crypto');

const MIN_LONGITUD_SECRETO = 32;
const RE_ID = /^[A-Za-z0-9._-]{1,50}$/; // matrícula / persona_id / código de área
const MAX_UBICACION = 200;

function secretoJwtValido(secret) {
  return typeof secret === 'string' && secret.length >= MIN_LONGITUD_SECRETO;
}

function verificarJwtHS256(token, secret) {
  const partes = String(token || '').split('.');
  if (partes.length !== 3) throw new Error('Formato de token inválido');
  const [h, p, firma] = partes;
  const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
  if (!header || header.alg !== 'HS256') throw new Error('Algoritmo no permitido');
  const esperada = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest();
  const recibida = Buffer.from(firma, 'base64url');
  if (recibida.length !== esperada.length || !crypto.timingSafeEqual(recibida, esperada)) {
    throw new Error('Firma inválida');
  }
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  const ahora = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== 'number' || payload.exp <= ahora) throw new Error('Token expirado');
  if (typeof payload.nbf === 'number' && payload.nbf > ahora) throw new Error('Token aún no válido');
  return payload;
}

// --- Validación de la sesión contra Evaluaciones (GET /api/auth/sesion) con caché corto ---
// Confirma que el usuario sigue activo y con el rol vigente (una baja surte efecto en <= ttlMs).
// Devuelve el usuario, o null si Evaluaciones rechaza el token. Lanza error si no se puede confirmar (falla cerrado).
function crearValidadorSesion({ baseUrl, fetchFn = (...a) => fetch(...a), ttlMs = 30 * 1000, timeoutMs = 5000, ahora = Date.now } = {}) {
  const cache = new Map();
  const indisponible = () => Object.assign(new Error('Validación de sesión no disponible'), { codigo: 'SESION_NO_DISPONIBLE' });
  return async function validarSesion(token) {
    if (!baseUrl) throw indisponible();
    const k = crypto.createHash('sha256').update(token).digest('hex');
    const t = ahora();
    const c = cache.get(k);
    if (c && c.hasta > t) return c.usuario;
    let r;
    try {
      r = await fetchFn(`${baseUrl}/api/auth/sesion`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (_) { throw indisponible(); }
    let usuario = null;
    if (r.status === 401 || r.status === 403) {
      usuario = null;
    } else if (r.ok) {
      const d = await r.json().catch(() => null);
      if (!d || !d.ok || !d.usuario || !d.usuario.username) throw indisponible();
      usuario = d.usuario;
    } else {
      throw indisponible();
    }
    cache.set(k, { usuario, hasta: t + ttlMs });
    if (cache.size > 1000) for (const [kk, v] of cache) if (v.hasta <= t) cache.delete(kk);
    return usuario;
  };
}

// --- Validaciones estrictas de parámetros ---
function validarId(v) {
  const s = String(v == null ? '' : v).trim();
  return RE_ID.test(s) ? s : null;
}

function validarUbicacion(v) {
  if (v != null && typeof v !== 'string') return { ok: false, error: 'Ubicación inválida' };
  const s = String(v || '').trim();
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(s)) return { ok: false, error: 'Ubicación con caracteres no permitidos' };
  if (s.length > MAX_UBICACION) return { ok: false, error: `Ubicación demasiado larga (máx. ${MAX_UBICACION})` };
  return { ok: true, valor: s };
}

// --- Rate limiting en memoria (ventana fija) ---
function crearRateLimiter({ ventanaMs, max, clave, mensaje }) {
  const cubos = new Map();
  const limpiador = setInterval(() => {
    const ahora = Date.now();
    for (const [k, v] of cubos) if (v.reinicio <= ahora) cubos.delete(k);
  }, Math.max(ventanaMs, 1000));
  limpiador.unref();
  const mw = (req, res, next) => {
    const k = clave ? clave(req) : req.ip;
    const ahora = Date.now();
    let c = cubos.get(k);
    if (!c || c.reinicio <= ahora) { c = { n: 0, reinicio: ahora + ventanaMs }; cubos.set(k, c); }
    c.n += 1;
    if (c.n > max) {
      res.set('Retry-After', String(Math.ceil((c.reinicio - ahora) / 1000)));
      return res.status(429).json({ ok: false, error: mensaje || 'Demasiadas solicitudes, intenta más tarde' });
    }
    next();
  };
  mw.cubos = cubos;
  mw.detener = () => clearInterval(limpiador);
  return mw;
}

// --- Cabeceras de seguridad ---
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'", // index.html usa script inline
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function cabecerasSeguridad({ hsts = false } = {}) {
  return (req, res, next) => {
    res.set({
      'Content-Security-Policy': CSP,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Permissions-Policy': 'geolocation=(), camera=(), microphone=()',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': req.path.startsWith('/api') ? 'no-store' : 'no-cache',
    });
    if (hsts) res.set('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
    next();
  };
}

// --- Allowlist de campos del empleado devueltos al cliente ---
const CAMPOS_EMPLEADO = [
  'id_empleado', 'persona_id', 'nombre_completo', 'persona_nombre', 'persona_apellido_paterno',
  'persona_apellido_materno', 'codigo_dp', 'dp_titulo_original', 'titulo_puesto', 'version_dp',
  'codigo_area', 'titulo_area', 'jefe_nombre', 'turno', 'estatus_laboral', 'tipo_nomina',
  'fecha_ingreso', 'fecha_baja', 'ubicacion_expediente', 'excluido_evaluacion', 'exclusion_manual',
  'tipo_exclusion', 'motivo_exclusion',
];
function proyectarEmpleado(fila) {
  const out = {};
  for (const c of CAMPOS_EMPLEADO) if (Object.prototype.hasOwnProperty.call(fila, c)) out[c] = fila[c];
  return out;
}

// --- Autorización por rol ---
function requerirRol(...roles) {
  const permitidos = new Set(roles);
  return (req, res, next) => {
    if (!req.usuario || !permitidos.has(req.usuario.rol)) {
      return res.status(403).json({
        ok: false,
        codigo: 'SIN_PERMISO_ESCRITURA',
        error: 'No tienes permisos para realizar esta acción',
      });
    }
    next();
  };
}

// --- Bitácora de seguridad (JSON por línea; nunca registra secretos ni contraseñas) ---
function bitacora(evento, datos = {}) {
  const linea = { ts: new Date().toISOString(), evento, ...datos };
  console.log(`[seguridad] ${JSON.stringify(linea)}`);
}

module.exports = {
  MIN_LONGITUD_SECRETO, MAX_UBICACION, secretoJwtValido, verificarJwtHS256, crearValidadorSesion, validarId,
  validarUbicacion, crearRateLimiter, cabecerasSeguridad, proyectarEmpleado, requerirRol, bitacora, CSP,
};
