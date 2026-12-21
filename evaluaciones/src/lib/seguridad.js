'use strict';
// Utilidades de seguridad de Evaluaciones (testeables sin BD).
const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const COSTO_BCRYPT = 12;
const MIN_LONGITUD_SECRETO = 32;
const MAX_USERNAME = 254; // un correo puede usarse como usuario (máx. 254 por RFC 5321)
const MAX_PASSWORD_BYTES = 72; // límite real de bcrypt

// Errores de negocio con mensaje apto para el cliente; cualquier otro error se responde genérico.
class ErrorNegocio extends Error {}
function msgCliente(err) {
  return err instanceof ErrorNegocio ? err.message : 'Error interno del servidor';
}

function secretoJwtValido(secret) {
  return typeof secret === 'string' && secret.length >= MIN_LONGITUD_SECRETO;
}
function validarConfiguracion(env = process.env) {
  const faltas = [];
  if (!secretoJwtValido(env.JWT_SECRET)) faltas.push(`JWT_SECRET (mínimo ${MIN_LONGITUD_SECRETO} caracteres)`);
  if (!env.PGPASSWORD) faltas.push('PGPASSWORD');
  if (!require('./totp').claveCifradoValida(env.TOTP_ENC_KEY)) faltas.push('TOTP_ENC_KEY (32 bytes en base64)');
  return faltas;
}

// --- Credenciales ---
function validarPassword(p) {
  return typeof p === 'string' && p.length > 0 && Buffer.byteLength(p, 'utf8') <= MAX_PASSWORD_BYTES;
}
// Formato de correo: parte local sin espacios ni @, dominio con punto, máx. 254 caracteres.
const RE_EMAIL = /^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$/;
function validarEmail(v) {
  return typeof v === 'string' && v.length <= 254 && RE_EMAIL.test(v.trim());
}
function validarCredenciales(body) {
  const b = body && typeof body === 'object' ? body : {};
  const username = typeof b.username === 'string' ? b.username.trim() : '';
  if (!username || username.length > MAX_USERNAME) return { ok: false, error: 'Usuario y contraseña requeridos' };
  if (!validarPassword(b.password)) return { ok: false, error: 'Usuario y contraseña requeridos' };
  if (username.includes('@') && !validarEmail(username)) return { ok: false, error: 'Correo electrónico no válido' };
  return { ok: true, username, password: b.password };
}

// --- Hash: comparación de tiempo constante y re-hash ---
// Hash falso con el coste vigente: se compara cuando el usuario no existe o está inactivo,
// para que el tiempo de respuesta no delate si el usuario existe.
const HASH_FALSO = bcrypt.hashSync(crypto.randomBytes(24).toString('hex'), COSTO_BCRYPT);
async function compararConstante(password, hash) {
  const h = typeof hash === 'string' && hash ? hash : HASH_FALSO;
  let ok = false;
  try { ok = await bcrypt.compare(password, h); } catch (_) { ok = false; }
  return Boolean(hash) && ok;
}
function necesitaRehash(hash) {
  try { return bcrypt.getRounds(hash) < COSTO_BCRYPT; } catch (_) { return false; }
}
function hashear(password) { return bcrypt.hash(password, COSTO_BCRYPT); }

// --- Límite de fallos (bloqueo temporal por clave) ---
function crearLimiteFallos({ max, ventanaMs }) {
  const m = new Map();
  const limpiador = setInterval(() => {
    const t = Date.now();
    for (const [k, v] of m) if (v.hasta <= t) m.delete(k);
  }, Math.max(ventanaMs, 1000));
  limpiador.unref();
  return {
    // segundos restantes de bloqueo (0 = libre)
    bloqueado(k) {
      const v = m.get(k);
      if (!v || v.hasta <= Date.now() || v.n < max) return 0;
      return Math.ceil((v.hasta - Date.now()) / 1000);
    },
    fallo(k) {
      const t = Date.now();
      let v = m.get(k);
      if (!v || v.hasta <= t) { v = { n: 0, hasta: t + ventanaMs }; m.set(k, v); }
      v.n += 1;
    },
    exito(k) { m.delete(k); },
    detener() { clearInterval(limpiador); },
  };
}

// --- Rate limiting en memoria (ventana fija) ---
function crearRateLimiter({ ventanaMs, max, clave, mensaje }) {
  const cubos = new Map();
  const limpiador = setInterval(() => {
    const t = Date.now();
    for (const [k, v] of cubos) if (v.reinicio <= t) cubos.delete(k);
  }, Math.max(ventanaMs, 1000));
  limpiador.unref();
  const mw = (req, res, next) => {
    const k = clave ? clave(req) : req.ip;
    const t = Date.now();
    let c = cubos.get(k);
    if (!c || c.reinicio <= t) { c = { n: 0, reinicio: t + ventanaMs }; cubos.set(k, c); }
    c.n += 1;
    if (c.n > max) {
      res.set('Retry-After', String(Math.ceil((c.reinicio - t) / 1000)));
      return res.status(429).json({ error: mensaje || 'Demasiadas solicitudes, intenta más tarde' });
    }
    next();
  };
  mw.detener = () => clearInterval(limpiador);
  return mw;
}

// --- CORS con lista blanca (ALLOWED_ORIGINS separada por comas). Sin Origin = mismo origen / servidor a servidor.
function listaOrigenes(env = process.env) {
  return String(env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
}
function corsOpciones(env = process.env) {
  const permitidos = new Set(listaOrigenes(env));
  return {
    origin(origin, cb) { cb(null, !origin || permitidos.has(origin)); },
    credentials: false,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    maxAge: 600,
  };
}

// --- CSP (el frontend usa scripts y handlers inline; se limita todo lo demás) ---
const CSP_DIRECTIVAS = {
  defaultSrc: ["'self'"],
  scriptSrc: ["'self'", "'unsafe-inline'"],
  scriptSrcAttr: ["'unsafe-inline'"],
  styleSrc: ["'self'", "'unsafe-inline'"],
  imgSrc: ["'self'", 'data:'],
  connectSrc: ["'self'"],
  objectSrc: ["'none'"],
  baseUri: ["'self'"],
  formAction: ["'self'"],
  frameAncestors: ["'none'"],
};

// --- Bitácora de seguridad (JSON por línea; nunca contraseñas ni tokens) ---
function bitacora(evento, datos = {}) {
  console.log(`[seguridad] ${JSON.stringify({ ts: new Date().toISOString(), evento, ...datos })}`);
}

module.exports = {
  COSTO_BCRYPT, MIN_LONGITUD_SECRETO, MAX_PASSWORD_BYTES, ErrorNegocio, msgCliente, secretoJwtValido,
  validarConfiguracion, validarPassword, validarEmail, validarCredenciales, HASH_FALSO, compararConstante, necesitaRehash,
  hashear, crearLimiteFallos, crearRateLimiter, listaOrigenes, corsOpciones, CSP_DIRECTIVAS, bitacora,
};
