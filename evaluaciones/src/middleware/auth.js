'use strict';
const jwt = require('jsonwebtoken');
const { logError } = require('../lib/registro');

const ISSUER = 'sgch-evaluaciones';
const ALGORITMO = 'HS256';
const VIDA_TOKEN = '4h';
const VIDA_TOKEN_SUPER_ADMIN = '12h'; // SUPER_ADMIN pasa por 2FA; la sesión dura una jornada
const TTL_CACHE_MS = 30 * 1000; // una baja o cambio de rol surte efecto en <= 30 s

function buscarUsuarioEnBd(id) {
  const pool = require('../db'); // carga perezosa: los tests con stub no necesitan BD
  return pool
    .query('SELECT id, username, rol, activo FROM usuarios WHERE id = $1', [id])
    .then((r) => r.rows[0] || null);
}

// Fábrica testeable: verifica firma/algoritmo/emisor y confirma activo y rol vigentes en BD (caché corto).
function crearVerificador({ buscarUsuario = buscarUsuarioEnBd, secreto = () => process.env.JWT_SECRET, ttlMs = TTL_CACHE_MS, ahora = Date.now } = {}) {
  const cache = new Map();

  async function usuarioVigente(id) {
    const t = ahora();
    const c = cache.get(id);
    if (c && c.hasta > t) return c.usuario;
    const usuario = await buscarUsuario(id);
    cache.set(id, { usuario, hasta: t + ttlMs });
    if (cache.size > 1000) {
      for (const [k, v] of cache) if (v.hasta <= t) cache.delete(k);
    }
    return usuario;
  }

  async function verificarToken(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Token no proporcionado' });
    }
    const token = authHeader.split(' ')[1];
    let payload;
    try {
      payload = jwt.verify(token, secreto(), { algorithms: [ALGORITMO], issuer: ISSUER });
    } catch (_) {
      return res.status(401).json({ error: 'Token inválido o expirado' });
    }
    let usuario;
    try {
      usuario = await usuarioVigente(payload.id);
    } catch (err) {
      logError('[verificarToken] error consultando usuario:', err);
      return res.status(503).json({ error: 'Servicio no disponible' }); // falla cerrado
    }
    if (!usuario || !usuario.activo) {
      return res.status(401).json({ error: 'Sesión no válida' });
    }
    // El rol y el usuario vigentes en BD mandan sobre los del token.
    req.usuario = { ...payload, username: usuario.username, rol: usuario.rol };
    next();
  }

  verificarToken.invalidar = (id) => cache.delete(id);
  return verificarToken;
}

function firmarToken(usuario, secreto = process.env.JWT_SECRET) {
  return jwt.sign(
    { id: usuario.id, username: usuario.username, rol: usuario.rol },
    secreto,
    { algorithm: ALGORITMO, issuer: ISSUER, expiresIn: usuario.rol === 'SUPER_ADMIN' ? VIDA_TOKEN_SUPER_ADMIN : VIDA_TOKEN }
  );
}

function requerirRol(...rolesPermitidos) {
  return (req, res, next) => {
    if (!req.usuario || !rolesPermitidos.includes(req.usuario.rol)) {
      return res.status(403).json({ error: 'No tienes permisos para esta acción' });
    }
    next();
  };
}

const verificarToken = crearVerificador();

module.exports = { verificarToken, requerirRol, crearVerificador, firmarToken, ISSUER, ALGORITMO, VIDA_TOKEN, VIDA_TOKEN_SUPER_ADMIN };
