'use strict';
// Rutas de autenticación: login (usuario o correo) y 2FA por TOTP obligatorio para SUPER_ADMIN.
// Fábrica con dependencias inyectables para poder probarla sin BD real.
const express = require('express');
const QRCode = require('qrcode');
const seg = require('../lib/seguridad');
const totp = require('../lib/totp');
const { firmarToken } = require('../middleware/auth');
const { logError } = require('../lib/registro');

const COLUMNAS = 'id, username, email, password_hash, nombre_completo, rol, activo, totp_secreto_cifrado, totp_activo, totp_ultimo_paso, totp_codigos_recuperacion';

function crearRutasAuth({
  pool,
  generarQr = (uri) => QRCode.toDataURL(uri, { errorCorrectionLevel: 'M', margin: 2, width: 240 }),
  limiteUsuario = seg.crearLimiteFallos({ max: 8, ventanaMs: 15 * 60 * 1000 }),
  limiteIp = seg.crearLimiteFallos({ max: 100, ventanaMs: 15 * 60 * 1000 }),
  limite2fa = seg.crearLimiteFallos({ max: 5, ventanaMs: 15 * 60 * 1000 }),
  limite2faIp = seg.crearLimiteFallos({ max: 40, ventanaMs: 15 * 60 * 1000 }),
  ahora = Date.now,
} = {}) {
  const router = express.Router();

  const respuestaSesion = (u) => ({
    token: firmarToken(u),
    usuario: { id: u.id, username: u.username, nombre_completo: u.nombre_completo, rol: u.rol },
  });
  const marcarAcceso = (id) => pool.query('UPDATE usuarios SET ultimo_acceso = NOW() WHERE id = $1', [id]);
  const esperaBloqueo = (ls, ks) => Math.max(...ls.map((l, i) => l.bloqueado(ks[i])));

  // ---------- Paso 1: usuario/correo + contraseña ----------
  router.post('/login', async (req, res) => {
    const cred = seg.validarCredenciales(req.body);
    if (!cred.ok) return res.status(400).json({ error: cred.error });
    const { username, password } = cred;
    const claveUsuario = `u:${username.toLowerCase()}`;
    const claveIp = `ip:${req.ip}`;

    const espera = esperaBloqueo([limiteUsuario, limiteIp], [claveUsuario, claveIp]);
    if (espera > 0) {
      seg.bitacora('login_bloqueado', { ip: req.ip, usuario: username.slice(0, 64) });
      res.set('Retry-After', String(espera));
      return res.status(429).json({ error: 'Demasiados intentos fallidos. Intenta más tarde.' });
    }

    try {
      // Acepta username o correo; si ambos coincidieran con cuentas distintas, gana el username.
      const result = await pool.query(
        `SELECT ${COLUMNAS} FROM usuarios WHERE username = $1 OR lower(email) = lower($1) ORDER BY (username = $1) DESC LIMIT 1`,
        [username]
      );
      const user = result.rows[0];

      // bcrypt siempre se ejecuta (hash falso si no existe o está inactivo): el tiempo no delata la cuenta.
      const valida = await seg.compararConstante(password, user && user.activo ? user.password_hash : null);
      if (!valida) {
        limiteUsuario.fallo(claveUsuario);
        limiteIp.fallo(claveIp);
        seg.bitacora('login_fallido', { ip: req.ip, usuario: username.slice(0, 64) });
        return res.status(401).json({ error: 'Credenciales inválidas' });
      }
      limiteUsuario.exito(claveUsuario);

      // Re-hash transparente a coste 12 (best effort).
      if (seg.necesitaRehash(user.password_hash)) {
        try {
          await pool.query('UPDATE usuarios SET password_hash = $1 WHERE id = $2', [await seg.hashear(password), user.id]);
          seg.bitacora('password_rehash', { usuario: user.username.slice(0, 64) });
        } catch (e) {
          logError('[POST /api/auth/login] re-hash fallido:', e);
        }
      }

      if (user.rol === 'SUPER_ADMIN') {
        // Sin clave de cifrado no se puede completar el 2FA: falla cerrado, nunca se emite sesión sin él.
        if (!totp.claveCifradoValida(process.env.TOTP_ENC_KEY)) {
          console.error('[POST /api/auth/login] TOTP_ENC_KEY no configurada: SUPER_ADMIN no puede iniciar sesión');
          return res.status(503).json({ error: 'Servicio no disponible' });
        }
        const fase = user.totp_activo ? 'verificar' : 'alta';
        seg.bitacora(fase === 'verificar' ? 'login_paso1_ok' : 'login_paso1_ok_alta_2fa', { ip: req.ip, usuario: user.username.slice(0, 64) });
        const body = { token_2fa: totp.firmarToken2fa({ id: user.id, fase }), expira_en: totp.VIDA_TOKEN_2FA_S };
        if (fase === 'verificar') body.requires_2fa = true; else body.requires_2fa_setup = true;
        return res.json(body);
      }

      await marcarAcceso(user.id);
      seg.bitacora('login_ok', { ip: req.ip, usuario: user.username.slice(0, 64), rol: user.rol });
      res.json(respuestaSesion(user));
    } catch (err) {
      logError('[POST /api/auth/login]', err);
      res.status(500).json({ error: 'Error interno en login' });
    }
  });

  // ---------- Utilidades del paso 2 ----------
  // Valida el token temporal y carga al SUPER_ADMIN vigente. Responde y devuelve null si algo falla.
  async function cargarPendiente(req, res, faseEsperada) {
    const t = typeof req.body?.token_2fa === 'string' ? totp.verificarToken2fa(req.body.token_2fa) : null;
    if (!t || t.fase !== faseEsperada) {
      res.status(401).json({ error: 'Verificación expirada. Inicia sesión de nuevo.' });
      return null;
    }
    const clave2fa = `2fa:${t.id}`;
    const claveIp = `ip:${req.ip}`;
    const espera = esperaBloqueo([limite2fa, limite2faIp], [clave2fa, claveIp]);
    if (espera > 0) {
      seg.bitacora('2fa_bloqueado', { ip: req.ip, id: t.id });
      res.set('Retry-After', String(espera));
      res.status(429).json({ error: 'Demasiados intentos fallidos. Intenta más tarde.' });
      return null;
    }
    const r = await pool.query(`SELECT ${COLUMNAS} FROM usuarios WHERE id = $1`, [t.id]);
    const u = r.rows[0];
    if (!u || !u.activo || u.rol !== 'SUPER_ADMIN') {
      res.status(401).json({ error: 'Verificación expirada. Inicia sesión de nuevo.' });
      return null;
    }
    return { u, clave2fa, claveIp };
  }
  const falloCodigo = (ctx, req, evento) => {
    limite2fa.fallo(ctx.clave2fa);
    limite2faIp.fallo(ctx.claveIp);
    seg.bitacora(evento, { ip: req.ip, usuario: ctx.u.username.slice(0, 64) });
  };
  const validarCodigoCampo = (v) => typeof v === 'string' && v.trim().length > 0 && v.length <= 32;

  // ---------- Alta del 2FA (obligatoria en el primer login de SUPER_ADMIN) ----------
  router.post('/2fa/alta', async (req, res) => {
    try {
      const ctx = await cargarPendiente(req, res, 'alta');
      if (!ctx) return;
      if (ctx.u.totp_activo) return res.status(409).json({ error: 'El 2FA ya está activo' });
      const secreto = totp.generarSecreto();
      // Se guarda cifrado (aún inactivo); cada llamada reemplaza al secreto pendiente anterior.
      await pool.query('UPDATE usuarios SET totp_secreto_cifrado = $1 WHERE id = $2 AND totp_activo = FALSE', [totp.cifrarSecreto(secreto), ctx.u.id]);
      const uri = totp.uriOtpauth({ secreto, cuenta: ctx.u.email || ctx.u.username });
      seg.bitacora('2fa_alta_iniciada', { ip: req.ip, usuario: ctx.u.username.slice(0, 64) });
      res.json({ secreto, uri, qr: await generarQr(uri) });
    } catch (err) {
      logError('[POST /api/auth/2fa/alta]', err);
      res.status(500).json({ error: 'Error interno' });
    }
  });

  router.post('/2fa/confirmar', async (req, res) => {
    try {
      const ctx = await cargarPendiente(req, res, 'alta');
      if (!ctx) return;
      const { u } = ctx;
      if (u.totp_activo) return res.status(409).json({ error: 'El 2FA ya está activo' });
      if (!u.totp_secreto_cifrado) return res.status(409).json({ error: 'Primero genera el código QR' });
      if (!validarCodigoCampo(req.body.codigo)) return res.status(400).json({ error: 'Código requerido' });

      const paso = totp.verificarTotp(totp.descifrarSecreto(u.totp_secreto_cifrado), req.body.codigo, { ahoraMs: ahora() });
      if (paso === null) {
        falloCodigo(ctx, req, '2fa_alta_codigo_incorrecto');
        return res.status(401).json({ error: 'Código incorrecto' });
      }
      const codigos = totp.generarCodigosRecuperacion();
      const hashes = await totp.hashearCodigosRecuperacion(codigos);
      const upd = await pool.query(
        `UPDATE usuarios SET totp_activo = TRUE, totp_confirmado_en = NOW(), totp_ultimo_paso = $1, totp_codigos_recuperacion = $2::jsonb
          WHERE id = $3 AND totp_activo = FALSE`,
        [paso, JSON.stringify(hashes), u.id]
      );
      if (!upd.rowCount) return res.status(409).json({ error: 'El 2FA ya está activo' });
      limite2fa.exito(ctx.clave2fa);
      await marcarAcceso(u.id);
      seg.bitacora('2fa_alta_confirmada', { ip: req.ip, usuario: u.username.slice(0, 64) });
      seg.bitacora('login_ok', { ip: req.ip, usuario: u.username.slice(0, 64), rol: u.rol, via: '2fa_alta' });
      // Los códigos de recuperación se muestran una sola vez: solo se guardan sus hashes.
      res.json({ ...respuestaSesion(u), codigos_recuperacion: codigos });
    } catch (err) {
      logError('[POST /api/auth/2fa/confirmar]', err);
      res.status(500).json({ error: 'Error interno' });
    }
  });

  // ---------- Verificación en cada login (TOTP o código de recuperación) ----------
  router.post('/2fa/verificar', async (req, res) => {
    try {
      const ctx = await cargarPendiente(req, res, 'verificar');
      if (!ctx) return;
      const { u } = ctx;
      if (!u.totp_activo || !u.totp_secreto_cifrado) return res.status(409).json({ error: 'El 2FA no está configurado' });
      if (!validarCodigoCampo(req.body.codigo)) return res.status(400).json({ error: 'Código requerido' });
      const codigo = req.body.codigo.trim();
      let restantes = null;

      if (/^\d{6}$/.test(codigo)) {
        const paso = totp.verificarTotp(totp.descifrarSecreto(u.totp_secreto_cifrado), codigo, { ahoraMs: ahora(), ultimoPaso: u.totp_ultimo_paso });
        let ok = false;
        if (paso !== null) {
          // Condición atómica: un código no puede usarse dos veces ni en peticiones concurrentes.
          const upd = await pool.query(
            'UPDATE usuarios SET totp_ultimo_paso = $1 WHERE id = $2 AND (totp_ultimo_paso IS NULL OR totp_ultimo_paso < $1)',
            [paso, u.id]
          );
          ok = upd.rowCount === 1;
        }
        if (!ok) {
          falloCodigo(ctx, req, '2fa_codigo_incorrecto');
          return res.status(401).json({ error: 'Código incorrecto' });
        }
      } else {
        const hashes = Array.isArray(u.totp_codigos_recuperacion) ? u.totp_codigos_recuperacion : [];
        const r = await totp.consumirCodigoRecuperacion(codigo, hashes);
        let ok = false;
        if (r.ok) {
          const upd = await pool.query(
            'UPDATE usuarios SET totp_codigos_recuperacion = $1::jsonb WHERE id = $2 AND totp_codigos_recuperacion = $3::jsonb',
            [JSON.stringify(r.restantes), u.id, JSON.stringify(hashes)]
          );
          ok = upd.rowCount === 1;
          restantes = r.restantes.length;
        }
        if (!ok) {
          falloCodigo(ctx, req, '2fa_codigo_incorrecto');
          return res.status(401).json({ error: 'Código incorrecto' });
        }
        seg.bitacora('2fa_codigo_recuperacion_usado', { ip: req.ip, usuario: u.username.slice(0, 64), restantes });
      }

      limite2fa.exito(ctx.clave2fa);
      await marcarAcceso(u.id);
      seg.bitacora('login_ok', { ip: req.ip, usuario: u.username.slice(0, 64), rol: u.rol, via: '2fa' });
      const salida = respuestaSesion(u);
      if (restantes !== null) salida.codigos_recuperacion_restantes = restantes;
      res.json(salida);
    } catch (err) {
      logError('[POST /api/auth/2fa/verificar]', err);
      res.status(500).json({ error: 'Error interno' });
    }
  });

  return router;
}

module.exports = { crearRutasAuth };
