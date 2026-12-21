'use strict';
// Integración del login por usuario/correo y del 2FA (TOTP) de SUPER_ADMIN con un pool en memoria (sin BD real).
process.env.JWT_SECRET = 'prueba_jwt_'.repeat(5);
process.env.TOTP_ENC_KEY = Buffer.alloc(32, 9).toString('base64');
process.env.PGPASSWORD = 'solo-pruebas';
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { crearRutasAuth } = require('../src/rutas/auth');
const totp = require('../src/lib/totp');
const seg = require('../src/lib/seguridad');
const auth = require('../src/middleware/auth');

const HASH = bcrypt.hashSync('Clave-Segura-1', 12);
const T0 = 1800000000000;

function nuevosUsuarios() {
  const base = { password_hash: HASH, activo: true, totp_secreto_cifrado: null, totp_activo: false, totp_ultimo_paso: null, totp_codigos_recuperacion: null };
  return [
    { ...base, id: 1, username: 'admin', email: 'Admin@Hospital.mx', nombre_completo: 'Admin', rol: 'SUPER_ADMIN' },
    { ...base, id: 2, username: 'jefe_cirugia', email: null, nombre_completo: 'Jefe', rol: 'JEFE_SERVICIO' },
    { ...base, id: 3, username: 'rrhh', email: null, nombre_completo: 'RRHH', rol: 'CONSULTA_RRHH' },
    { ...base, id: 4, username: 'baja', email: null, nombre_completo: 'Baja', rol: 'JEFE_SERVICIO', activo: false },
  ];
}

// Pool en memoria: reconoce solo las consultas que emite el router.
function crearPoolFalso(usuarios) {
  const por = (f) => usuarios.find(f);
  return {
    usuarios,
    async query(sql, p = []) {
      if (sql.includes('WHERE username = $1 OR lower(email)')) {
        const u = por((x) => x.username === p[0]) || por((x) => x.email && x.email.toLowerCase() === String(p[0]).toLowerCase());
        return { rows: u ? [{ ...u }] : [] };
      }
      if (sql.includes('FROM usuarios WHERE id = $1')) {
        const u = por((x) => x.id === Number(p[0]));
        return { rows: u ? [{ ...u }] : [] };
      }
      if (sql.includes('SET ultimo_acceso')) return { rowCount: 1 };
      if (sql.includes('SET password_hash')) { por((x) => x.id === p[1]).password_hash = p[0]; return { rowCount: 1 }; }
      if (sql.includes('SET totp_secreto_cifrado')) {
        const u = por((x) => x.id === p[1] && !x.totp_activo);
        if (u) u.totp_secreto_cifrado = p[0];
        return { rowCount: u ? 1 : 0 };
      }
      if (sql.includes('SET totp_activo = TRUE')) {
        const u = por((x) => x.id === p[2] && !x.totp_activo);
        if (u) { u.totp_activo = true; u.totp_ultimo_paso = p[0]; u.totp_codigos_recuperacion = JSON.parse(p[1]); }
        return { rowCount: u ? 1 : 0 };
      }
      if (sql.includes('SET totp_ultimo_paso')) {
        const u = por((x) => x.id === p[1] && (x.totp_ultimo_paso === null || Number(x.totp_ultimo_paso) < p[0]));
        if (u) u.totp_ultimo_paso = p[0];
        return { rowCount: u ? 1 : 0 };
      }
      if (sql.includes('SET totp_codigos_recuperacion')) {
        const u = por((x) => x.id === p[1] && JSON.stringify(x.totp_codigos_recuperacion) === p[2]);
        if (u) u.totp_codigos_recuperacion = JSON.parse(p[0]);
        return { rowCount: u ? 1 : 0 };
      }
      throw new Error(`consulta no prevista en la prueba: ${sql.slice(0, 60)}`);
    },
  };
}

async function montar() {
  const usuarios = nuevosUsuarios();
  const pool = crearPoolFalso(usuarios);
  const reloj = { t: T0 };
  const app = express();
  app.use(express.json());
  app.use('/api/auth', crearRutasAuth({ pool, ahora: () => reloj.t, generarQr: async () => 'data:image/png;base64,QR' }));
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = async (ruta, body) => {
    const r = await fetch(`${base}${ruta}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  return { usuarios, pool, reloj, post, cerrar: () => new Promise((r) => server.close(r)) };
}

const duracion = (token) => { const p = jwt.decode(token); return p.exp - p.iat; };
const LOGIN_ADMIN = { username: 'admin', password: 'Clave-Segura-1' };

// Deja a SUPER_ADMIN con el 2FA ya activo. Devuelve el secreto y los códigos de recuperación.
async function activar2fa(ctx) {
  const l = await ctx.post('/api/auth/login', LOGIN_ADMIN);
  const alta = await ctx.post('/api/auth/2fa/alta', { token_2fa: l.body.token_2fa });
  const conf = await ctx.post('/api/auth/2fa/confirmar', { token_2fa: l.body.token_2fa, codigo: totp.codigoTotp(alta.body.secreto, ctx.reloj.t) });
  assert.equal(conf.status, 200);
  return { secreto: alta.body.secreto, codigos: conf.body.codigos_recuperacion };
}

test('JEFE_SERVICIO y CONSULTA_RRHH entran directo, con token de 4 h', async () => {
  const ctx = await montar();
  try {
    for (const u of ['jefe_cirugia', 'rrhh']) {
      const r = await ctx.post('/api/auth/login', { username: u, password: 'Clave-Segura-1' });
      assert.equal(r.status, 200, u);
      assert.ok(r.body.token);
      assert.equal(r.body.requires_2fa, undefined);
      assert.equal(duracion(r.body.token), 4 * 3600);
    }
  } finally { await ctx.cerrar(); }
});

test('login: contraseña incorrecta, usuario inexistente o dado de baja → mismo 401 genérico', async () => {
  const ctx = await montar();
  try {
    const casos = [{ username: 'admin', password: 'mala' }, { username: 'nadie', password: 'Clave-Segura-1' }, { username: 'baja', password: 'Clave-Segura-1' }];
    for (const c of casos) {
      const r = await ctx.post('/api/auth/login', c);
      assert.equal(r.status, 401, c.username);
      assert.deepEqual(r.body, { error: 'Credenciales inválidas' });
    }
  } finally { await ctx.cerrar(); }
});

test('login por correo: sin distinguir mayúsculas; formato inválido → 400; cuentas antiguas siguen entrando por usuario', async () => {
  const ctx = await montar();
  try {
    const porCorreo = await ctx.post('/api/auth/login', { username: 'admin@hospital.mx', password: 'Clave-Segura-1' });
    assert.equal(porCorreo.status, 200);
    assert.equal(porCorreo.body.requires_2fa_setup, true);
    const porUsuario = await ctx.post('/api/auth/login', LOGIN_ADMIN);
    assert.equal(porUsuario.status, 200);
    for (const mal of ['admin@', '@hospital.mx', 'a b@hospital.mx', 'a@@b.mx', 'admin@hospital']) {
      assert.equal((await ctx.post('/api/auth/login', { username: mal, password: 'x' })).status, 400, mal);
    }
    assert.equal((await ctx.post('/api/auth/login', { username: 'otro@hospital.mx', password: 'Clave-Segura-1' })).status, 401);
  } finally { await ctx.cerrar(); }
});

test('validarEmail: formatos válidos e inválidos', () => {
  for (const ok of ['a@b.mx', 'ana.perez+x@hospital.gob.mx']) assert.equal(seg.validarEmail(ok), true, ok);
  for (const mal of ['', 'a', 'a@b', 'a@b.', 'a b@c.mx', 'x'.repeat(65) + '@b.mx', `${'a'.repeat(250)}@b.mx`, null, 5]) assert.equal(seg.validarEmail(mal), false, String(mal));
});

test('SUPER_ADMIN sin 2FA: el login no emite sesión, pide el alta y el token temporal NO sirve como sesión', async () => {
  const ctx = await montar();
  try {
    const r = await ctx.post('/api/auth/login', LOGIN_ADMIN);
    assert.equal(r.status, 200);
    assert.equal(r.body.requires_2fa_setup, true);
    assert.equal(r.body.token, undefined);
    assert.equal(r.body.usuario, undefined);
    const pend = r.body.token_2fa;
    assert.equal(duracion(pend), 300);
    // No verifica con el secreto de sesión ni lo acepta el middleware (que también usan el portal y las rutas).
    assert.throws(() => jwt.verify(pend, process.env.JWT_SECRET, { algorithms: ['HS256'], issuer: 'sgch-evaluaciones' }));
    const verificar = auth.crearVerificador({ buscarUsuario: async () => ({ id: 1, username: 'admin', rol: 'SUPER_ADMIN', activo: true }) });
    let status = null;
    await verificar({ headers: { authorization: `Bearer ${pend}` } }, { status(c) { status = c; return { json() {} }; } }, () => { status = 'pasó'; });
    assert.equal(status, 401);
  } finally { await ctx.cerrar(); }
});

test('alta obligatoria: QR + secreto cifrado en BD; código incorrecto 401; correcto → sesión de 12 h y 8 códigos', async () => {
  const ctx = await montar();
  try {
    const l = await ctx.post('/api/auth/login', LOGIN_ADMIN);
    const tok = l.body.token_2fa;
    const alta = await ctx.post('/api/auth/2fa/alta', { token_2fa: tok });
    assert.equal(alta.status, 200);
    assert.match(alta.body.uri, /^otpauth:\/\/totp\//);
    assert.ok(alta.body.qr.startsWith('data:image/png'));
    const admin = ctx.usuarios[0];
    assert.ok(admin.totp_secreto_cifrado.startsWith('v1:'));
    assert.ok(!admin.totp_secreto_cifrado.includes(alta.body.secreto));
    assert.equal(totp.descifrarSecreto(admin.totp_secreto_cifrado), alta.body.secreto);
    assert.equal(admin.totp_activo, false);

    assert.equal((await ctx.post('/api/auth/2fa/confirmar', { token_2fa: tok, codigo: '000000' })).status, 401);
    assert.equal((await ctx.post('/api/auth/2fa/confirmar', { token_2fa: tok })).status, 400);
    const ok = await ctx.post('/api/auth/2fa/confirmar', { token_2fa: tok, codigo: totp.codigoTotp(alta.body.secreto, ctx.reloj.t) });
    assert.equal(ok.status, 200);
    assert.equal(duracion(ok.body.token), 12 * 3600);
    assert.equal(ok.body.usuario.rol, 'SUPER_ADMIN');
    assert.equal(ok.body.codigos_recuperacion.length, 8);
    assert.equal(admin.totp_activo, true);
    assert.equal(admin.totp_codigos_recuperacion.length, 8);
    assert.ok(admin.totp_codigos_recuperacion.every((h) => h.startsWith('$2')), 'solo hashes bcrypt en BD');
    assert.ok(!JSON.stringify(admin).includes(ok.body.codigos_recuperacion[0]));
    // Con el 2FA activo, el alta ya no se puede repetir con otro token de alta.
    assert.equal((await ctx.post('/api/auth/2fa/alta', { token_2fa: tok })).status, 409);
  } finally { await ctx.cerrar(); }
});

test('con 2FA activo: login pide código; el código usado no se reutiliza; el del siguiente intervalo sí; sesión 12 h', async () => {
  const ctx = await montar();
  try {
    const { secreto } = await activar2fa(ctx);
    const l = await ctx.post('/api/auth/login', LOGIN_ADMIN);
    assert.equal(l.body.requires_2fa, true);
    assert.equal(l.body.token, undefined);
    // Mismo intervalo con el que se dio de alta: reutilización rechazada.
    assert.equal((await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: totp.codigoTotp(secreto, ctx.reloj.t) })).status, 401);
    ctx.reloj.t += 30000;
    const cod = totp.codigoTotp(secreto, ctx.reloj.t);
    const ok = await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: cod });
    assert.equal(ok.status, 200);
    assert.equal(duracion(ok.body.token), 12 * 3600);
    assert.equal((await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: cod })).status, 401); // replay
  } finally { await ctx.cerrar(); }
});

test('código de recuperación: sirve una sola vez y descuenta', async () => {
  const ctx = await montar();
  try {
    const { codigos } = await activar2fa(ctx);
    const l = await ctx.post('/api/auth/login', LOGIN_ADMIN);
    const ok = await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: codigos[2].toLowerCase() });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.codigos_recuperacion_restantes, 7);
    assert.equal(ctx.usuarios[0].totp_codigos_recuperacion.length, 7);
    assert.equal((await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: codigos[2] })).status, 401);
  } finally { await ctx.cerrar(); }
});

test('2FA: 5 códigos incorrectos bloquean (429) incluso con el código correcto', async () => {
  const ctx = await montar();
  try {
    const { secreto } = await activar2fa(ctx);
    ctx.reloj.t += 30000;
    const l = await ctx.post('/api/auth/login', LOGIN_ADMIN);
    for (let i = 0; i < 5; i++) assert.equal((await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: '111111' })).status, 401);
    const bloqueado = await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: totp.codigoTotp(secreto, ctx.reloj.t) });
    assert.equal(bloqueado.status, 429);
  } finally { await ctx.cerrar(); }
});

test('token temporal: fase equivocada, manipulado, ajeno o de usuario dado de baja → 401', async () => {
  const ctx = await montar();
  try {
    const l = await ctx.post('/api/auth/login', LOGIN_ADMIN); // fase alta
    assert.equal((await ctx.post('/api/auth/2fa/verificar', { token_2fa: l.body.token_2fa, codigo: '123456' })).status, 401);
    assert.equal((await ctx.post('/api/auth/2fa/alta', { token_2fa: `${l.body.token_2fa}x` })).status, 401);
    assert.equal((await ctx.post('/api/auth/2fa/alta', {})).status, 401);
    const sesion = auth.firmarToken({ id: 1, username: 'admin', rol: 'SUPER_ADMIN' });
    assert.equal((await ctx.post('/api/auth/2fa/alta', { token_2fa: sesion })).status, 401); // un JWT de sesión no vale
    const jefe = totp.firmarToken2fa({ id: 2, fase: 'alta' }); // no es SUPER_ADMIN
    assert.equal((await ctx.post('/api/auth/2fa/alta', { token_2fa: jefe })).status, 401);
    ctx.usuarios[0].activo = false;
    assert.equal((await ctx.post('/api/auth/2fa/alta', { token_2fa: l.body.token_2fa })).status, 401);
  } finally { await ctx.cerrar(); }
});

test('sin TOTP_ENC_KEY, SUPER_ADMIN no entra (503) y los demás roles sí', async () => {
  const ctx = await montar();
  const clave = process.env.TOTP_ENC_KEY;
  delete process.env.TOTP_ENC_KEY;
  try {
    assert.equal((await ctx.post('/api/auth/login', LOGIN_ADMIN)).status, 503);
    assert.equal((await ctx.post('/api/auth/login', { username: 'rrhh', password: 'Clave-Segura-1' })).status, 200);
  } finally { process.env.TOTP_ENC_KEY = clave; await ctx.cerrar(); }
});
