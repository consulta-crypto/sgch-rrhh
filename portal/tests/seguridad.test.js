'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const seg = require('../lib/seguridad');

const SECRETO = 'x'.repeat(40);
function firmar(payload, { secreto = SECRETO, alg = 'HS256' } = {}) {
  const h = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const f = crypto.createHmac('sha256', secreto).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${f}`;
}
const ahora = () => Math.floor(Date.now() / 1000);

test('JWT: token válido devuelve el payload', () => {
  const p = seg.verificarJwtHS256(firmar({ username: 'a', exp: ahora() + 60 }), SECRETO);
  assert.equal(p.username, 'a');
});
test('JWT: expirado, sin exp, firma incorrecta, alg none y formato roto se rechazan', () => {
  assert.throws(() => seg.verificarJwtHS256(firmar({ exp: ahora() - 5 }), SECRETO), /expirado/);
  assert.throws(() => seg.verificarJwtHS256(firmar({ username: 'a' }), SECRETO), /expirado/);
  assert.throws(() => seg.verificarJwtHS256(firmar({ exp: ahora() + 60 }, { secreto: 'otro'.repeat(10) }), SECRETO), /Firma/);
  const none = `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from('{"exp":9999999999}').toString('base64url')}.`;
  assert.throws(() => seg.verificarJwtHS256(none, SECRETO));
  assert.throws(() => seg.verificarJwtHS256('abc', SECRETO));
});
test('secretoJwtValido exige >= 32 caracteres', () => {
  assert.equal(seg.secretoJwtValido('a'.repeat(31)), false);
  assert.equal(seg.secretoJwtValido('a'.repeat(32)), true);
  assert.equal(seg.secretoJwtValido(undefined), false);
});
test('validarId acepta matrículas y rechaza inyección/formato inválido', () => {
  assert.equal(seg.validarId(' EMP-1001 '), 'EMP-1001');
  assert.equal(seg.validarId('CIR-GEN'), 'CIR-GEN');
  for (const mal of ['', "x'; DROP TABLE a;--", 'a b', '../etc', 'a'.repeat(51), null]) {
    assert.equal(seg.validarId(mal), null, String(mal));
  }
});
test('validarUbicacion: longitud, tipo y caracteres de control', () => {
  assert.deepEqual(seg.validarUbicacion('  Archivero 3 '), { ok: true, valor: 'Archivero 3' });
  assert.equal(seg.validarUbicacion('').ok, true);
  assert.equal(seg.validarUbicacion('a'.repeat(seg.MAX_UBICACION + 1)).ok, false);
  assert.equal(seg.validarUbicacion('a\u0000b').ok, false);
  assert.equal(seg.validarUbicacion({ x: 1 }).ok, false);
});
test('rate limiter responde 429 con Retry-After al exceder el máximo', () => {
  const rl = seg.crearRateLimiter({ ventanaMs: 60000, max: 2 });
  const res = { headers: {}, set(k, v) { this.headers[k] = v; }, status(c) { this.code = c; return this; }, json(b) { this.body = b; } };
  let pasos = 0;
  const req = { ip: '1.2.3.4' };
  for (let i = 0; i < 3; i++) rl(req, res, () => { pasos++; });
  rl.detener();
  assert.equal(pasos, 2);
  assert.equal(res.code, 429);
  assert.ok(res.headers['Retry-After']);
});
test('proyectarEmpleado elimina campos fuera de la allowlist', () => {
  const o = seg.proyectarEmpleado({ id_empleado: 'E1', nombre_completo: 'X', curp: 'SECRETO', salario: 1 });
  assert.deepEqual(o, { id_empleado: 'E1', nombre_completo: 'X' });
});
test('requerirRol solo deja pasar a los roles indicados', () => {
  const mw = seg.requerirRol('SUPER_ADMIN');
  const res = { status(c) { this.code = c; return this; }, json(b) { this.body = b; } };
  let ok = false;
  mw({ usuario: { rol: 'CONSULTA_RRHH' } }, res, () => { ok = true; });
  assert.equal(ok, false);
  assert.equal(res.code, 403);
  assert.equal(res.body.codigo, 'SIN_PERMISO_ESCRITURA');
  mw({ usuario: { rol: 'SUPER_ADMIN' } }, res, () => { ok = true; });
  assert.equal(ok, true);
});
test('cabeceras de seguridad: CSP, nosniff, frame DENY y HSTS opcional', () => {
  const res = { h: {}, set(o, v) { if (typeof o === 'string') this.h[o] = v; else Object.assign(this.h, o); } };
  seg.cabecerasSeguridad({ hsts: true })({ path: '/api/x' }, res, () => {});
  assert.match(res.h['Content-Security-Policy'], /frame-ancestors 'none'/);
  assert.equal(res.h['X-Content-Type-Options'], 'nosniff');
  assert.equal(res.h['X-Frame-Options'], 'DENY');
  assert.equal(res.h['Cache-Control'], 'no-store');
  assert.ok(res.h['Strict-Transport-Security']);
});

test('crearValidadorSesion: caché, revocación, rol y falla cerrada', async () => {
  const jr = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });
  let llamadas = 0;
  let ahora = 1000;
  let respuesta = jr(200, { ok: true, usuario: { username: 'ana', rol: 'SUPER_ADMIN' } });
  const validar = seg.crearValidadorSesion({
    baseUrl: 'http://eval.test', ttlMs: 30000, ahora: () => ahora,
    fetchFn: async () => { llamadas++; if (respuesta instanceof Error) throw respuesta; return respuesta; },
  });
  assert.equal((await validar('tok')).username, 'ana');
  await validar('tok');
  assert.equal(llamadas, 1);
  respuesta = jr(401, {});
  ahora += 31000;
  assert.equal(await validar('tok'), null);
  respuesta = jr(500, {});
  await assert.rejects(() => validar('otro-token'), /no disponible/);
  respuesta = new Error('red caída');
  await assert.rejects(() => validar('otro-token-2'), /no disponible/);
  await assert.rejects(() => seg.crearValidadorSesion({ baseUrl: '' })('x'), /no disponible/);
});
