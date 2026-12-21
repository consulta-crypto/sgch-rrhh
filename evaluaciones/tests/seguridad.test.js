'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcryptjs');
const seg = require('../src/lib/seguridad');

test('validarCredenciales: tipos, vacíos y longitudes', () => {
  assert.equal(seg.validarCredenciales({ username: ' ana ', password: 'x' }).username, 'ana');
  const malos = [null, {}, { username: 'a' }, { username: {}, password: 'x' }, { username: 'a', password: 123 },
    { username: 'a', password: 'x'.repeat(73) }, { username: 'a'.repeat(255), password: 'x' }, { username: '  ', password: 'x' }];
  for (const mal of malos) {
    assert.equal(seg.validarCredenciales(mal).ok, false, JSON.stringify(mal));
  }
  // 72 bytes exactos pasan; multibyte que excede 72 bytes no
  assert.equal(seg.validarPassword('x'.repeat(72)), true);
  assert.equal(seg.validarPassword('ñ'.repeat(40)), false);
});

test('compararConstante: válido, inválido y hash ausente (usa hash falso, siempre false)', async () => {
  const h = bcrypt.hashSync('secreta', 4);
  assert.equal(await seg.compararConstante('secreta', h), true);
  assert.equal(await seg.compararConstante('otra', h), false);
  assert.equal(await seg.compararConstante('secreta', null), false);
  assert.equal(await seg.compararConstante('secreta', 'no-es-un-hash'), false);
});

test('HASH_FALSO usa el coste vigente (12) y necesitaRehash detecta costes menores', () => {
  assert.equal(bcrypt.getRounds(seg.HASH_FALSO), 12);
  assert.equal(seg.necesitaRehash(bcrypt.hashSync('x', 4)), true);
  assert.equal(seg.necesitaRehash(seg.HASH_FALSO), false);
  assert.equal(seg.necesitaRehash('basura'), false);
});

test('hashear genera coste 12 verificable', async () => {
  const h = await seg.hashear('clave');
  assert.equal(bcrypt.getRounds(h), 12);
  assert.equal(await bcrypt.compare('clave', h), true);
});

test('límite de fallos: bloquea al llegar al máximo y se libera con éxito', () => {
  const l = seg.crearLimiteFallos({ max: 3, ventanaMs: 60000 });
  l.fallo('k');
  l.fallo('k');
  assert.equal(l.bloqueado('k'), 0);
  l.fallo('k');
  assert.ok(l.bloqueado('k') > 0);
  assert.equal(l.bloqueado('otra'), 0);
  l.exito('k');
  assert.equal(l.bloqueado('k'), 0);
  l.detener();
});

test('rate limiter: 429 con Retry-After al exceder', () => {
  const rl = seg.crearRateLimiter({ ventanaMs: 60000, max: 2 });
  const res = { h: {}, set(k, v) { this.h[k] = v; }, status(c) { this.code = c; return this; }, json(b) { this.body = b; } };
  let pasos = 0;
  for (let i = 0; i < 3; i++) rl({ ip: '9.9.9.9' }, res, () => { pasos++; });
  rl.detener();
  assert.equal(pasos, 2);
  assert.equal(res.code, 429);
  assert.ok(res.h['Retry-After']);
});

test('CORS: lista blanca; sin Origin se permite; otros orígenes no', () => {
  const o = seg.corsOpciones({ ALLOWED_ORIGINS: 'http://a.test, http://b.test' });
  const prueba = (origin) => { let r; o.origin(origin, (_, v) => { r = v; }); return r; };
  assert.equal(prueba('http://a.test'), true);
  assert.equal(prueba('http://b.test'), true);
  assert.equal(prueba('http://evil.test'), false);
  assert.equal(prueba(undefined), true);
  let r;
  seg.corsOpciones({}).origin('http://x.test', (_, v) => { r = v; });
  assert.equal(r, false);
});

test('msgCliente: solo expone ErrorNegocio', () => {
  assert.equal(seg.msgCliente(new seg.ErrorNegocio('visible')), 'visible');
  assert.equal(seg.msgCliente(new Error('relation "x" does not exist')), 'Error interno del servidor');
});

test('validarConfiguracion: JWT_SECRET >= 32 y PGPASSWORD', () => {
  const K = Buffer.alloc(32, 7).toString('base64');
  assert.equal(seg.validarConfiguracion({ JWT_SECRET: 'corto', PGPASSWORD: 'x', TOTP_ENC_KEY: K }).length, 1);
  assert.equal(seg.validarConfiguracion({ JWT_SECRET: 'a'.repeat(32), TOTP_ENC_KEY: K }).length, 1);
  assert.equal(seg.validarConfiguracion({ JWT_SECRET: 'a'.repeat(32), PGPASSWORD: 'x' }).length, 1); // falta TOTP_ENC_KEY
  assert.equal(seg.validarConfiguracion({ JWT_SECRET: 'a'.repeat(32), PGPASSWORD: 'x', TOTP_ENC_KEY: Buffer.alloc(32, 7).toString('base64') }).length, 0);
});
