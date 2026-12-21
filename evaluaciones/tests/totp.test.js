'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const t = require('../src/lib/totp');
const auth = require('../src/middleware/auth');

const SECRETO_RFC = t.base32Codificar(Buffer.from('12345678901234567890')); // vector de prueba RFC 6238 (SHA-1)

test('TOTP: vectores de la RFC 6238 (SHA-1, 6 dígitos = últimos 6 de los de 8)', () => {
  const vectores = [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037']];
  for (const [seg, esperado] of vectores) {
    assert.equal(t.codigoTotp(SECRETO_RFC, seg * 1000), esperado, `t=${seg}`);
  }
});

test('Base32: ida y vuelta y rechazo de caracteres inválidos', () => {
  const b = crypto.randomBytes(20);
  assert.deepEqual(t.base32Decodificar(t.base32Codificar(b)), b);
  assert.throws(() => t.base32Decodificar('AB1!'));
});

test('verificarTotp: ventana ±1, rechazo fuera de ventana, formato y no reutilización', () => {
  const ahora = 1700000000000;
  const cod = t.codigoTotp(SECRETO_RFC, ahora);
  const paso = t.pasoActual(ahora);
  assert.equal(t.verificarTotp(SECRETO_RFC, cod, { ahoraMs: ahora }), paso);
  assert.equal(t.verificarTotp(SECRETO_RFC, cod, { ahoraMs: ahora + 30000 }), paso); // un intervalo después, aún válido
  assert.equal(t.verificarTotp(SECRETO_RFC, cod, { ahoraMs: ahora + 90000 }), null); // fuera de ventana
  assert.equal(t.verificarTotp(SECRETO_RFC, cod, { ahoraMs: ahora, ultimoPaso: paso }), null); // reutilizado
  assert.equal(t.verificarTotp(SECRETO_RFC, cod, { ahoraMs: ahora, ultimoPaso: paso - 1 }), paso);
  for (const mal of ['', '12345', '1234567', 'abcdef', null, 123456, undefined]) {
    assert.equal(t.verificarTotp(SECRETO_RFC, mal, { ahoraMs: ahora }), null, String(mal));
  }
  assert.equal(t.verificarTotp('!!no-base32!!', cod, { ahoraMs: ahora }), null);
});

test('uriOtpauth: contiene secreto, emisor y parámetros', () => {
  const u = t.uriOtpauth({ secreto: 'ABCDEF234567', cuenta: 'ana@hospital.mx' });
  assert.match(u, /^otpauth:\/\/totp\/SGCH%20Evaluaciones%3Aana%40hospital\.mx\?/);
  assert.match(u, /secret=ABCDEF234567/);
  assert.match(u, /digits=6/);
  assert.match(u, /period=30/);
});

test('Cifrado AES-256-GCM: ida y vuelta, IV distinto, clave errónea y manipulación fallan', () => {
  const clave = crypto.randomBytes(32).toString('base64');
  const otra = crypto.randomBytes(32).toString('base64');
  const s = t.generarSecreto();
  const a = t.cifrarSecreto(s, clave);
  const b = t.cifrarSecreto(s, clave);
  assert.notEqual(a, b);
  assert.ok(!a.includes(s));
  assert.equal(t.descifrarSecreto(a, clave), s);
  assert.throws(() => t.descifrarSecreto(a, otra));
  const partes = a.split(':');
  partes[3] = Buffer.from('manipulado').toString('base64');
  assert.throws(() => t.descifrarSecreto(partes.join(':'), clave));
  assert.throws(() => t.descifrarSecreto('basura', clave));
});

test('claveCifradoValida exige 32 bytes en base64', () => {
  assert.equal(t.claveCifradoValida(crypto.randomBytes(32).toString('base64')), true);
  for (const mal of [undefined, '', 'corta', crypto.randomBytes(16).toString('base64'), crypto.randomBytes(33).toString('base64')]) {
    assert.equal(t.claveCifradoValida(mal), false, String(mal));
  }
  assert.throws(() => t.cifrarSecreto('ABC', 'corta'));
});

test('Códigos de recuperación: 8 únicos, un solo uso, normalización', async () => {
  const codigos = t.generarCodigosRecuperacion();
  assert.equal(codigos.length, 8);
  assert.equal(new Set(codigos).size, 8);
  for (const c of codigos) assert.match(c, /^[A-Z2-7]{5}-[A-Z2-7]{5}$/);
  const hashes = await t.hashearCodigosRecuperacion(codigos, 4);
  assert.ok(hashes.every((h) => h.startsWith('$2')));
  const r1 = await t.consumirCodigoRecuperacion(codigos[3].toLowerCase().replace('-', ' '), hashes);
  assert.equal(r1.ok, true);
  assert.equal(r1.restantes.length, 7);
  const r2 = await t.consumirCodigoRecuperacion(codigos[3], r1.restantes); // ya consumido
  assert.equal(r2.ok, false);
  assert.equal((await t.consumirCodigoRecuperacion('AAAAA-AAAAA', hashes)).ok, false);
  assert.equal((await t.consumirCodigoRecuperacion('corto', hashes)).ok, false);
  assert.equal((await t.consumirCodigoRecuperacion(codigos[0], null)).ok, false);
});

test('Token 2FA: ida y vuelta, no es una sesión válida y rechaza manipulaciones', () => {
  const secreto = crypto.randomBytes(24).toString('hex');
  const tok = t.firmarToken2fa({ id: 7, fase: 'verificar' }, secreto);
  assert.deepEqual(t.verificarToken2fa(tok, secreto), { id: 7, fase: 'verificar' });
  assert.equal(t.verificarToken2fa(tok, 'otro-secreto-distinto-de-32-caracteres!!'), null);
  assert.equal(t.verificarToken2fa('x.y.z', secreto), null);
  assert.throws(() => t.firmarToken2fa({ id: 1, fase: 'otra' }, secreto));
  // Un token de sesión normal no sirve como token 2FA, y viceversa.
  const sesion = auth.firmarToken({ id: 7, username: 'u', rol: 'SUPER_ADMIN' }, secreto);
  assert.equal(t.verificarToken2fa(sesion, secreto), null);
  assert.throws(() => jwt.verify(tok, secreto, { algorithms: ['HS256'], issuer: 'sgch-evaluaciones' })); // firmado con clave derivada
});

test('Token 2FA: expira a los 5 minutos y no contiene rol', () => {
  const secreto = crypto.randomBytes(24).toString('hex');
  const tok = t.firmarToken2fa({ id: 1, fase: 'alta' }, secreto);
  const p = jwt.decode(tok);
  assert.equal(p.exp - p.iat, 300);
  assert.equal(p.rol, undefined);
});
