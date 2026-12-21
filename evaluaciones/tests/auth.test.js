'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { crearVerificador, firmarToken, ISSUER, VIDA_TOKEN } = require('../src/middleware/auth');

const SECRETO = 'prueba_'.repeat(8);
const usuarioBd = { id: 7, username: 'ana', rol: 'SUPER_ADMIN', activo: true };

function ejecutar(mw, token) {
  return new Promise((resolve) => {
    const req = { headers: token ? { authorization: `Bearer ${token}` } : {} };
    const res = { status(c) { this.code = c; return this; }, json(b) { resolve({ res: this, body: b, req }); } };
    mw(req, res, () => resolve({ res: { code: 200 }, req }));
  });
}
const crear = (extra = {}) => crearVerificador({ buscarUsuario: async () => usuarioBd, secreto: () => SECRETO, ...extra });

test('vida del token: 4 h (12 h solo SUPER_ADMIN), HS256 y emisor fijados', () => {
  assert.equal(VIDA_TOKEN, '4h');
  const t = firmarToken({ id: 7, username: 'ana', rol: 'JEFE_SERVICIO' }, SECRETO);
  const d = jwt.decode(t, { complete: true });
  assert.equal(d.header.alg, 'HS256');
  assert.equal(d.payload.iss, ISSUER);
  assert.equal(d.payload.exp - d.payload.iat, 4 * 3600);
  const a = jwt.decode(firmarToken({ id: 1, username: 'adm', rol: 'SUPER_ADMIN' }, SECRETO));
  assert.equal(a.exp - a.iat, 12 * 3600);
});

test('token válido: pasa y el rol sale de la BD, no del token', async () => {
  const t = firmarToken({ id: 7, username: 'ana', rol: 'CONSULTA_RRHH' }, SECRETO);
  const { res, req } = await ejecutar(crear(), t);
  assert.equal(res.code, 200);
  assert.equal(req.usuario.rol, 'SUPER_ADMIN');
});

test('sin token, firma inválida, expirado, otro algoritmo, sin emisor o alg none → 401', async () => {
  const v = crear();
  assert.equal((await ejecutar(v, null)).res.code, 401);
  assert.equal((await ejecutar(v, firmarToken(usuarioBd, 'otro'.repeat(10)))).res.code, 401);
  const exp = jwt.sign({ id: 7 }, SECRETO, { algorithm: 'HS256', issuer: ISSUER, expiresIn: -10 });
  assert.equal((await ejecutar(v, exp)).res.code, 401);
  const hs512 = jwt.sign({ id: 7 }, SECRETO, { algorithm: 'HS512', issuer: ISSUER, expiresIn: 60 });
  assert.equal((await ejecutar(v, hs512)).res.code, 401);
  const sinIss = jwt.sign({ id: 7 }, SECRETO, { algorithm: 'HS256', expiresIn: 60 });
  assert.equal((await ejecutar(v, sinIss)).res.code, 401);
  const cab = Buffer.from('{"alg":"none"}').toString('base64url');
  const cuerpo = Buffer.from(`{"id":7,"iss":"${ISSUER}","exp":9999999999}`).toString('base64url');
  assert.equal((await ejecutar(v, `${cab}.${cuerpo}.`)).res.code, 401);
});

test('usuario inactivo o inexistente en BD → 401', async () => {
  const t = firmarToken(usuarioBd, SECRETO);
  assert.equal((await ejecutar(crear({ buscarUsuario: async () => ({ ...usuarioBd, activo: false }) }), t)).res.code, 401);
  assert.equal((await ejecutar(crear({ buscarUsuario: async () => null }), t)).res.code, 401);
});

test('error de BD falla cerrado: 503 sin filtrar el mensaje', async () => {
  const t = firmarToken(usuarioBd, SECRETO);
  const r = await ejecutar(crear({ buscarUsuario: async () => { throw new Error('boom-interno'); } }), t);
  assert.equal(r.res.code, 503);
  assert.ok(!JSON.stringify(r.body).includes('boom-interno'));
});

test('caché corto: una consulta dentro del TTL y otra al expirar; una baja surte efecto', async () => {
  let consultas = 0;
  let ahora = 1000;
  let activo = true;
  const v = crearVerificador({
    buscarUsuario: async () => { consultas++; return { ...usuarioBd, activo }; },
    secreto: () => SECRETO, ttlMs: 30000, ahora: () => ahora,
  });
  const t = firmarToken(usuarioBd, SECRETO);
  assert.equal((await ejecutar(v, t)).res.code, 200);
  assert.equal((await ejecutar(v, t)).res.code, 200);
  assert.equal(consultas, 1);
  activo = false;
  ahora += 31000;
  assert.equal((await ejecutar(v, t)).res.code, 401);
  assert.equal(consultas, 2);
});
