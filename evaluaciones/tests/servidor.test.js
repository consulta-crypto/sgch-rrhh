'use strict';
// Pruebas HTTP que se resuelven ANTES de tocar la BD (validación, auth, cabeceras, CORS, errores).
process.env.JWT_SECRET = 'prueba_'.repeat(8);
// Red de seguridad: si algo intentara consultar la BD, apunta a un puerto inerte (discard) y no a un PostgreSQL real.
process.env.PGHOST = '127.0.0.1';
process.env.PGPORT = '9';
process.env.PGPASSWORD = 'solo-pruebas';
process.env.ALLOWED_ORIGINS = 'http://permitido.test';
const test = require('node:test');
const assert = require('node:assert/strict');
const { app } = require('../src/index');

let server;
let base;
test.before(async () => {
  await new Promise((r) => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => { await new Promise((r) => server.close(r)); });

const post = (ruta, body) => fetch(`${base}${ruta}`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});

test('login: entradas inválidas → 400 sin consultar BD', async () => {
  const malos = [{}, { username: { a: 1 }, password: 'x' }, { username: 'a', password: 5 }, { username: 'a', password: 'x'.repeat(73) }];
  for (const b of malos) {
    const r = await post('/api/auth/login', b);
    assert.equal(r.status, 400, JSON.stringify(b));
  }
});

test('ruta privada sin token → 401; JSON malformado → 400 genérico sin traza', async () => {
  assert.equal((await fetch(`${base}/api/areas`)).status, 401);
  assert.equal((await fetch(`${base}/api/auth/sesion`)).status, 401);
  const r = await post('/api/auth/login', '{malo');
  assert.equal(r.status, 400);
  const t = await r.text();
  assert.ok(!/at .*\.js|node_modules/.test(t));
});

test('body mayor al límite → 413', async () => {
  const r = await post('/api/auth/login', JSON.stringify({ username: 'a', password: 'x', relleno: 'z'.repeat(3 * 1024 * 1024) }));
  assert.equal(r.status, 413);
});

test('CORS: origen permitido recibe cabecera; otro no. CSP y sin X-Powered-By', async () => {
  const ok = await fetch(`${base}/api/areas`, { headers: { Origin: 'http://permitido.test' } });
  assert.equal(ok.headers.get('access-control-allow-origin'), 'http://permitido.test');
  const mal = await fetch(`${base}/api/areas`, { headers: { Origin: 'http://evil.test' } });
  assert.equal(mal.headers.get('access-control-allow-origin'), null);
  const raiz = await fetch(`${base}/`);
  const csp = raiz.headers.get('content-security-policy');
  assert.match(csp, /frame-ancestors 'none'/);
  assert.ok(!/upgrade-insecure-requests/.test(csp));
  assert.equal(raiz.headers.get('x-powered-by'), null);
  assert.equal((await fetch(`${base}/api/areas`)).headers.get('cache-control'), 'no-store');
});
