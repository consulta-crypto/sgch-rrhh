'use strict';
// Pruebas HTTP del servidor sin base de datos: solo rutas que se resuelven antes de consultar la BD.
process.env.JWT_SECRET = 'prueba_'.repeat(8); // 56 caracteres, solo para tests
process.env.EVAL_API_URL = '';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { app, pool, validarConfiguracion } = require('../server');

function token(rol, username = 'tester') {
  const h = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
  const p = Buffer.from(JSON.stringify({ id: 1, username, rol, exp: Math.floor(Date.now() / 1000) + 300 })).toString('base64url');
  const f = crypto.createHmac('sha256', process.env.JWT_SECRET).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${f}`;
}
let server; let base;
test.before(async () => {
  await new Promise((r) => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => { await new Promise((r) => server.close(r)); await pool.end(); });

const auth = (rol) => ({ Authorization: `Bearer ${token(rol)}` });

test('/api sin token → 401; token inválido → 401', async () => {
  assert.equal((await fetch(`${base}/api/areas`)).status, 401);
  assert.equal((await fetch(`${base}/api/areas`, { headers: { Authorization: 'Bearer x.y.z' } })).status, 401);
});
test('rol fuera de ROLES_PORTAL → 403', async () => {
  assert.equal((await fetch(`${base}/api/areas`, { headers: auth('OTRO') })).status, 403);
});
test('PATCH ubicación: CONSULTA_RRHH → 403 con código de permiso (no cierra sesión)', async () => {
  const r = await fetch(`${base}/api/expediente/EMP-1001/ubicacion`, {
    method: 'PATCH', headers: { ...auth('CONSULTA_RRHH'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ ubicacion_expediente: 'X' }),
  });
  assert.equal(r.status, 403);
  assert.equal((await r.json()).codigo, 'SIN_PERMISO_ESCRITURA');
});
test('PATCH ubicación: SUPER_ADMIN con entradas inválidas → 400 antes de tocar la BD', async () => {
  const h = { ...auth('SUPER_ADMIN'), 'Content-Type': 'application/json' };
  const largo = await fetch(`${base}/api/expediente/EMP-1001/ubicacion`, { method: 'PATCH', headers: h, body: JSON.stringify({ ubicacion_expediente: 'a'.repeat(300) }) });
  assert.equal(largo.status, 400);
  const idMalo = await fetch(`${base}/api/expediente/${encodeURIComponent("x';--")}/ubicacion`, { method: 'PATCH', headers: h, body: JSON.stringify({ ubicacion_expediente: 'ok' }) });
  assert.equal(idMalo.status, 400);
});
test('GET expediente/buscar con parámetros inválidos → 400', async () => {
  assert.equal((await fetch(`${base}/api/expediente/buscar?codigo_area=${encodeURIComponent("a b';")}`, { headers: auth('SUPER_ADMIN') })).status, 400);
  assert.equal((await fetch(`${base}/api/expediente/buscar?q=${'a'.repeat(101)}`, { headers: auth('SUPER_ADMIN') })).status, 400);
  assert.equal((await fetch(`${base}/api/expediente/${encodeURIComponent('a b')}`, { headers: auth('SUPER_ADMIN') })).status, 400);
});
test('JSON malformado → 400 genérico sin traza; ruta /api desconocida → 404 JSON', async () => {
  const r = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{malo' });
  assert.equal(r.status, 400);
  const txt = await r.text();
  assert.ok(!/at .*\.js|node_modules/.test(txt));
  const nf = await fetch(`${base}/api/no-existe`, { headers: auth('SUPER_ADMIN') });
  assert.equal(nf.status, 404);
  assert.match(nf.headers.get('content-type'), /json/);
});
test('cabeceras de seguridad presentes y sin X-Powered-By', async () => {
  const r = await fetch(`${base}/`);
  assert.ok(r.headers.get('content-security-policy'));
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-powered-by'), null);
});
test('validarConfiguracion: falla sin secreto >=32 o sin PGPASSWORD', () => {
  assert.equal(validarConfiguracion({ JWT_SECRET: 'corto', PGPASSWORD: 'x' }).length, 1);
  assert.equal(validarConfiguracion({ JWT_SECRET: 'a'.repeat(32) }).length, 1);
  assert.equal(validarConfiguracion({ JWT_SECRET: 'a'.repeat(32), PGPASSWORD: 'x' }).length, 0);
});
