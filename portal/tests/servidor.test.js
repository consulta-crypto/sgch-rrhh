'use strict';
// Pruebas HTTP del servidor sin base de datos: solo rutas que se resuelven antes de consultar la BD.
process.env.JWT_SECRET = 'prueba_'.repeat(8); // 56 caracteres, solo para tests
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');

// Evaluaciones simulada: GET /api/auth/sesion. Los usuarios en `revocados` reciben 401; `caido` simula una caída.
const evalStub = { revocados: new Set(), caido: false, llamadas: 0, server: null };
let app; let pool; let validarConfiguracion;

function token(rol, username = 'tester') {
  const h = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
  const p = Buffer.from(JSON.stringify({ id: 1, username, rol, exp: Math.floor(Date.now() / 1000) + 300 })).toString('base64url');
  const f = crypto.createHmac('sha256', process.env.JWT_SECRET).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${f}`;
}
let server; let base;
test.before(async () => {
  evalStub.server = http.createServer((req, res) => {
    evalStub.llamadas += 1;
    res.setHeader('Content-Type', 'application/json');
    if (evalStub.caido) { res.statusCode = 500; return res.end('{}'); }
    const m = /^Bearer (\S+)$/.exec(req.headers.authorization || '');
    const payload = m ? JSON.parse(Buffer.from(m[1].split('.')[1], 'base64url').toString('utf8')) : null;
    if (req.url !== '/api/auth/sesion' || !payload || evalStub.revocados.has(payload.username)) {
      res.statusCode = 401;
      return res.end('{}');
    }
    return res.end(JSON.stringify({ ok: true, usuario: { id: payload.id, username: payload.username, rol: payload.rol } }));
  });
  await new Promise((r) => { evalStub.server.listen(0, '127.0.0.1', r); });
  process.env.EVAL_API_URL = `http://127.0.0.1:${evalStub.server.address().port}`;
  ({ app, pool, validarConfiguracion } = require('../server'));
  await new Promise((r) => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => {
  await new Promise((r) => server.close(r));
  await new Promise((r) => evalStub.server.close(r));
  await pool.end();
});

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

test('sesión validada contra Evaluaciones: revocado → 401; caché de 30 s; caída → 503 (falla cerrado)', async () => {
  const h = (u) => ({ Authorization: `Bearer ${token('SUPER_ADMIN', u)}` });
  // usuario vigente: pasa la sesión (llega a la validación de la ruta → 400 por id inválido, sin tocar la BD)
  const antes = evalStub.llamadas;
  assert.equal((await fetch(`${base}/api/expediente/${encodeURIComponent('a b')}`, { headers: h('vigente') })).status, 400);
  assert.equal((await fetch(`${base}/api/expediente/${encodeURIComponent('a b')}`, { headers: h('vigente') })).status, 400);
  assert.equal(evalStub.llamadas - antes, 1, 'la segunda petición sale del caché');
  // usuario dado de baja en Evaluaciones aunque el JWT siga firmado y vigente
  evalStub.revocados.add('baja');
  assert.equal((await fetch(`${base}/api/areas`, { headers: h('baja') })).status, 401);
  // Evaluaciones caído → 503 genérico, sin detalle
  evalStub.caido = true;
  const r = await fetch(`${base}/api/areas`, { headers: h('otro_usuario') });
  evalStub.caido = false;
  assert.equal(r.status, 503);
  assert.ok(!/Error:|at /.test(await r.text()));
});
