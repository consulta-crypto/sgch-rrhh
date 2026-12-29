'use strict';
// Unidad y rutas con un pool simulado: 403 de padrón, ficha pública mínima y registros sin datos.
process.env.JWT_SECRET = 'prueba_'.repeat(8);
process.env.PGHOST = '127.0.0.1';
process.env.PGPORT = '9';
process.env.PGPASSWORD = 'solo-pruebas';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const pool = require('../src/db');
const { app } = require('../src/index');
const { firmarToken } = require('../src/middleware/auth');
const { resumirError } = require('../src/lib/registro');
const { esPermisoDePadron } = require('../src/lib/errores');
const publico = require('../src/lib/publico');

const TOKEN_FALSO = 'eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.firmaSecreta123';
const errorPg = (code, message, extra = {}) => Object.assign(new Error(message), { code, severity: 'ERROR', ...extra });
const negado = (objeto) => errorPg('42501', `permission denied for table ${objeto}`);
const SENSIBLE = {
  persona_id: 77, tipo_nomina: 'BASE', fecha_ingreso: '2020-01-01', ubicacion_expediente: 'Archivero 9',
  motivo_exclusion: 'motivo', rfc: 'XXXX000000XXX', estatus_laboral: 'ACTIVO',
};

const usuario = { id: 1, username: 'admin', rol: 'SUPER_ADMIN', nombre_completo: 'Admin', activo: true };
let responder = () => [];
pool.query = async (sql, p) => {
  if (/FROM usuarios WHERE/i.test(sql)) return { rows: [usuario] };
  return { rows: responder(sql, p) };
};
pool.connect = async () => ({ query: pool.query, release() {} });

let base; let server; let registro = [];
const originales = { error: console.error, warn: console.warn };
test.before(async () => {
  console.error = (...a) => registro.push(a);
  console.warn = (...a) => registro.push(a);
  server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => { Object.assign(console, originales); await new Promise((r) => server.close(r)); });
test.beforeEach(() => { registro = []; responder = () => []; });

const pedir = async (metodo, ruta, body, conSesion = true) => {
  const headers = { 'Content-Type': 'application/json' };
  if (conSesion) headers.Authorization = `Bearer ${firmarToken(usuario)}`;
  const r = await fetch(base + ruta, { method: metodo, headers, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json() };
};
const fallarCon = (patron, err) => { responder = (sql) => { if (patron.test(sql)) throw err; return [{ codigo_area: 'A', activa: true }]; }; };

test('42501: solo los objetos del padrón se consideran restricción deliberada', () => {
  for (const o of ['empleados', 'areas', 'descripciones_puesto', 'historial_versiones_dp', 'empleados_persona_id_seq', 'rrhh_maestro']) {
    assert.ok(esPermisoDePadron(negado(o)), o);
  }
  assert.ok(esPermisoDePadron(errorPg('42501', 'permiso denegado a la tabla empleados')));
  for (const o of ['empleado_perfil_actividades', 'evaluaciones_detalle', 'usuarios']) assert.ok(!esPermisoDePadron(negado(o)), o);
  assert.ok(!esPermisoDePadron(errorPg('23505', 'duplicate key empleados')));
});

test('rutas: escritura negada en el padrón → 403 con mensaje claro', async () => {
  fallarCon(/UPDATE\s+areas/i, negado('areas'));
  const r = await pedir('PATCH', '/api/areas/CIR-GEN', { titulo_area: 'X', jefe_nombre: 'Y' });
  assert.equal(r.status, 403);
  assert.equal(r.body.codigo, 'PADRON_SOLO_LECTURA');
  assert.match(r.body.error, /administración del padrón maestro/);
});

test('rutas: falta de permiso en una tabla del módulo sigue siendo 500 genérico', async () => {
  fallarCon(/UPDATE\s+areas/i, negado('paquetes_area_enlaces'));
  const r = await pedir('PATCH', '/api/areas/CIR-GEN', { titulo_area: 'X', jefe_nombre: 'Y' });
  assert.equal(r.status, 500);
  assert.equal(r.body.error, 'Error interno del servidor');
});

test('rutas: el registro de un error de pg no incluye fila, clave, correo ni token', async () => {
  const err = errorPg('23505', `valor duplicado "JUANA PEREZ" ${TOKEN_FALSO}`, {
    detail: 'Key (rfc)=(XXXX000000XXX) already exists.', where: 'Failing row contains (JUANA PEREZ, a@b.mx)', table: 'empleados', constraint: 'empleados_pkey',
  });
  responder = () => { throw err; };
  assert.equal((await pedir('GET', '/api/areas/directorio')).status, 500);
  const salida = registro.map((a) => a.join(' ')).join('\n');
  assert.match(salida, /\[GET \/api\/areas\/directorio\] code=23505 tabla=empleados restriccion=empleados_pkey/);
  assert.ok(!/JUANA|XXXX000000|a@b\.mx|eyJ|Failing row|Key \(/.test(salida), salida);
  assert.ok(registro.every((a) => a.every((x) => typeof x === 'string')), 'se pasó un objeto a console');
});

test('resumirError: depura tokens y cuerpos JSON; conserva identificadores de permisos', () => {
  const json = resumirError(new SyntaxError('Unexpected token, "{clave: secreta" is not valid JSON'));
  assert.ok(!json.includes('secreta'));
  assert.ok(!resumirError(new Error(`fallo ${TOKEN_FALSO} ${'a1'.repeat(20)}`)).match(/eyJ|a1a1a1/));
  assert.match(resumirError(negado('empleados')), /code=42501 msg="permission denied for table empleados"/);
});

test('enlace público: la ficha solo expone la lista blanca', async () => {
  responder = (sql) => {
    if (/FROM paquetes_area_enlaces p/i.test(sql)) return [{ id: 1, lote_id: 1, codigo_area: 'A', activo: true, lote_activo: true, lote_estatus: 'ABIERTO' }];
    if (/FROM empleados e/i.test(sql)) return [{ id_empleado: 'E1', nombre_completo: 'Ficticio', codigo_dp: 'DP1', codigo_area: 'A', ...SENSIBLE }];
    return [];
  };
  const r = await pedir('GET', '/api/public/paquete/t/empleado/E1', null, false);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(Object.keys(r.body.empleado), publico.CAMPOS_FICHA);
  for (const campo of Object.keys(SENSIBLE)) assert.ok(!JSON.stringify(r.body).includes(`"${campo}"`), campo);
});

test('recortes de plan y de ficha de puesto', () => {
  assert.deepEqual(publico.plan({ folio_plan: 'P1', testigo1_nombre: 'x', acciones_mejora: 'y' }), { folio_plan: 'P1' });
  const dp = publico.dpPersonalizada({ empleado: { id_empleado: 'E1', ...SENSIBLE }, perfil_memoria: { configurado: true, actualizado_por: 'alguien' }, grupos_generales: [], fea_activas: [] });
  assert.ok(!/persona_id|fecha_ingreso|ubicacion|nomina|actualizado_por|rfc/.test(JSON.stringify(dp)));
});

test('código: sin objetos de error en la consola y sin DDL en el servicio', () => {
  const raiz = path.join(__dirname, '..', 'src');
  for (const f of fs.readdirSync(raiz, { recursive: true }).filter((n) => n.endsWith('.js'))) {
    const codigo = fs.readFileSync(path.join(raiz, f), 'utf8');
    if (f !== path.join('lib', 'registro.js')) {
      assert.ok(!/console\.(error|warn)\([^;\n]*,\s*(err|e|e2|authErr)\b/.test(codigo), `${f}: registra un objeto de error`);
    }
    assert.ok(!/\b(CREATE|ALTER|DROP|TRUNCATE)\s+(TABLE|SEQUENCE|INDEX|SCHEMA|VIEW|COLUMN)\b/i.test(codigo), `${f}: contiene DDL`);
  }
});
