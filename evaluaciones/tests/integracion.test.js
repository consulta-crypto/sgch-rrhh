'use strict';
// Integración contra una copia desechable de la BD de dev. Se lanza con scripts/probar-integracion.sh.
const test = require('node:test');
const assert = require('node:assert/strict');

const activa = process.env.EVAL_INTEGRACION === '1' && /_prueba$/.test(process.env.PGDATABASE || '');

test('integración de los bloqueantes', { skip: !activa && 'requiere scripts/probar-integracion.sh' }, async (t) => {
  const { app } = require('../src/index');
  const pool = require('../src/db');
  const { firmarToken } = require('../src/middleware/auth');
  const { faltantesDeEsquema } = require('../src/lib/esquema');
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  t.after(async () => { await new Promise((r) => server.close(r)); await pool.end(); });
  const base = `http://127.0.0.1:${server.address().port}`;

  const admin = (await pool.query("SELECT * FROM usuarios WHERE rol = 'SUPER_ADMIN' AND activo LIMIT 1")).rows[0];
  const auth = { Authorization: `Bearer ${firmarToken(admin)}` };
  const pedir = async (metodo, ruta, body, headers = auth) => {
    const r = await fetch(`${base}${ruta}`, {
      method: metodo,
      headers: { 'Content-Type': 'application/json', ...headers },
      body: body && JSON.stringify(body),
    });
    return { status: r.status, body: await r.json() };
  };
  const uno = async (sql, p) => (await pool.query(sql, p)).rows[0];

  await t.test('esquema: tras migrar no faltan columnas de exclusión, áreas ni cortes', async () => {
    const faltan = await faltantesDeEsquema(pool);
    assert.deepEqual(faltan.filter((f) => /^(empleados|areas|lotes_evaluacion)/.test(f)), []);
  });

  await t.test('1: el enlace de un área no entrega fichas de otra', async () => {
    const lote = await uno("INSERT INTO lotes_evaluacion (titulo, periodo, estatus) VALUES ('Prueba', '2027', 'ABIERTO') RETURNING id");
    const token = 'token-de-prueba-integracion';
    await pool.query('INSERT INTO paquetes_area_enlaces (lote_id, codigo_area, token) VALUES ($1, $2, $3)', [lote.id, 'CIR-GEN', token]);
    const dp = (id) => pedir('GET', `/api/public/paquete/${token}/empleado/${id}/dp-personalizada`, null, {});
    assert.equal((await dp('EMP-1001')).status, 200);
    assert.equal((await dp('EMP-1006')).status, 404);
  });

  const CAB = 'id_empleado,nombre,apellido_paterno,apellido_materno,codigo_area,codigo_dp,turno,tipo_nomina,fecha_ingreso';
  const importar = async (filas, dry_run = false) => {
    const r = await pedir('POST', '/api/empleados/importar-csv', { csv: [CAB, ...filas].join('\n'), dry_run });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    return r.body.resultados;
  };
  const NUEVO = 'PRUEBA-1,ANA,FICTICIA,DEMO,ENF-HOSP,DP-ENF-01,MATUTINO,BASE,15/01/2027';

  await t.test('4: valida sin guardar y luego importa con persona y matrícula', async () => {
    assert.equal((await importar([NUEVO], true))[0].estatus, 'VALIDO');
    assert.equal(await uno("SELECT 1 FROM empleados WHERE id_empleado = 'PRUEBA-1'"), undefined);
    assert.equal((await importar([NUEVO]))[0].estatus, 'IMPORTADO');
    const e = await uno("SELECT persona_id, tipo_nomina, turno FROM empleados WHERE id_empleado = 'PRUEBA-1'");
    assert.ok(e.persona_id);
    assert.equal(e.tipo_nomina, 'BASE');
    assert.equal(e.turno, 'MATUTINO');
    assert.ok(await uno("SELECT 1 FROM empleados_matriculas WHERE id_empleado = 'PRUEBA-1' AND vigente"));
  });

  await t.test('4: reimportar sin puesto ni área no los borra', async () => {
    await importar(['PRUEBA-1,ANA,FICTICIA,DEMO,,,,,']);
    const e = await uno("SELECT codigo_dp, codigo_area FROM empleados WHERE id_empleado = 'PRUEBA-1'");
    assert.deepEqual(e, { codigo_dp: 'DP-ENF-01', codigo_area: 'ENF-HOSP' });
  });

  await t.test('4: fecha inválida e id repetido son errores de fila, no 500', async () => {
    const r = await importar(['PRUEBA-2,LUIS,FICTICIO,DEMO,ENF-HOSP,DP-ENF-01,,BASE,31/02/2027', NUEVO, NUEVO], true);
    assert.deepEqual(r.map((f) => f.estatus), ['ERROR', 'VALIDO', 'ERROR']);
  });

  await t.test('4: temporal → BASE migra la matrícula y la anterior no se reactiva', async () => {
    const prev = await uno("SELECT * FROM empleados WHERE id_empleado = 'EMP-1008'");
    assert.equal(prev.tipo_nomina, 'EVENTUAL');
    const fila = (id) => `${id},${prev.nombre},${prev.apellido_paterno},${prev.apellido_materno},ENF-HOSP,DP-ENF-01,,BASE,01/03/2027`;
    assert.match((await importar([fila('PRUEBA-BASE')], true))[0].observacion, /TRANSICIÓN: EMP-1008 -> PRUEBA-BASE/);
    await importar([fila('PRUEBA-BASE')]);
    assert.equal(await uno("SELECT 1 FROM empleados WHERE id_empleado = 'EMP-1008'"), undefined);
    const nuevo = await uno("SELECT persona_id FROM empleados WHERE id_empleado = 'PRUEBA-BASE'");
    assert.equal(nuevo.persona_id, prev.persona_id);
    assert.equal((await uno("SELECT vigente FROM empleados_matriculas WHERE id_empleado = 'EMP-1008'")).vigente, false);
    assert.equal((await importar([fila('EMP-1008')]))[0].estatus, 'OMITIDO');
    assert.equal(await uno("SELECT 1 FROM empleados WHERE id_empleado = 'EMP-1008'"), undefined);
  });

  await t.test('6: valida la captura y la constancia de firma bloquea el folio', async () => {
    const ficha = (await pedir('GET', '/api/empleados/EMP-1006/evaluacion')).body;
    assert.ok(ficha.actividades.length, 'el puesto de prueba no tiene actividades');
    const nota = (a, n) => ({ codigo_actividad: a.codigo_actividad, calificacion_habilidades: n, calificacion_conocimientos: n, calificacion_resultados: n });
    const items = ficha.actividades.map((a) => nota(a, 'A'));
    const perfil = ficha.actividades.map((a) => ({ codigo_actividad: a.codigo_actividad, incluida: true }));
    const guardar = (extra) => pedir('POST', '/api/evaluaciones', {
      id_empleado: 'EMP-1006', lote_id: ficha.lote.id, items, perfil_actividades: perfil, ...extra,
    });
    assert.equal((await guardar({ items: [nota(ficha.actividades[0], 'Z')] })).status, 400);
    assert.equal((await guardar({ items: [{ ...items[0], codigo_actividad: 'AJENA' }] })).status, 400);
    assert.equal((await guardar({ items: [...items, items[0]] })).status, 400);
    assert.equal((await guardar({ lote_id: `0${ficha.lote.id}` })).status, 400);

    const firma = { negativa_firma: true, testigo1_nombre: 'Testigo Uno', testigo2_nombre: 'Testigo Dos' };
    assert.equal((await guardar(firma)).status, 200);
    assert.equal((await guardar({ items: ficha.actividades.map((a) => nota(a, 'D')) })).status, 409);
    const det = await pool.query('SELECT DISTINCT calificacion_resultados AS n FROM evaluaciones_detalle WHERE lote_id = $1 AND id_empleado = $2', [ficha.lote.id, 'EMP-1006']);
    assert.deepEqual(det.rows, [{ n: 'A' }]);

    // Sin lote (simulación) el bloqueo también aplica.
    assert.equal((await guardar({ lote_id: null, ...firma })).status, 200);
    assert.equal((await guardar({ lote_id: null })).status, 409);
  });
});
