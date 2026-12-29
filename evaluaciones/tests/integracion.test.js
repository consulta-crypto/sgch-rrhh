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

  await t.test('esquema: tras migrar no falta ninguna tabla ni columna', async () => {
    assert.deepEqual(await faltantesDeEsquema(pool), []);
  });

  await t.test('1: el enlace de un área no entrega fichas de otra', async () => {
    const lote = await uno("INSERT INTO lotes_evaluacion (titulo, periodo, estatus) VALUES ('Prueba', '2027', 'ABIERTO') RETURNING id");
    const token = 'token-de-prueba-integracion';
    await pool.query('INSERT INTO paquetes_area_enlaces (lote_id, codigo_area, token) VALUES ($1, $2, $3)', [lote.id, 'CIR-GEN', token]);
    const dp = (id) => pedir('GET', `/api/public/paquete/${token}/empleado/${id}/dp-personalizada`, null, {});
    assert.equal((await dp('EMP-1001')).status, 200);
    assert.equal((await dp('EMP-1006')).status, 404);
  });

  await t.test('cortes: la migración conserva las relaciones de los cortes previos', async () => {
    const previo = await uno("SELECT id FROM lotes_evaluacion WHERE token = 'LOTE-2026-S1'");
    const { status, body } = await pedir('GET', `/api/cortes/${previo.id}/paquetes`);
    assert.equal(status, 200);
    assert.equal(body.paquetes.length, 4);
    for (const tabla of ['evaluaciones_folios', 'evaluaciones_detalle']) {
      const h = await uno(`SELECT count(*)::int AS total, count(l.id)::int AS con_corte FROM ${tabla} x LEFT JOIN lotes_evaluacion l ON l.id::text = x.lote_id`);
      assert.ok(h.total > 0);
      assert.equal(h.con_corte, h.total, tabla);
    }
  });

  await t.test('cortes: crear, listar, consultar paquetes y abrir planes de mejoramiento', async () => {
    const creado = await pedir('POST', '/api/cortes', { titulo: 'Corte uuid', periodo: '2027' });
    assert.equal(creado.status, 200, JSON.stringify(creado.body));
    assert.ok(creado.body.paquetes_generados > 0);
    const id = creado.body.corte.id;
    assert.match(id, /^[0-9a-f-]{36}$/);
    assert.equal((await pedir('GET', '/api/cortes')).body[0].id, id);
    assert.equal((await pedir('GET', '/api/lotes')).body[0].id, id);
    assert.equal((await pedir('GET', '/api/empleados/EMP-1006/evaluacion')).body.lote.id, id, 'debe usar el corte más reciente');

    const det = await pedir('GET', `/api/cortes/${id}/paquetes`);
    assert.equal(det.status, 200);
    assert.equal(det.body.paquetes.length, creado.body.paquetes_generados);
    assert.equal((await pedir('GET', '/api/cortes/1/paquetes')).status, 400);
    assert.equal((await pedir('GET', '/api/cortes/ffffffff-ffff-4fff-8fff-ffffffffffff/paquetes')).status, 404);

    const plan = { id_empleado: 'EMP-1006', calificacion_letra: 'D', acciones_mejora: 'Capacitación de prueba' };
    assert.equal((await pedir('POST', '/api/planes-mejoramiento', { ...plan, lote_id: '7' })).status, 400);
    const interno = await pedir('POST', '/api/planes-mejoramiento', { ...plan, lote_id: id });
    assert.ok(interno.status < 300, JSON.stringify(interno.body));
    const { token } = det.body.paquetes.find((p) => p.codigo_area === 'ENF-HOSP');
    const publico = await pedir('POST', `/api/public/paquete/${token}/plan-mejoramiento`, plan, {});
    assert.ok(publico.status < 300, JSON.stringify(publico.body));
    const n = await uno("SELECT count(*)::int AS n FROM planes_mejoramiento WHERE lote_id = $1 AND id_empleado = 'EMP-1006'", [id]);
    assert.equal(n.n, 2);
  });

  await t.test('evaluación inicial: guarda la captura y la negativa de firma con dos testigos', async () => {
    const guardar = (extra) => pedir('POST', '/api/evaluaciones-iniciales', {
      id_empleado: 'EMP-1007', instructor_nombre: 'Instructora Ficticia', fecha_evaluacion: '2027-01-20',
      dom1_funciones_ok: true, dom1_evidencia: 'Evidencia 1', dom2_normativa_ok: true, dom2_metodo: 'campo',
      dom2_evidencia: 'Evidencia 2', dom3_seguridad_epp_ok: true, dom3_evidencia: 'Evidencia 3', observaciones: 'Sin novedad', ...extra,
    });
    const leer = (id) => uno('SELECT *, fecha_retroalimentacion::text AS retro FROM evaluaciones_iniciales WHERE id = $1', [id]);

    const normal = await guardar();
    assert.equal(normal.status, 200, JSON.stringify(normal.body));
    const n = await leer(normal.body.evaluacion.id);
    assert.match(n.folio_inicial, /^EIC-\d{4}-EMP-1007-\d+$/);
    assert.equal(n.creado_por, admin.username);
    assert.equal(n.dictamen, 'COMPETENTE');
    assert.deepEqual([n.dom1_evidencia, n.dom2_metodo, n.dom2_evidencia, n.dom3_evidencia, n.observaciones],
      ['Evidencia 1', 'CAMPO', 'Evidencia 2', 'Evidencia 3', 'Sin novedad']);
    assert.deepEqual([n.negativa_firma, n.testigo1_nombre, n.testigo2_nombre], [false, null, null]);

    const total = async () => (await uno('SELECT count(*)::int AS n FROM evaluaciones_iniciales')).n;
    const antes = await total();
    for (const testigos of [{}, { testigo1_nombre: 'Testigo Uno' }, { testigo1_nombre: 'Testigo Uno', testigo2_nombre: '  ' }]) {
      assert.equal((await guardar({ negativa_firma: true, ...testigos })).status, 400);
    }
    assert.equal(await total(), antes, 'una negativa incompleta no debe guardarse');

    const negativa = await guardar({
      negativa_firma: true, testigo1_nombre: ' Testigo Uno ', testigo2_nombre: 'Testigo Dos', fecha_retroalimentacion: '2027-01-21', dom3_seguridad_epp_ok: false,
    });
    assert.equal(negativa.status, 200, JSON.stringify(negativa.body));
    const f = await leer(negativa.body.evaluacion.id);
    assert.deepEqual([f.negativa_firma, f.testigo1_nombre, f.testigo2_nombre, f.retro, f.dictamen, f.resolucion],
      [true, 'Testigo Uno', 'Testigo Dos', '2027-01-21', 'NO_COMPETENTE', 'REFORZAMIENTO']);
    const lista = (await pedir('GET', '/api/evaluaciones-iniciales')).body.evaluaciones.map((e) => e.id);
    assert.ok(lista.includes(n.id) && lista.includes(f.id));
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
    for (const malo of ['1', `0${ficha.lote.id}`, 'x']) assert.equal((await guardar({ lote_id: malo })).status, 400);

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
