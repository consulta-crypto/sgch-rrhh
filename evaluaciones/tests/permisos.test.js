'use strict';
// Rutas contra una copia desechable de dev donde el rol de la app NO puede escribir en rrhh_maestro.
// Se lanza con scripts/probar-integracion.sh.
const test = require('node:test');
const assert = require('node:assert/strict');

const activa = process.env.EVAL_PERMISOS === '1' && /_prueba$/.test(process.env.PGDATABASE || '');

test('padrón en solo lectura', { skip: !activa && 'requiere scripts/probar-integracion.sh' }, async (t) => {
  const { app } = require('../src/index');
  const pool = require('../src/db');
  const { firmarToken } = require('../src/middleware/auth');
  const seg = require('../src/lib/seguridad');
  const registro = [];
  console.error = (...a) => registro.push(a.join(' '));
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  t.after(async () => { await new Promise((r) => server.close(r)); await pool.end(); });
  const base = `http://127.0.0.1:${server.address().port}`;
  const uno = async (sql, p) => (await pool.query(sql, p)).rows[0];

  const clave = 'Clave-De-Prueba-1';
  await pool.query("UPDATE usuarios SET password_hash = $1 WHERE rol = 'SUPER_ADMIN'", [await seg.hashear(clave)]);
  const admin = await uno("SELECT * FROM usuarios WHERE rol = 'SUPER_ADMIN' AND activo LIMIT 1");
  const sesion = { Authorization: `Bearer ${firmarToken(admin)}` };
  const pedir = async (metodo, ruta, body, headers = sesion) => {
    const r = await fetch(base + ruta, { method: metodo, headers: { 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  const conteo = async () => uno(`SELECT (SELECT count(*) FROM area_dp_actividades) AS area_act,
    (SELECT count(*) FROM dp_funciones) AS funciones,
    (SELECT string_agg(descripcion || estatus_aprobacion, '|' ORDER BY id) FROM dp_actividades) AS generales,
    (SELECT string_agg(descripcion || estatus_aprobacion, '|' ORDER BY id) FROM area_dp_actividades) AS especificas`);

  const gen = await uno("SELECT id FROM dp_actividades WHERE codigo_dp = 'DP-ENF-01' ORDER BY id LIMIT 1");
  const esp = await uno(`INSERT INTO area_dp_actividades (codigo_dp, codigo_area, codigo_funcion, codigo_actividad, descripcion, estatus_aprobacion, activa)
    VALUES ('DP-ENF-01', 'ENF-HOSP', 'FEA-ENF-HOSP', 'FEA-PRUEBA-1', 'Actividad de prueba', 'PENDIENTE', TRUE) RETURNING id`);
  const cc = await uno("SELECT id FROM control_cambios_dp ORDER BY id DESC LIMIT 1");
  const antes = await conteo();

  const lote = await uno("INSERT INTO lotes_evaluacion (titulo, periodo, estatus) VALUES ('Prueba', '2027', 'ABIERTO') RETURNING id");
  const paq = await uno("INSERT INTO paquetes_area_enlaces (lote_id, codigo_area, token) VALUES ($1, 'ENF-HOSP', 'token-permisos') RETURNING id", [lote.id]);
  const pub = '/api/public/paquete/token-permisos';

  const prohibidas = [
    ['importar CSV', 'POST', '/api/empleados/importar-csv', { csv: 'id_empleado,nombre,codigo_area,codigo_dp\nPRUEBA-9,ANA,ENF-HOSP,DP-ENF-01' }],
    ['editar trabajador', 'PATCH', '/api/empleados/EMP-1006', { turno: 'OTRO', admin_password: clave }],
    ['exclusión', 'PATCH', '/api/empleados/EMP-1006/exclusion', { excluir: true }],
    ['editar área', 'PATCH', '/api/areas/CIR-GEN', { titulo_area: 'Prueba', jefe_nombre: 'Prueba' }],
    ['crear puesto', 'POST', '/api/puestos', { codigo_dp: 'DP990', titulo_puesto: 'Puesto de prueba' }],
    ['función de puesto', 'POST', '/api/puestos/DP-ENF-01/funciones', { descripcion: 'Funcion de prueba', codigo_area: 'ENF-HOSP' }],
    ['redacción de actividad', 'PATCH', `/api/actividades/${esp.id}/descripcion`, { descripcion: 'Otra redaccion', alcance: 'AREA' }],
    ['estatus de actividad', 'PATCH', `/api/actividades/${esp.id}/estatus`, { estatus: 'APROBADA', alcance: 'AREA' }],
    ['solicitar control de cambios', 'POST', `/api/actividades/${gen.id}/control-cambios`, { descripcion_propuesta: 'Nueva', justificacion: 'Prueba' }],
    ['resolver control de cambios', 'PATCH', `/api/control-cambios/${cc.id}/resolver`, { decision: 'APROBADO' }],
    ['proponer actividad', 'POST', '/api/propuestas-area', { codigo_dp: 'DP-ENF-01', codigo_area: 'ENF-HOSP', descripcion: 'Actividad propuesta' }],
    ['proponer actividad (enlace)', 'POST', `${pub}/proponer-actividad`, { codigo_dp: 'DP-ENF-01', descripcion: 'Actividad propuesta' }],
    ['renombrar jefe', 'PATCH', `/api/paquetes/${paq.id}`, { jefe_asignado: 'Jefatura de prueba' }],
  ];
  for (const [nombre, metodo, ruta, body] of prohibidas) {
    await t.test(`403: ${nombre}`, async () => {
      const r = await pedir(metodo, ruta, body, ruta.startsWith('/api/public') ? {} : sesion);
      assert.equal(r.status, 403, `${JSON.stringify(r.body)}\n${registro.at(-1)}`);
      assert.equal(r.body.codigo, 'PADRON_SOLO_LECTURA');
    });
  }

  await t.test('los 403 no dejan cambios a medias en el módulo', async () => {
    assert.deepEqual(await conteo(), antes);
    assert.equal((await uno('SELECT jefe_asignado FROM paquetes_area_enlaces WHERE id = $1', [paq.id])).jefe_asignado, 'Jefatura de prueba');
  });

  await t.test('enlace público: evaluar sigue funcionando con la respuesta recortada', async () => {
    const lista = await pedir('GET', pub, null, {});
    assert.deepEqual(Object.keys(lista.body.empleados[0]).sort(), ['codigo_dp', 'folio', 'id_empleado', 'nombre_completo', 'titulo_puesto', 'turno']);
    const ficha = await pedir('GET', `${pub}/empleado/EMP-1006`, null, {});
    assert.equal(ficha.status, 200);
    assert.ok(ficha.body.empleado.nombre_completo && ficha.body.actividades.length);
    const evaluaciones = ficha.body.actividades.map((a) => ({ codigo_actividad: a.codigo_actividad, calificacion_habilidades: 'A', calificacion_conocimientos: 'A', calificacion_resultados: 'A' }));
    assert.equal((await pedir('POST', `${pub}/empleado/EMP-1006`, { evaluaciones, evaluador_nombre: 'Prueba' }, {})).status, 200);
    const despues = await pedir('GET', `${pub}/empleado/EMP-1006`, null, {});
    assert.ok(despues.body.folio_actual.folio);
    const dp = await pedir('GET', `${pub}/empleado/EMP-1006/dp-personalizada`, null, {});
    assert.equal(dp.status, 200);
    for (const r of [lista, ficha, despues, dp]) {
      assert.ok(!/"(persona_id|tipo_nomina|fecha_ingreso|ubicacion_expediente|estatus_laboral|motivo_exclusion|dp_titulo_original|apellido_paterno)"/.test(JSON.stringify(r.body)));
    }
  });

  await t.test('registro: sin filas, claves ni tokens', () => {
    assert.ok(registro.length);
    assert.ok(!/eyJ|Failing row|Key \(|detail|token-permisos|Clave-De-Prueba/.test(registro.join('\n')));
  });
});
