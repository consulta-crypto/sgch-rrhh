'use strict';
// Reglas puras y comprobaciones estáticas de los arreglos (sin BD).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { fechaIso, fechaValida, clasificarFila } = require('../src/lib/matriculas');
const { validarCalificaciones } = require('../src/lib/evaluacion');
const { faltantesDeEsquema } = require('../src/lib/esquema');

const leer = (r) => fs.readFileSync(path.join(__dirname, '..', r), 'utf8');

test('arranque: la verificación de esquema solo lee y el servicio no contiene DDL', async () => {
  const consultas = [];
  await faltantesDeEsquema({ query: async (sql) => { consultas.push(sql.trim()); return { rows: [] }; } });
  assert.ok(consultas.length && consultas.every((s) => /^SELECT\b/i.test(s)));
  assert.ok(!/\b(CREATE|ALTER|DROP)\s+(TABLE|SEQUENCE|INDEX)\b/i.test(leer('src/index.js')));
});

test('HTML: existen las funciones de carga, ejemplo y paginación', () => {
  const html = leer('public/index.html');
  for (const f of ['leerArchivoCsv', 'cargarPlantillaCsv', 'pagDir']) {
    assert.match(html, new RegExp(`window\\.${f} = `), f);
  }
});

test('fechas: valida calendario y no desplaza las de PostgreSQL', () => {
  assert.ok(fechaValida('2027-02-28'));
  assert.ok(!fechaValida('2027-02-30'));
  assert.ok(!fechaValida('ayer'));
  assert.equal(fechaIso(new Date(2027, 0, 5)), '2027-01-05');
});

test('matrículas: solo fusiona temporal → BASE con un único candidato', () => {
  const temporal = { id_empleado: 'T-1', tipo_nomina: 'EVENTUAL' };
  const base = (extra = {}) => ({
    idEmp: 'B-1', tipoNomina: 'BASE', nombreNorm: 'ana', empPorId: new Map(), matPorId: new Map(),
    empPorNom: new Map([['ana', [temporal]]]), idsEnCsv: new Set(['B-1']), ...extra,
  });
  assert.equal(clasificarFila(base()).tipo, 'TRANSICION');
  assert.equal(clasificarFila(base({ tipoNomina: 'EVENTUAL' })).tipo, 'NUEVO');
  assert.equal(clasificarFila(base({ idsEnCsv: new Set(['B-1', 'T-1']) })).tipo, 'NUEVO');
  assert.equal(clasificarFila(base({ empPorNom: new Map([['ana', [temporal, { ...temporal, id_empleado: 'T-2' }]]]) })).tipo, 'AMBIGUA');
  assert.equal(clasificarFila(base({ empPorNom: new Map([['ana', [{ ...temporal, tipo_nomina: 'BASE' }]]]) })).tipo, 'NUEVO');
  assert.equal(clasificarFila(base({ matPorId: new Map([['B-1', { vigente: false }]]) })).tipo, 'HISTORICA');
});

test('calificaciones: rechaza ajenas, duplicadas, inválidas y omisiones', () => {
  const ctx = { permitidas: new Set(['a', 'b', 'c']), requeridas: new Set(['a', 'b']), excluidas: new Set() };
  const it = (c, n = 'A') => ({ codigo_actividad: c, calificacion_habilidades: n, calificacion_conocimientos: n, calificacion_resultados: n });
  assert.equal(validarCalificaciones([it('a'), it('b')], ctx).limpias.length, 2);
  for (const malo of [[it('a'), it('x')], [it('a'), it('a'), it('b')], [it('a', 'Z'), it('b')], [it('a', ''), it('b')], [it('a')]]) {
    assert.ok(validarCalificaciones(malo, ctx).error);
  }
});
