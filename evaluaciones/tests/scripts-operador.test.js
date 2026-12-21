'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { asignarEmail } = require('../scripts/asignar-email');
const { reiniciar2fa } = require('../scripts/reset-2fa');

const poolCon = (rows, err) => ({ calls: [], async query(sql, p) { this.calls.push([sql, p]); if (err) throw err; return { rowCount: rows.length, rows }; } });

test('asignarEmail: valida formato, usa parámetros y soporta --quitar', async () => {
  for (const mal of ['x', 'a@b', 'a b@c.mx', undefined]) await assert.rejects(() => asignarEmail(poolCon([]), 'admin', mal), /no válido/);
  const pool = poolCon([{ id: 1, username: 'admin', rol: 'SUPER_ADMIN' }]);
  assert.equal((await asignarEmail(pool, 'admin', ' admin@hospital.mx ')).username, 'admin');
  assert.deepEqual(pool.calls[0][1], ['admin@hospital.mx', 'admin']);
  await asignarEmail(pool, 'admin', '--quitar');
  assert.deepEqual(pool.calls[1][1], [null, 'admin']);
});

test('asignarEmail: usuario inexistente y correo duplicado dan mensajes claros', async () => {
  await assert.rejects(() => asignarEmail(poolCon([]), 'nadie', 'a@b.mx'), /No existe el usuario/);
  const dup = Object.assign(new Error('x'), { code: '23505' });
  await assert.rejects(() => asignarEmail(poolCon([], dup), 'admin', 'a@b.mx'), /ya está asignado/);
});

test('reiniciar2fa: limpia todo el estado TOTP solo de SUPER_ADMIN', async () => {
  const pool = poolCon([{ id: 1, username: 'admin' }]);
  assert.equal((await reiniciar2fa(pool, 'admin')).username, 'admin');
  const [sql, params] = pool.calls[0];
  assert.match(sql, /totp_activo = FALSE/);
  assert.match(sql, /totp_secreto_cifrado = NULL/);
  assert.match(sql, /totp_codigos_recuperacion = NULL/);
  assert.match(sql, /rol = 'SUPER_ADMIN'/);
  assert.deepEqual(params, ['admin']);
  await assert.rejects(() => reiniciar2fa(poolCon([]), 'jefe'), /No existe un SUPER_ADMIN/);
});
