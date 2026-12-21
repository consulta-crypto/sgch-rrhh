'use strict';
// Uso (operador): node scripts/asignar-email.js <usuario> <correo>
//   Asigna o cambia el correo de una cuenta para que pueda iniciar sesión con él. No toca contraseñas ni 2FA.
//   Para quitar el correo: node scripts/asignar-email.js <usuario> --quitar
const seg = require('../src/lib/seguridad');

async function asignarEmail(pool, usuario, correo) {
  if (!usuario || typeof usuario !== 'string') throw new Error('Falta el usuario.');
  const quitar = correo === '--quitar';
  if (!quitar && !seg.validarEmail(correo)) throw new Error('Correo electrónico no válido.');
  const email = quitar ? null : correo.trim();
  try {
    const r = await pool.query('UPDATE usuarios SET email = $1 WHERE username = $2 RETURNING id, username, rol', [email, usuario]);
    if (!r.rowCount) throw new Error(`No existe el usuario "${usuario}".`);
    return r.rows[0];
  } catch (err) {
    if (err && err.code === '23505') throw new Error('Ese correo ya está asignado a otra cuenta.');
    throw err;
  }
}

async function main() {
  const [usuario, correo] = process.argv.slice(2);
  if (!usuario || !correo) {
    console.error('Uso: node scripts/asignar-email.js <usuario> <correo|--quitar>');
    process.exit(2);
  }
  const pool = require('../src/db');
  try {
    const u = await asignarEmail(pool, usuario, correo);
    console.log(`Correo ${correo === '--quitar' ? 'eliminado' : 'asignado'} para "${u.username}" (${u.rol}).`);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
}

if (require.main === module) main();
module.exports = { asignarEmail };
