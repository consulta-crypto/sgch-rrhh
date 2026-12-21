'use strict';
// Uso (operador): node scripts/reset-2fa.js <usuario> --confirmar
//   Desactiva el 2FA de un SUPER_ADMIN que perdió su dispositivo y sus códigos de recuperación.
//   En su próximo inicio de sesión deberá dar de alta el 2FA de nuevo (QR y nuevos códigos).
//   No cambia la contraseña. Ejecutar solo tras verificar la identidad de la persona.

async function reiniciar2fa(pool, usuario) {
  if (!usuario || typeof usuario !== 'string') throw new Error('Falta el usuario.');
  const r = await pool.query(
    `UPDATE usuarios SET totp_activo = FALSE, totp_secreto_cifrado = NULL, totp_ultimo_paso = NULL,
            totp_confirmado_en = NULL, totp_codigos_recuperacion = NULL
      WHERE username = $1 AND rol = 'SUPER_ADMIN' RETURNING id, username`,
    [usuario]
  );
  if (!r.rowCount) throw new Error(`No existe un SUPER_ADMIN con el usuario "${usuario}".`);
  return r.rows[0];
}

async function main() {
  const [usuario, bandera] = process.argv.slice(2);
  if (!usuario || bandera !== '--confirmar') {
    console.error('Uso: node scripts/reset-2fa.js <usuario> --confirmar');
    process.exit(2);
  }
  const pool = require('../src/db');
  try {
    const u = await reiniciar2fa(pool, usuario);
    console.log(`[seguridad] ${JSON.stringify({ ts: new Date().toISOString(), evento: '2fa_reiniciado_por_operador', usuario: u.username })}`);
    console.log(`2FA reiniciado para "${u.username}". Deberá configurarlo de nuevo en su próximo inicio de sesión.`);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
}

if (require.main === module) main();
module.exports = { reiniciar2fa };
