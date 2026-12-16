const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');

const pool = new Pool({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE,
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
});

async function crearAdmin() {
  const username = process.env.ADMIN_INIT_USER || 'admin';
  const passwordPlano = process.env.ADMIN_INIT_PASSWORD;
  if (!passwordPlano || passwordPlano.trim() === '') {
    console.error('Falta la variable de entorno ADMIN_INIT_PASSWORD. Ejecuta, por ejemplo: ADMIN_INIT_PASSWORD="..." node scripts/crear_admin.js');
    process.exitCode = 1;
    await pool.end();
    return;
  }
  const nombreCompleto = process.env.ADMIN_INIT_NAME || 'Administrador SGC';

  const hash = await bcrypt.hash(passwordPlano, 10);

  try {
    await pool.query('SET search_path TO evaluacion_desempeno, public');
    const res = await pool.query(
      `INSERT INTO usuarios (username, password_hash, nombre_completo, rol)
       VALUES ($1, $2, $3, 'SUPER_ADMIN')
       ON CONFLICT (username) DO UPDATE SET
         password_hash = EXCLUDED.password_hash,
         rol = 'SUPER_ADMIN',
         activo = TRUE
       RETURNING id, username, rol`,
      [username, hash, nombreCompleto]
    );
    console.log('Usuario SUPER_ADMIN listo:', res.rows[0]);
  } catch (err) {
    console.error('Error creando SUPER_ADMIN:', err.message);
  } finally {
    await pool.end();
  }
}

crearAdmin();
