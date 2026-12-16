const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const { Pool } = require('pg');

(async () => {
  const pool = new Pool({
    host: process.env.PGHOST,
    port: Number(process.env.PGPORT || 5432),
    database: process.env.PGDATABASE,
    user: process.env.PGUSER,
    password: process.env.PGPASSWORD,
  });

  const client = await pool.connect();
  try {
    await client.query('SET search_path TO evaluacion_desempeno, public');
    await client.query('BEGIN');

    await client.query(`
      CREATE TABLE IF NOT EXISTS empleados (
        id SERIAL PRIMARY KEY,
        id_empleado VARCHAR(30) NOT NULL UNIQUE,
        nombre VARCHAR(100) NOT NULL,
        apellido_paterno VARCHAR(100) NOT NULL,
        apellido_materno VARCHAR(100),
        turno VARCHAR(50),
        codigo_dp VARCHAR(30) REFERENCES descripciones_puesto(codigo_dp),
        fecha_ingreso DATE,
        activo BOOLEAN NOT NULL DEFAULT TRUE,
        actualizado_en TIMESTAMP NOT NULL DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS lotes_evaluacion (
        id SERIAL PRIMARY KEY,
        titulo VARCHAR(150) NOT NULL,
        turno VARCHAR(50),
        tipo_evaluacion VARCHAR(30) NOT NULL DEFAULT 'ANUAL',
        token VARCHAR(100) NOT NULL UNIQUE,
        estatus VARCHAR(20) NOT NULL DEFAULT 'ABIERTO',
        creado_en TIMESTAMP NOT NULL DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS evaluaciones_detalle (
        id SERIAL PRIMARY KEY,
        lote_id INTEGER REFERENCES lotes_evaluacion(id) ON DELETE CASCADE,
        id_empleado VARCHAR(30) NOT NULL REFERENCES empleados(id_empleado) ON DELETE CASCADE,
        codigo_dp VARCHAR(30) NOT NULL,
        codigo_actividad VARCHAR(40) NOT NULL,
        calificacion_habilidades VARCHAR(2),
        calificacion_conocimientos VARCHAR(2),
        calificacion_resultados VARCHAR(2),
        observaciones TEXT,
        actualizado_en TIMESTAMP NOT NULL DEFAULT NOW(),
        UNIQUE (lote_id, id_empleado, codigo_actividad)
      )
    `);

    await client.query(`
      INSERT INTO empleados (id_empleado, nombre, apellido_paterno, apellido_materno, turno, codigo_dp, fecha_ingreso, activo)
      VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE)
      ON CONFLICT (id_empleado) DO UPDATE SET
        nombre = EXCLUDED.nombre,
        apellido_paterno = EXCLUDED.apellido_paterno,
        apellido_materno = EXCLUDED.apellido_materno,
        turno = EXCLUDED.turno,
        codigo_dp = EXCLUDED.codigo_dp,
        fecha_ingreso = EXCLUDED.fecha_ingreso,
        activo = TRUE,
        actualizado_en = NOW()
    `, ['110529', 'DAVID', 'MEIZOSO', 'SALAS', 'MATUTINO', 'DP059', '2014-05-14']);

    await client.query(`
      INSERT INTO lotes_evaluacion (titulo, turno, tipo_evaluacion, token, estatus)
      VALUES ('Prueba Piloto DP059 - Matutino', 'MATUTINO', 'ANUAL', 'TOKEN-PRUEBA-110529', 'ABIERTO')
      ON CONFLICT (token) DO NOTHING
    `);

    await client.query('COMMIT');
    const dpCheck = await client.query('SELECT codigo_dp, titulo_puesto FROM descripciones_puesto WHERE codigo_dp = $1', ['DP059']);
    console.log('Empleado 110529 listo. Puesto DP059:', dpCheck.rows[0] || 'No encontrado en descripciones_puesto');
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('Error:', e.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
})();
