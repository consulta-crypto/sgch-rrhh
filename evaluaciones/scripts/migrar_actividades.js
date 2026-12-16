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
      CREATE TABLE IF NOT EXISTS dp_actividades (
        id SERIAL PRIMARY KEY,
        codigo_dp VARCHAR(30) NOT NULL REFERENCES descripciones_puesto(codigo_dp) ON DELETE CASCADE,
        funcion_id INTEGER REFERENCES dp_funciones(id) ON DELETE CASCADE,
        codigo_actividad VARCHAR(40) NOT NULL UNIQUE,
        descripcion TEXT NOT NULL,
        estatus_aprobacion VARCHAR(20) NOT NULL DEFAULT 'APROBADA',
        activa BOOLEAN NOT NULL DEFAULT TRUE,
        creado_en TIMESTAMP NOT NULL DEFAULT NOW()
      )
    `);

    const funcs = await client.query(`
      SELECT id, codigo_dp, codigo_funcion, descripcion, estatus_aprobacion
      FROM dp_funciones
      ORDER BY codigo_dp, codigo_funcion, id
    `);

    const contadores = {};
    for (const f of funcs.rows) {
      const dpNum = String(f.codigo_dp).replace(/^DP/i, '');
      const matchFc = String(f.codigo_funcion || '').match(/FC(\d+)/i);
      const fcPart = matchFc ? 'FC' + matchFc[1].padStart(2, '0') : 'FC01';
      const claveGrupo = f.codigo_dp + '-' + fcPart;
      contadores[claveGrupo] = contadores[claveGrupo] || 0;

      const comps = await client.query(
        'SELECT descripcion FROM dp_competencias_asociadas WHERE funcion_id = $1 ORDER BY id',
        [f.id]
      );

      const items = comps.rows.length
        ? comps.rows.map((c) => c.descripcion)
        : [f.descripcion];

      for (const desc of items) {
        contadores[claveGrupo] += 1;
        const seq = String(contadores[claveGrupo]).padStart(2, '0');
        const codigoAct = 'DP-' + dpNum + '-' + fcPart + '-' + seq;
        await client.query(
          `INSERT INTO dp_actividades (codigo_dp, funcion_id, codigo_actividad, descripcion, estatus_aprobacion)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (codigo_actividad) DO NOTHING`,
          [f.codigo_dp, f.id, codigoAct, desc, f.estatus_aprobacion || 'APROBADA']
        );
      }
    }

    await client.query('COMMIT');
    const total = await client.query('SELECT COUNT(*) AS n FROM dp_actividades');
    console.log('Tabla dp_actividades lista. Actividades registradas:', total.rows[0].n);
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('Error:', e.message);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
})();
