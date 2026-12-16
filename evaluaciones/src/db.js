const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
const { Pool } = require('pg');

const pool = new Pool({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE,
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  options: '-c search_path=evaluacion_desempeno,rrhh_maestro,public',
});

// search_path configurado en options y a nivel de rol en PostgreSQL

module.exports = pool;
