const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });
// 'xlsx' ya NO es dependencia del proyecto (0.18.5 tiene vulnerabilidades sin corrección en npm). Para ejecutar este
// script de uso puntual, instalar una versión corregida de SheetJS (>= 0.20, desde cdn.sheetjs.com) sin guardarla:
//   npm install --no-save https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz
const XLSX = require('xlsx');
const { Pool } = require('pg');

const ARCHIVO_LISTADO = path.join(__dirname, '../datos/LISTADO DE DESCRIPCIONES DE PUESTO (23-01-23).xlsx');
const ARCHIVO_DETALLE = path.join(__dirname, '../datos/DP001-DP098 (08-02-23).xlsx');

const pool = new Pool({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT || 5432),
  database: process.env.PGDATABASE,
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
});

function clean(val) {
  if (val === undefined || val === null) return '';
  return String(val).trim();
}

function parsearHojaDP(sheetName, worksheet) {
  const rows = XLSX.utils.sheet_to_json(worksheet, { header: 1, defval: '' });

  let codigo = '';
  let titulo = '';
  let version = 'V0';
  let perfil = '';
  let proposito = '';
  const funciones = [];
  const conocimientos = [];

  let mode = null;
  let currentFC = null;

  for (const row of rows) {
    const c0 = clean(row[0]);
    const c1 = clean(row[1]);
    const c0Lower = c0.toLowerCase();

    if (c0Lower.startsWith('código del puesto') || c0Lower.startsWith('codigo del puesto')) {
      codigo = c1 || sheetName;
      for (let i = 2; i < row.length; i++) {
        const v = clean(row[i]).toLowerCase();
        if (v.startsWith('título') || v.startsWith('titulo')) {
          for (let j = i + 1; j < row.length; j++) {
            if (clean(row[j])) {
              titulo = clean(row[j]);
              break;
            }
          }
          break;
        }
      }
      continue;
    }

    if (c0Lower.startsWith('versión') || c0Lower.startsWith('version')) {
      version = c1 || 'V0';
      for (let i = 2; i < row.length; i++) {
        if (clean(row[i]).toLowerCase().includes('perfil')) {
          for (let j = i + 1; j < row.length; j++) {
            if (clean(row[j])) {
              perfil = clean(row[j]);
              break;
            }
          }
          break;
        }
      }
      continue;
    }

    if (c0Lower.includes('principal propósito') || c0Lower.includes('principal proposito')) {
      for (let i = 1; i < row.length; i++) {
        if (clean(row[i])) {
          proposito = clean(row[i]);
          break;
        }
      }
      continue;
    }

    if (c0Lower === 'función clave' || c0Lower === 'funcion clave') {
      mode = 'EXPECT_FC';
      continue;
    }
    if (c0Lower.includes('competencias asociadas')) {
      mode = 'COMPETENCIAS';
      continue;
    }
    if (
      c0Lower.includes('actitudes/ hábitos/ valores') ||
      c0Lower.includes('actitudes/habitos/valores') ||
      c0Lower === 'a/h/v'
    ) {
      mode = 'AHV';
      continue;
    }
    if (c0Lower.includes('conocimientos requeridos')) {
      mode = 'CONOC_HEADER';
      continue;
    }
    if (mode === 'CONOC_HEADER' && c0Lower.includes('conocimientos generales')) {
      mode = 'CONOC';
      continue;
    }

    if (mode === 'EXPECT_FC' && c0) {
      currentFC = { descripcion: c0, competencias: [] };
      funciones.push(currentFC);
      mode = null;
    } else if (mode === 'COMPETENCIAS' && c0 && currentFC) {
      currentFC.competencias.push(c0);
    } else if (mode === 'CONOC') {
      const c2 = clean(row[2]);
      if (c0 || c2) {
        let especifico = '';
        let nivel = '';
        for (let i = 1; i < row.length; i++) {
          const val = clean(row[i]);
          if (val) {
            if (i === row.length - 1 || val.length <= 5) {
              nivel = val;
            } else if (!especifico) {
              especifico = val;
            }
          }
        }
        conocimientos.push({ general: c0, especifico, nivel });
      }
    }
  }

  return { codigo, titulo, version, perfil, proposito, funciones, conocimientos };
}

async function ejecutarImportacion() {
  const client = await pool.connect();
  let totalDPs = 0;
  let totalFC = 0;
  let totalComp = 0;
  let totalConoc = 0;

  try {
    await client.query('BEGIN');
    await client.query('SET search_path TO evaluacion_desempeno, public');

    const wbListado = XLSX.readFile(ARCHIVO_LISTADO);
    const sheetListado = wbListado.Sheets[wbListado.SheetNames[0]];
    const rowsListado = XLSX.utils.sheet_to_json(sheetListado, { header: 1, defval: '' });

    for (let i = 1; i < rowsListado.length; i++) {
      const codigo = clean(rowsListado[i][0]);
      const titulo = clean(rowsListado[i][1]);
      if (!codigo || !titulo) continue;

      await client.query(
        `INSERT INTO descripciones_puesto (codigo_dp, titulo_puesto)
         VALUES ($1, $2)
         ON CONFLICT (codigo_dp) DO UPDATE SET titulo_puesto = EXCLUDED.titulo_puesto`,
        [codigo, titulo]
      );
    }

    const wbDetalle = XLSX.readFile(ARCHIVO_DETALLE);

    for (const sheetName of wbDetalle.SheetNames) {
      const dp = parsearHojaDP(sheetName, wbDetalle.Sheets[sheetName]);
      if (!dp.codigo) continue;

      await client.query(
        `INSERT INTO descripciones_puesto (
           codigo_dp, titulo_puesto, version_dp, perfiles_asignados, proposito_principal
         )
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (codigo_dp) DO UPDATE SET
           titulo_puesto = EXCLUDED.titulo_puesto,
           version_dp = EXCLUDED.version_dp,
           perfiles_asignados = EXCLUDED.perfiles_asignados,
           proposito_principal = EXCLUDED.proposito_principal`,
        [dp.codigo, dp.titulo, dp.version, dp.perfil, dp.proposito]
      );
      totalDPs++;

      for (let idx = 0; idx < dp.funciones.length; idx++) {
        const fc = dp.funciones[idx];
        const codigoFuncion = `${dp.codigo}-FC${String(idx + 1).padStart(2, '0')}`;

        const resFunc = await client.query(
          `INSERT INTO dp_funciones (
             codigo_funcion, codigo_dp, codigo_area, descripcion, estatus_aprobacion
           )
           VALUES ($1, $2, NULL, $3, 'APROBADA')
           ON CONFLICT (codigo_funcion) DO UPDATE SET
             descripcion = EXCLUDED.descripcion
           RETURNING id`,
          [codigoFuncion, dp.codigo, fc.descripcion]
        );

        const funcionId = resFunc.rows[0].id;
        totalFC++;

        await client.query(
          'DELETE FROM dp_competencias_asociadas WHERE funcion_id = $1',
          [funcionId]
        );

        for (const comp of fc.competencias) {
          await client.query(
            `INSERT INTO dp_competencias_asociadas (funcion_id, descripcion)
             VALUES ($1, $2)`,
            [funcionId, comp]
          );
          totalComp++;
        }
      }

      await client.query('DELETE FROM dp_conocimientos WHERE codigo_dp = $1', [dp.codigo]);
      for (const c of dp.conocimientos) {
        await client.query(
          `INSERT INTO dp_conocimientos (codigo_dp, conocimiento_general, conocimiento_especifico, nivel)
           VALUES ($1, $2, $3, $4)`,
          [dp.codigo, c.general, c.especifico, c.nivel]
        );
        totalConoc++;
      }
    }

    await client.query('COMMIT');
    console.log('Importación completada con éxito:');
    console.log(`- DPs procesados con detalle: ${totalDPs}`);
    console.log(`- Funciones clave cargadas:   ${totalFC}`);
    console.log(`- Competencias asociadas:     ${totalComp}`);
    console.log(`- Conocimientos cargados:     ${totalConoc}`);
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('Error durante la importación (se hizo ROLLBACK):', err);
  } finally {
    client.release();
    await pool.end();
  }
}

ejecutarImportacion();
