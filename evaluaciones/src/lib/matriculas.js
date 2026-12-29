'use strict';
// Clasificación de cada fila de la importación CSV frente al padrón existente.

const TIPOS_TEMPORALES = new Set(['CONTRATO', 'EVENTUAL']);

/** Fecha de PostgreSQL (Date en hora local) o texto → 'AAAA-MM-DD' o null. */
function fechaIso(v) {
  if (!v) return null;
  if (v instanceof Date) {
    const p = (n) => String(n).padStart(2, '0');
    return `${v.getFullYear()}-${p(v.getMonth() + 1)}-${p(v.getDate())}`;
  }
  return String(v).slice(0, 10);
}

function fechaValida(txt) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(txt)) return false;
  const d = new Date(`${txt}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === txt;
}

/**
 * NUEVO | EXISTENTE | HISTORICA (matrícula ya sustituida: no se reactiva) |
 * TRANSICION (misma persona, temporal → BASE) | AMBIGUA (varios candidatos: se resuelve a mano).
 * La fusión automática exige nombre idéntico, un único candidato temporal y que la fila sea BASE.
 */
function clasificarFila({ idEmp, tipoNomina, nombreNorm, empPorId, matPorId, empPorNom, idsEnCsv }) {
  if (empPorId.has(idEmp)) return { tipo: 'EXISTENTE' };
  const mat = matPorId.get(idEmp);
  if (mat && mat.vigente === false) return { tipo: 'HISTORICA' };
  if (String(tipoNomina || '').toUpperCase() !== 'BASE') return { tipo: 'NUEVO' };
  const candidatos = (empPorNom.get(nombreNorm) || []).filter((e) =>
    TIPOS_TEMPORALES.has(String(e.tipo_nomina || '').trim().toUpperCase())
    && !idsEnCsv.has(String(e.id_empleado).trim()));
  if (!candidatos.length) return { tipo: 'NUEVO' };
  if (candidatos.length > 1) return { tipo: 'AMBIGUA', candidatos };
  return { tipo: 'TRANSICION', previo: candidatos[0] };
}

module.exports = { TIPOS_TEMPORALES, fechaIso, fechaValida, clasificarFila };
