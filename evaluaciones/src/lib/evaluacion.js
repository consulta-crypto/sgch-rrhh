'use strict';
// Reglas de captura comunes a la vía pública (enlace de área) y a la autenticada.

const CALIFICACIONES_VALIDAS = new Set(['S', 'A', 'B', 'C', 'D']);

/**
 * Valida las calificaciones recibidas.
 * permitidas: códigos asignados al puesto/área. requeridas: los que no pueden omitirse. excluidas: no indispensables.
 * Devuelve { error } o { limpias }.
 */
function validarCalificaciones(items, { permitidas, requeridas = permitidas, excluidas }) {
  const limpias = [];
  const vistos = new Set();
  for (const item of items) {
    const cod = String((item && item.codigo_actividad) || '').trim();
    if (!permitidas.has(cod)) return { error: `La actividad "${cod}" no está asignada a este trabajador.` };
    if (excluidas.has(cod)) return { error: `La actividad "${cod}" está marcada como no indispensable y no debe calificarse.` };
    if (vistos.has(cod)) return { error: `La actividad "${cod}" viene duplicada.` };
    vistos.add(cod);
    const cals = ['calificacion_habilidades', 'calificacion_conocimientos', 'calificacion_resultados']
      .map((k) => String((item && item[k]) || '').trim().toUpperCase());
    if (!cals.every((c) => CALIFICACIONES_VALIDAS.has(c))) {
      return { error: `Calificación inválida en "${cod}": solo se admiten S, A, B, C o D.` };
    }
    limpias.push({
      codigo_actividad: cod,
      calificacion_habilidades: cals[0],
      calificacion_conocimientos: cals[1],
      calificacion_resultados: cals[2],
      observaciones: String((item && item.observaciones) || '').trim() || null,
    });
  }
  const faltantes = [...requeridas].filter((c) => !excluidas.has(c) && !vistos.has(c));
  if (faltantes.length) return { error: `Faltan calificar actividades asignadas: ${faltantes.join(', ')}` };
  return { limpias };
}

/** Identificador de corte: uuid en minúsculas, como lo devuelve PostgreSQL. */
function esLoteId(valor) {
  return typeof valor === 'string' && /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(valor);
}

module.exports = { CALIFICACIONES_VALIDAS, validarCalificaciones, esLoteId };
