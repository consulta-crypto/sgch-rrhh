'use strict';
// Lo que puede salir por un enlace público: lista blanca de lo necesario para evaluar e imprimir el formato.
// Nada de nómina, ingreso, ubicación de expediente, exclusiones ni identificadores internos de persona.

const elegir = (obj, campos) => (obj ? Object.fromEntries(campos.map((c) => [c, obj[c] ?? null])) : null);

const CAMPOS_FICHA = ['id_empleado', 'nombre_completo', 'codigo_dp', 'titulo_puesto', 'codigo_area', 'titulo_area'];
const CAMPOS_DP = [...CAMPOS_FICHA, 'version_dp', 'proposito_principal', 'jefe_nombre', 'turno'];

const empleadoFicha = (emp) => elegir(emp, CAMPOS_FICHA);
const plan = (fila) => elegir(fila, ['folio_plan']);

function dpPersonalizada(dp) {
  return {
    empleado: elegir(dp.empleado, CAMPOS_DP),
    perfil_memoria: elegir(dp.perfil_memoria, ['configurado', 'actualizado_en', 'actividades_excluidas']),
    grupos_generales: dp.grupos_generales,
    fea_activas: dp.fea_activas,
  };
}

module.exports = { CAMPOS_FICHA, CAMPOS_DP, empleadoFicha, plan, dpPersonalizada };
