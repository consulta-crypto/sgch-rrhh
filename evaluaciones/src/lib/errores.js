'use strict';
// Respuesta común de error. Si PostgreSQL niega (42501) una escritura en el padrón maestro, es una
// restricción deliberada y se responde 403; cualquier otra falta de permisos es un fallo del servidor (500).
const { msgCliente } = require('./seguridad');

// Tablas de rrhh_maestro y sus secuencias. El mensaje de PostgreSQL nombra el objeto en cualquier idioma.
const OBJETO_PADRON = /(^|[\s".])(areas|empleados|personas|empleados_matriculas|descripciones_puesto|control_cambios_dp|historial_cambios_empleado|historial_versiones_dp|rrhh_maestro)(_\w*seq)?(?=$|[\s".])/;

const MENSAJE_PADRON = 'Este cambio requiere administración del padrón maestro. No tiene permiso para modificarlo desde esta aplicación.';

function esPermisoDePadron(err) {
  return Boolean(err) && err.code === '42501' && OBJETO_PADRON.test(String(err.message));
}

function responderError(res, err, { mensaje = MENSAJE_PADRON } = {}) {
  if (esPermisoDePadron(err)) return res.status(403).json({ error: mensaje, codigo: 'PADRON_SOLO_LECTURA' });
  return res.status(500).json({ error: msgCliente(err) });
}

module.exports = { MENSAJE_PADRON, esPermisoDePadron, responderError };
