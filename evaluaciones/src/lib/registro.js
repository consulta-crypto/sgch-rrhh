'use strict';
// Registro de errores sin datos: nunca se imprime el objeto de error (pg adjunta detail, where y la fila
// completa). Solo ruta, código, tabla, restricción y un mensaje corto depurado.

const COMILLAS = /"[^"]*"|'[^']*'|«[^»]*»/g;

function depurar(texto) {
  return String(texto ?? '')
    .split('\n')[0]
    .replace(/eyJ[\w-]*(\.[\w-]*)*/g, '<token>')
    .replace(/\b[a-f0-9]{32,}\b/gi, '<token>')
    .replace(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, '<correo>')
    .replace(/Failing row.*/i, '<fila omitida>')
    .replace(/Key \(.*/i, '<clave omitida>')
    .slice(0, 160);
}

function resumirError(err) {
  if (!err || typeof err !== 'object') return `msg=${JSON.stringify(depurar(err).replace(COMILLAS, '<valor>'))}`;
  const esPg = typeof err.code === 'string' && /^[0-9A-Z]{5}$/.test(err.code);
  // En la clase 42 (permisos, objetos inexistentes) lo citado son identificadores; en el resto pueden ser datos.
  // Los SyntaxError de JSON citan el cuerpo recibido.
  const citaDatos = (esPg && !err.code.startsWith('42')) || err.name === 'SyntaxError' || err.name === 'ErrorNegocio';
  let msg = depurar(err.message);
  if (citaDatos) msg = msg.replace(COMILLAS, '<valor>');
  if (err.name === 'ErrorNegocio') msg = 'regla de negocio';
  const partes = [`code=${err.code || err.name || 'Error'}`];
  if (esPg && err.table) partes.push(`tabla=${err.table}`);
  if (esPg && err.constraint) partes.push(`restriccion=${err.constraint}`);
  partes.push(`msg=${JSON.stringify(msg)}`);
  // Para fallos del propio código, la primera línea de la pila ubica el origen (solo ruta de archivo y línea).
  if (!esPg) {
    const marco = String(err.stack || '').split('\n').find((l) => /^\s+at /.test(l));
    if (marco) partes.push(`en=${JSON.stringify(marco.trim())}`);
  }
  return partes.join(' ');
}

const logError = (contexto, err) => console.error(`${contexto} ${resumirError(err)}`);
const logAviso = (contexto, err) => console.warn(`${contexto} ${resumirError(err)}`);

module.exports = { depurar, resumirError, logError, logAviso };
