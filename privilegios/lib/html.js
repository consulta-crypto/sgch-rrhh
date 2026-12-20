// Escape HTML para interpolar datos (BD, usuario, IA) en HTML generado en el servidor: listados,
// páginas de respuesta y cuerpos de correo. Cubre texto y valores de atributo entre comillas.
// null/undefined -> "". Los números (incluido 0) se conservan.
const MAPA = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function escaparHtml(valor) {
  if (valor === null || valor === undefined) return "";
  return String(valor).replace(/[&<>"']/g, (c) => MAPA[c]);
}

module.exports = { escaparHtml };
