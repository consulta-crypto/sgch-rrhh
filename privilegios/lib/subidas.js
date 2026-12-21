// Validación compartida para archivos de expedientes (Control 18 / XSS por archivo, Control 7).
// - Folios y subcarpetas en lista blanca: impide path traversal.
// - El tipo real se detecta por magic bytes (PDF, JPEG, PNG) y la extensión destino sale de ese tipo,
//   nunca del fileName que envía el cliente: un .html o .svg nunca llega a disco.
// - Toda ruta final se comprueba con path.resolve contra la raíz de expedientes.
const path = require("path");

const EXPEDIENTES_DIR = path.resolve(__dirname, "..", "expedientes");
const MAX_BYTES_ARCHIVO = 20 * 1024 * 1024; // 20 MB por archivo

// Folio de padrón: numérico en producción ("101") o con guiones ("FOL-MED-001", "ESP-2026-001").
// Sin puntos, barras ni espacios: no puede formar "..", "/" ni "\".
const FOLIO_RE = /^[A-Z0-9](?:[A-Z0-9-]{0,48}[A-Z0-9])?$/;
// Folio oficial que se asigna al dar de alta (calcularSiguienteFolioNumerico): solo dígitos.
const FOLIO_NUMERICO_RE = /^\d{1,10}$/;

// Subcarpetas que usa la app (routes/ia.js, routes/medicos.js, carpetas existentes en expedientes/).
const SUBCARPETAS_PERMITIDAS = new Set(["01_ENTRADA", "03_DICTAMEN"]);

const TIPOS = [
  { ext: ".pdf", mime: "application/pdf", firma: Buffer.from("%PDF-", "ascii") },
  { ext: ".jpg", mime: "image/jpeg", firma: Buffer.from([0xff, 0xd8, 0xff]) },
  { ext: ".png", mime: "image/png", firma: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
];

class ErrorSubida extends Error {
  constructor(status, mensaje) {
    super(mensaje);
    this.name = "ErrorSubida";
    this.status = status;
  }
}

function normalizarFolio(valor) {
  return String(valor == null ? "" : valor).trim().toUpperCase();
}

// Devuelve el folio normalizado o lanza 400.
function validarFolio(valor, { soloNumerico = false } = {}) {
  const folio = normalizarFolio(valor);
  const re = soloNumerico ? FOLIO_NUMERICO_RE : FOLIO_RE;
  if (!folio || !re.test(folio)) {
    throw new ErrorSubida(400, "Folio inválido: solo se permiten letras, números y guiones.");
  }
  return folio;
}

function validarSubcarpeta(valor) {
  const sub = String(valor == null || valor === "" ? "01_ENTRADA" : valor).trim().toUpperCase();
  if (!SUBCARPETAS_PERMITIDAS.has(sub)) {
    throw new ErrorSubida(400, "Subcarpeta de expediente no permitida.");
  }
  return sub;
}

// Nombre base seguro (sin extensión ni separadores) para componer nombres de archivo.
function sanitizarNombreBase(valor, porDefecto = "DOCUMENTO", max = 60) {
  const limpio = String(valor || "")
    .replace(/\.[^.]*$/, "")
    .replace(/[^a-zA-Z0-9_-]/g, "_")
    .replace(/_+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "")
    .substring(0, max);
  return limpio || porDefecto;
}

// Resuelve una ruta bajo expedientes/ y garantiza que no escape de la raíz (400 si escapa).
function rutaDentroDeExpedientes(...segmentos) {
  const raiz = EXPEDIENTES_DIR + path.sep;
  const destino = path.resolve(EXPEDIENTES_DIR, ...segmentos);
  if (!destino.startsWith(raiz)) {
    throw new ErrorSubida(400, "Ruta de archivo fuera del directorio de expedientes.");
  }
  return destino;
}

// Decodifica el Base64 de archivoObj (base64 | data, admite prefijo data:URL), aplica el límite de
// tamaño (413) y detecta el tipo por magic bytes (400 si no es PDF/JPEG/PNG).
// tiposPermitidos: lista de extensiones aceptadas (por defecto PDF, JPG y PNG).
function decodificarArchivo(archivoObj, { tiposPermitidos = [".pdf", ".jpg", ".png"] } = {}) {
  const crudo = archivoObj && (archivoObj.base64 || archivoObj.data);
  if (!crudo || typeof crudo !== "string") throw new ErrorSubida(400, "Archivo vacío o inválido.");

  const b64 = (crudo.includes(",") ? crudo.slice(crudo.indexOf(",") + 1) : crudo).replace(/\s+/g, "");
  // Estimación previa para no decodificar cuerpos enormes.
  if (Math.floor((b64.length * 3) / 4) > MAX_BYTES_ARCHIVO + 3) {
    throw new ErrorSubida(413, "El archivo excede el tamaño máximo permitido de 20 MB.");
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new ErrorSubida(400, "El archivo no tiene una codificación Base64 válida.");

  const buffer = Buffer.from(b64, "base64");
  if (buffer.length === 0) throw new ErrorSubida(400, "Archivo vacío o inválido.");
  if (buffer.length > MAX_BYTES_ARCHIVO) throw new ErrorSubida(413, "El archivo excede el tamaño máximo permitido de 20 MB.");

  const tipo = TIPOS.find((t) => tiposPermitidos.includes(t.ext) && buffer.subarray(0, t.firma.length).equals(t.firma));
  if (!tipo) {
    const lista = tiposPermitidos.map((e) => e.slice(1).toUpperCase()).join(", ");
    throw new ErrorSubida(400, `Tipo de archivo no permitido: solo se aceptan ${lista} reales.`);
  }
  return { buffer, ext: tipo.ext, mime: tipo.mime };
}

// Si err es un ErrorSubida responde con su status y mensaje y devuelve true.
function responderErrorSubida(res, err) {
  if (!(err instanceof ErrorSubida)) return false;
  res.status(err.status).json({ exito: false, mensaje: err.message });
  return true;
}

module.exports = {
  EXPEDIENTES_DIR,
  MAX_BYTES_ARCHIVO,
  FOLIO_RE,
  FOLIO_NUMERICO_RE,
  SUBCARPETAS_PERMITIDAS,
  ErrorSubida,
  validarFolio,
  validarSubcarpeta,
  sanitizarNombreBase,
  rutaDentroDeExpedientes,
  decodificarArchivo,
  responderErrorSubida,
};
