// Validación de entrada en servidor (Lote 3, Controles 6 y 18).
//
// Cada ruta de escritura declara reglas por campo; validarCuerpo() responde 400 con un mensaje claro
// en español antes de tocar la BD. Las reglas solo comprueban formato y longitud: la normalización
// (trim, mayúsculas, etc.) la sigue haciendo cada ruta al insertar.
//
//   router.post("/x", validarCuerpo({ correo: { tipo: "correo", requerido: true, etiqueta: "Correo" } }), handler)
//
// Tipos: texto (por defecto) | curp | correo | fecha (YYYY-MM-DD) | fechaFlexible (YYYY-MM-DD o
// DD/MM/YYYY) | telefono | lista (arreglo; maxElementos, maxElemento y objetos: true si sus elementos son objetos).
// Opciones por regla: requerido, max, etiqueta, patron + mensajePatron; en curp, permitirPendiente
// (por defecto true) acepta el marcador "PENDIENTE-<folio>" que genera el sistema.

// Longitudes máximas por clase de campo.
const LIMITES = {
  nombre: 100,
  apellido: 100,
  correo: 254,
  telefono: 25,
  curp: 18,
  direccion: 300,
  corto: 100,
  texto: 500,
  motivo: 500,
  comentario: 2000,
  observaciones: 2000,
  textoLargo: 5000,
};

const CURP_RE = /^[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d$/;
// Marcador que genera el propio sistema mientras no se captura la CURP real ("PENDIENTE-ESP-2026-001").
const CURP_PENDIENTE_RE = /^PENDIENTE(?:-[A-Z0-9-]{1,40})?$/;
// Parte local (RFC 5322 "dot-atom", sin comillas) y dominio con al menos un punto y TLD alfabético.
const CORREO_LOCAL_RE = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const CORREO_DOMINIO_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
const FECHA_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const FECHA_DDMM_RE = /^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$/;

function normalizarCurp(valor) {
  return String(valor == null ? "" : valor).trim().toUpperCase();
}

function esCurpValida(valor) {
  return CURP_RE.test(normalizarCurp(valor));
}

function esCorreoValido(valor) {
  const c = String(valor == null ? "" : valor).trim();
  if (!c || c.length > LIMITES.correo) return false;
  const at = c.lastIndexOf("@");
  if (at <= 0 || at !== c.indexOf("@")) return false;
  const local = c.slice(0, at);
  const dominio = c.slice(at + 1);
  return local.length <= 64 && dominio.length <= 253 && CORREO_LOCAL_RE.test(local) && CORREO_DOMINIO_RE.test(dominio);
}

function fechaReal(anio, mes, dia) {
  if (anio < 1900 || anio > 2100 || mes < 1 || mes > 12 || dia < 1) return false;
  const d = new Date(Date.UTC(anio, mes - 1, dia));
  return d.getUTCFullYear() === anio && d.getUTCMonth() === mes - 1 && d.getUTCDate() === dia;
}

function esFechaISO(valor) {
  const m = FECHA_ISO_RE.exec(String(valor == null ? "" : valor).trim());
  return Boolean(m) && fechaReal(Number(m[1]), Number(m[2]), Number(m[3]));
}

// Formatos que ya aceptan los parsers de las rutas: AAAA-MM-DD / AAAA/MM/DD (opcionalmente con hora
// ISO) y DD/MM/AAAA / DD-MM-AAAA.
const FECHA_AAAA_FLEX_RE = /^(\d{4})[/-](\d{1,2})[/-](\d{1,2})(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/;
function esFechaFlexible(valor) {
  const s = String(valor == null ? "" : valor).trim();
  let m = FECHA_AAAA_FLEX_RE.exec(s);
  if (m) return fechaReal(Number(m[1]), Number(m[2]), Number(m[3]));
  m = FECHA_DDMM_RE.exec(s);
  return Boolean(m) && fechaReal(Number(m[3]), Number(m[2]), Number(m[1]));
}

// 7 a 15 dígitos (E.164), admitiendo "+" inicial y separadores comunes (espacios, guiones, paréntesis, puntos).
function esTelefonoValido(valor) {
  const s = String(valor == null ? "" : valor).trim();
  if (!s || s.length > LIMITES.telefono) return false;
  if (!/^\+?[\d\s().-]+$/.test(s)) return false;
  const digitos = s.replace(/\D/g, "");
  return digitos.length >= 7 && digitos.length <= 15;
}

const vacio = (v) => v === undefined || v === null || (typeof v === "string" && v.trim() === "");

// Devuelve la lista de errores (vacía si todo es válido) de "fuente" según "reglas".
function validarCampos(fuente, reglas) {
  const errores = [];
  const obj = fuente && typeof fuente === "object" ? fuente : {};
  for (const [campo, regla] of Object.entries(reglas)) {
    const etiqueta = regla.etiqueta || campo;
    const tipo = regla.tipo || "texto";
    const valor = obj[campo];

    if (vacio(valor) || (tipo === "lista" && Array.isArray(valor) && valor.length === 0)) {
      if (regla.requerido) errores.push(`El campo "${etiqueta}" es obligatorio.`);
      continue;
    }

    if (tipo === "lista") {
      if (!Array.isArray(valor)) { errores.push(`El campo "${etiqueta}" debe ser una lista.`); continue; }
      if (regla.maxElementos && valor.length > regla.maxElementos) {
        errores.push(`El campo "${etiqueta}" admite como máximo ${regla.maxElementos} elementos.`);
        continue;
      }
      const maxEl = regla.maxElemento || LIMITES.texto;
      if (regla.objetos) {
        // Elementos objeto plano ({codigo, nombre...}): se acota su tamaño serializado.
        if (valor.some((el) => !el || typeof el !== "object" || Array.isArray(el) || JSON.stringify(el).length > maxEl)) {
          errores.push(`Cada elemento de "${etiqueta}" debe ser un objeto de máximo ${maxEl} caracteres.`);
        }
      } else if (valor.some((el) => (el !== null && typeof el === "object") || String(el == null ? "" : el).length > maxEl)) {
        errores.push(`Cada elemento de "${etiqueta}" debe ser texto de máximo ${maxEl} caracteres.`);
      }
      continue;
    }

    // Un objeto o arreglo donde se espera texto es un payload manipulado.
    if (typeof valor === "object") { errores.push(`El campo "${etiqueta}" tiene un formato inválido.`); continue; }
    const texto = String(valor).trim();

    const max = regla.max || LIMITES[tipo] || LIMITES.texto;
    if (texto.length > max) {
      errores.push(`El campo "${etiqueta}" excede la longitud máxima de ${max} caracteres.`);
      continue;
    }

    if (tipo === "curp" && !esCurpValida(texto) && !(regla.permitirPendiente !== false && CURP_PENDIENTE_RE.test(normalizarCurp(texto)))) {
      errores.push(`La CURP "${normalizarCurp(texto).slice(0, 18)}" no tiene un formato válido (18 caracteres, p. ej. GODE561231HDFRRN09).`);
    } else if (tipo === "correo" && !esCorreoValido(texto)) {
      errores.push(`El campo "${etiqueta}" no es un correo electrónico válido.`);
    } else if (tipo === "fecha" && !esFechaISO(texto)) {
      errores.push(`El campo "${etiqueta}" debe ser una fecha válida con formato AAAA-MM-DD.`);
    } else if (tipo === "fechaFlexible" && !esFechaFlexible(texto)) {
      errores.push(`El campo "${etiqueta}" debe ser una fecha válida (AAAA-MM-DD o DD/MM/AAAA).`);
    } else if (tipo === "telefono" && !esTelefonoValido(texto)) {
      errores.push(`El campo "${etiqueta}" no es un teléfono válido (7 a 15 dígitos).`);
    } else if (regla.patron && !regla.patron.test(texto)) {
      errores.push(regla.mensajePatron || `El campo "${etiqueta}" tiene un formato inválido.`);
    }
  }
  return errores;
}

// Rechaza cualquier campo de texto de primer nivel que no tenga regla propia y supere "max" caracteres
// (evita payloads abusivos en campos libres que la ruta guarda tal cual). Ignora "omitir".
function validarTextosLibres(fuente, reglas, max, omitir = []) {
  const errores = [];
  const obj = fuente && typeof fuente === "object" ? fuente : {};
  for (const [campo, valor] of Object.entries(obj)) {
    if (reglas[campo] || omitir.includes(campo)) continue;
    if (typeof valor === "string" && valor.length > max) {
      errores.push(`El campo "${campo}" excede la longitud máxima de ${max} caracteres.`);
    }
  }
  return errores;
}

function responderInvalido(res, errores) {
  return res.status(400).json({ exito: false, mensaje: `Datos inválidos: ${errores.join(" ")}`, errores });
}

// Middleware. opciones.raiz: nombre de una subpropiedad del body que contiene los datos (p. ej. "datos");
// si existe se valida esa, si no el body completo (las rutas aceptan ambos formatos).
// opciones.maxTextoLibre: además, tope para los campos de texto SIN regla (ver validarTextosLibres).
function validarCuerpo(reglas, { raiz = null, maxTextoLibre = null, omitir = [] } = {}) {
  return (req, res, next) => {
    const body = req.body && typeof req.body === "object" ? req.body : {};
    const fuente = raiz && body[raiz] && typeof body[raiz] === "object" ? body[raiz] : body;
    const errores = validarCampos(fuente, reglas);
    if (maxTextoLibre) errores.push(...validarTextosLibres(fuente, reglas, maxTextoLibre, omitir));
    if (errores.length > 0) return responderInvalido(res, errores);
    return next();
  };
}

module.exports = {
  LIMITES,
  CURP_RE,
  normalizarCurp,
  esCurpValida,
  esCorreoValido,
  esFechaISO,
  esFechaFlexible,
  esTelefonoValido,
  validarCampos,
  validarTextosLibres,
  validarCuerpo,
  responderInvalido,
};
