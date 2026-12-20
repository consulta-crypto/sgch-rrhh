const crypto = require("crypto");
const { Pool } = require("pg");
require("dotenv").config();

// Devuelve el primer valor no vacío entre las variables indicadas.
// Falla al arrancar si ninguna está definida: no hay valores por defecto a propósito,
// para que el servicio no se conecte fuera de la red Docker configurada.
function requireEnv(...names) {
  for (const n of names) {
    const v = process.env[n];
    if (typeof v === "string" && v.trim() !== "") return v.trim();
  }
  throw new Error(
    `[db] Falta la variable de entorno ${names.join(" o ")}. Defínela en docker-compose / .env; no hay valor por defecto.`
  );
}

const pool = new Pool({
  host: requireEnv("DB_HOST"),
  port: Number(requireEnv("DB_PORT")),
  user: process.env.DB_USER || "casaos",
  password: requireEnv("DB_PASSWORD"),
  database: process.env.DB_NAME || "privilegios",
});

function obtenerFechaHoraLocal() {
  const ahora = new Date();
  return ahora.toLocaleString("sv-SE", { timeZone: "America/Monterrey" });
}

function obtenerFechaHoyLocal() {
  return obtenerFechaHoraLocal().split(" ")[0];
}

function obtenerFechaDDMMYYYYLocal() {
  const [anio, mes, dia] = obtenerFechaHoyLocal().split("-");
  return `${dia}/${mes}/${anio}`;
}

// IP de origen para la bitácora: req.ip (respeta "trust proxy"; nunca X-Forwarded-For leído a mano).
// Acepta el objeto req o una cadena ya resuelta (p. ej. "ROBOT_SISTEMA").
function ipDeOrigen(reqOIp) {
  if (reqOIp && typeof reqOIp === "object") {
    return String(reqOIp.ip || (reqOIp.socket && reqOIp.socket.remoteAddress) || "DESCONOCIDA");
  }
  return String(reqOIp || "API_NODE_WEB");
}

// Firma única en todo el proyecto:
//   registrarEventoAuditoria(tipoEvento, correoUsuario, detalleAccion, reqOIp)
// tipoEvento: código en MAYÚSCULAS (LOGIN_FALLIDO, NUEVO_USUARIO...); correoUsuario: quien actúa
// (operador de la sesión o correo que intenta entrar); reqOIp: req de Express o una etiqueta fija.
async function registrarEventoAuditoria(tipoEvento, correoUsuario, detalleAccion, reqOIp = "API_NODE_WEB") {
  try {
    const idEvento = "EVT-" + crypto.randomUUID(); // 40 caracteres: cabe en VARCHAR(100)
    const fechaHora = obtenerFechaHoraLocal();
    await pool.query(
      `INSERT INTO bitacora_accesos (id_evento, fecha_hora, correo_usuario, tipo_evento, detalle_accion, ip_aplicacion)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        idEvento,
        fechaHora,
        String(correoUsuario || "ANONIMO").toLowerCase().trim().slice(0, 150),
        String(tipoEvento || "EVENTO").toUpperCase().trim().slice(0, 100),
        String(detalleAccion || "").slice(0, 4000),
        ipDeOrigen(reqOIp).slice(0, 100),
      ]
    );
  } catch (err) {
    console.error("Error registrando en bitacora_accesos:", err.message);
  }
}

async function registrarCambioExpediente(folio, tipoCambio, descCambio, responsable = "SISTEMA") {
  try {
    const fecha = obtenerFechaHoraLocal();
    await pool.query(
      `INSERT INTO cambios (fecha, folio, tipo_cambio, desc_cambio, responsable)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        fecha,
        String(folio || "").trim().toUpperCase(),
        String(tipoCambio || "").toUpperCase(),
        String(descCambio || "").toUpperCase(),
        String(responsable || "SISTEMA"),
      ]
    );
  } catch (err) {
    console.error("Error registrando en cambios:", err.message);
  }
}

async function registrarHistorialVigencia(folio, tipoVig, fechaTermino, folioDoc = "") {
  try {
    const fechaReg = obtenerFechaDDMMYYYYLocal();
    await pool.query(
      `INSERT INTO historial (folio, fecha_reg, tipo_vig, fecha_termino, folio_doc)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        String(folio || "").trim().toUpperCase(),
        fechaReg,
        String(tipoVig || "PRIVILEGIOS").toUpperCase(),
        String(fechaTermino || ""),
        String(folioDoc || ""),
      ]
    );
  } catch (err) {
    console.error("Error registrando en historial:", err.message);
  }
}

async function registrarHistorialCorreo(folio, correoDestino, tipoAviso, enviadoPor = "ROBOT_SISTEMA") {
  try {
    await pool.query(
      `INSERT INTO historial_correos (folio, correo_destino, tipo_aviso, enviado_por)
       VALUES ($1, $2, $3, $4)`,
      [
        String(folio || "").trim().toUpperCase(),
        String(correoDestino || "").toLowerCase().trim(),
        String(tipoAviso || "").toUpperCase(),
        String(enviadoPor || "ROBOT_SISTEMA"),
      ]
    );
  } catch (err) {
    console.error("Error registrando en historial_correos:", err.message);
  }
}

module.exports = {
  pool,
  requireEnv,
  obtenerFechaHoraLocal,
  obtenerFechaHoyLocal,
  obtenerFechaDDMMYYYYLocal,
  registrarEventoAuditoria,
  ipDeOrigen,
  registrarCambioExpediente,
  registrarHistorialVigencia,
  registrarHistorialCorreo,
};
