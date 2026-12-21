// Configuración de arranque: lectura de variables de entorno de seguridad y verificación fail-fast.
// Se carga antes que cualquier módulo que abra conexiones o lea secretos (ver index.js).
require("dotenv").config();

const MIN_JWT_SECRET = 32;

function bool(valor) {
  return ["1", "true", "yes", "si", "on"].includes(String(valor == null ? "" : valor).trim().toLowerCase());
}

// Valores de plantilla que nunca deben usarse como secreto real.
const PLANTILLAS = /^(cambiar|changeme|change_me|secret|password|dev_jwt|replace|todo|xxx)/i;

function verificarSecretos(env = process.env) {
  const problemas = [];
  const jwt = String(env.JWT_SECRET || "");
  if (jwt.length < MIN_JWT_SECRET) {
    problemas.push(
      `JWT_SECRET ${jwt ? `tiene ${jwt.length} caracteres` : "no está definido"}; se requieren al menos ${MIN_JWT_SECRET}. ` +
        "Genere uno con: node -e \"console.log(require('crypto').randomBytes(48).toString('hex'))\""
    );
  }
  if (!String(env.DB_PASSWORD || "")) problemas.push("DB_PASSWORD no está definida.");
  return problemas;
}

function COOKIE_SECURE_ACTIVO() {
  return bool(process.env.COOKIE_SECURE);
}

const problemas = verificarSecretos();
if (problemas.length) {
  console.error("[config] FATAL: configuración de seguridad inválida; la aplicación no arrancará:");
  for (const p of problemas) console.error(`  - ${p}`);
  process.exit(1);
}

if (COOKIE_SECURE_ACTIVO() && PLANTILLAS.test(String(process.env.JWT_SECRET || ""))) {
  console.warn("[config] AVISO: JWT_SECRET parece un valor de plantilla/desarrollo y COOKIE_SECURE=true; en producción use un secreto aleatorio propio.");
}

const COOKIE_SECURE = bool(process.env.COOKIE_SECURE);
const ENABLE_HSTS = bool(process.env.ENABLE_HSTS) || COOKIE_SECURE;

if (!COOKIE_SECURE) {
  console.warn("[config] AVISO: COOKIE_SECURE=false -> las cookies de sesión se envían SIN flag Secure y no se envía HSTS. Solo para desarrollo en HTTP.");
}

module.exports = { COOKIE_SECURE, ENABLE_HSTS, MIN_JWT_SECRET, verificarSecretos, bool };
