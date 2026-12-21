// Sesiones de usuario persistidas en BD (Lote 2, Control 1). Tabla: public.sesiones
// (migrations/002_tabla_sesiones.sql; la aplicación nunca ejecuta DDL).
//
// - Sesión única real: al crear una sesión se revocan las vigentes del mismo usuario.
// - Revocación inmediata: logout, cambio/restablecimiento de PIN y acciones del administrador.
// - Vida máxima (8 h, igual que el JWT) e inactividad (30 min). ultima_actividad se actualiza como
//   mucho una vez cada TOQUE_ACTIVIDAD_SEG para no escribir en cada petición.
// - Estado del usuario (estatus, rol, área, bloqueo) leído de BD con caché corta: una suspensión o un
//   cambio de rol surten efecto sin esperar a que caduque el JWT.
// Todas las comparaciones de tiempo de sesión se hacen con el reloj de PostgreSQL (NOW()).
const crypto = require("crypto");
const { pool, ipDeOrigen } = require("../db");

const DURACION_SESION_MS = 8 * 60 * 60 * 1000;
const INACTIVIDAD_MAX_MIN = 30;
const TOQUE_ACTIVIDAD_SEG = 90;
const CACHE_USUARIO_MS = 30 * 1000;
const RETENCION_SESIONES_DIAS = 30;

const esSessionIdValido = (id) => typeof id === "string" && /^[0-9a-f]{64}$/.test(id);
const normCorreo = (c) => String(c || "").toLowerCase().trim();

function generarSessionId() {
  return crypto.randomBytes(32).toString("hex");
}

// Crea la sesión y revoca en la misma transacción cualquier otra vigente del usuario.
async function crearSesion(correo, req) {
  const correoN = normCorreo(correo);
  // El login acaba de leer el estado real de la cuenta: se descarta el estado en caché (p. ej. una
  // suspensión ya retirada) para que no revoque la sesión recién creada.
  invalidarCacheUsuario(correoN);
  const sessionId = generarSessionId();
  const ua = String((req && req.headers && req.headers["user-agent"]) || "").slice(0, 300);
  const cliente = await pool.connect();
  try {
    await cliente.query("BEGIN");
    await cliente.query(
      `UPDATE sesiones SET revocada = TRUE, revocada_en = NOW(), motivo_revocacion = 'NUEVO_LOGIN'
        WHERE correo_usuario = $1 AND revocada = FALSE`,
      [correoN]
    );
    await cliente.query(
      `INSERT INTO sesiones (session_id, correo_usuario, creada_en, ultima_actividad, expira_en, ip_creacion, user_agent)
       VALUES ($1, $2, NOW(), NOW(), NOW() + make_interval(secs => $3), $4, $5)`,
      [sessionId, correoN, DURACION_SESION_MS / 1000, ipDeOrigen(req).slice(0, 100), ua]
    );
    await cliente.query("COMMIT");
  } catch (e) {
    await cliente.query("ROLLBACK").catch(() => {});
    throw e;
  } finally {
    cliente.release();
  }
  return { sessionId, duracionMs: DURACION_SESION_MS };
}

// { valida: true } o { valida: false, motivo } con motivo:
//   NO_EXISTE | NO_COINCIDE | REVOCADA:<motivo_revocacion> | EXPIRADA | INACTIVIDAD
// Si caduca por tiempo o inactividad, se marca revocada en BD.
async function validarSesion(sessionId, correo) {
  if (!esSessionIdValido(sessionId)) return { valida: false, motivo: "NO_EXISTE" };
  const r = await pool.query(
    `SELECT correo_usuario, revocada, motivo_revocacion,
            expira_en <= NOW()                                                AS expirada,
            ultima_actividad < NOW() - make_interval(mins => $2::int)         AS inactiva,
            ultima_actividad < NOW() - make_interval(secs => $3::int)         AS tocar
       FROM sesiones WHERE session_id = $1`,
    [sessionId, INACTIVIDAD_MAX_MIN, TOQUE_ACTIVIDAD_SEG]
  );
  const s = r.rows[0];
  if (!s) return { valida: false, motivo: "NO_EXISTE" };
  if (s.correo_usuario !== normCorreo(correo)) return { valida: false, motivo: "NO_COINCIDE" };
  if (s.revocada) return { valida: false, motivo: `REVOCADA:${s.motivo_revocacion || ""}` };
  if (s.expirada || s.inactiva) {
    const motivo = s.expirada ? "EXPIRADA" : "INACTIVIDAD";
    await revocarSesion(sessionId, motivo);
    return { valida: false, motivo };
  }
  if (s.tocar) {
    await pool.query("UPDATE sesiones SET ultima_actividad = NOW() WHERE session_id = $1 AND revocada = FALSE", [sessionId]);
  }
  return { valida: true };
}

async function revocarSesion(sessionId, motivo) {
  if (!esSessionIdValido(sessionId)) return 0;
  const r = await pool.query(
    `UPDATE sesiones SET revocada = TRUE, revocada_en = NOW(), motivo_revocacion = $2
      WHERE session_id = $1 AND revocada = FALSE`,
    [sessionId, String(motivo || "REVOCADA").slice(0, 50)]
  );
  return r.rowCount;
}

// Revoca todas las sesiones vigentes del usuario (opcionalmente salvo una, p. ej. la del propio operador).
async function revocarSesionesUsuario(correo, motivo, { exceptoSessionId = null } = {}) {
  invalidarCacheUsuario(correo);
  const r = await pool.query(
    `UPDATE sesiones SET revocada = TRUE, revocada_en = NOW(), motivo_revocacion = $2
      WHERE correo_usuario = $1 AND revocada = FALSE AND ($3::text IS NULL OR session_id <> $3::text)`,
    [normCorreo(correo), String(motivo || "REVOCADA").slice(0, 50), exceptoSessionId]
  );
  return r.rowCount;
}

// Revoca las sesiones vigentes de todos los usuarios salvo los indicados.
async function revocarSesionesExcepto(correosExentos, motivo) {
  const r = await pool.query(
    `UPDATE sesiones SET revocada = TRUE, revocada_en = NOW(), motivo_revocacion = $2
      WHERE revocada = FALSE AND NOT (correo_usuario = ANY($1::text[]))`,
    [Array.from(correosExentos || []).map(normCorreo), String(motivo || "REVOCADA").slice(0, 50)]
  );
  return r.rowCount;
}

// Correos con al menos una sesión vigente (no revocada, no expirada y dentro del tiempo de inactividad).
async function correosConSesionActiva() {
  const r = await pool.query(
    `SELECT DISTINCT correo_usuario FROM sesiones
      WHERE revocada = FALSE AND expira_en > NOW()
        AND ultima_actividad >= NOW() - make_interval(mins => $1::int)`,
    [INACTIVIDAD_MAX_MIN]
  );
  return new Set(r.rows.map((x) => x.correo_usuario));
}

// ---- Estado del usuario (estatus / rol / área / bloqueo) con caché corta -------------------------
const cacheUsuarios = new Map(); // correo -> { ts, fila|null }

async function obtenerEstadoUsuario(correo) {
  const c = normCorreo(correo);
  const ahora = Date.now();
  const en = cacheUsuarios.get(c);
  if (en && ahora - en.ts < CACHE_USUARIO_MS) return en.fila;
  const r = await pool.query(
    "SELECT nombre_usuario, estatus, rol, area, bloqueado_hasta FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1 LIMIT 1",
    [c]
  );
  const fila = r.rows[0] || null;
  cacheUsuarios.set(c, { ts: ahora, fila });
  return fila;
}

function invalidarCacheUsuario(correo) {
  if (correo === undefined) cacheUsuarios.clear();
  else cacheUsuarios.delete(normCorreo(correo));
}

// null si el usuario puede operar; si no, NO_EXISTE | BLOQUEADO | SUSPENDIDO.
function motivoUsuarioNoOperativo(fila) {
  if (!fila) return "NO_EXISTE";
  if (fila.bloqueado_hasta && new Date(fila.bloqueado_hasta) > new Date()) return "BLOQUEADO";
  if (String(fila.estatus || "ACTIVO").trim().toUpperCase() !== "ACTIVO") return "SUSPENDIDO";
  return null;
}

// Limpieza periódica de sesiones antiguas (no bloquea la salida del proceso).
setInterval(() => {
  pool
    .query("DELETE FROM sesiones WHERE expira_en < NOW() - make_interval(days => $1::int)", [RETENCION_SESIONES_DIAS])
    .catch((e) => console.error("[sesiones] Limpieza de sesiones antiguas:", e.message));
}, 6 * 60 * 60 * 1000).unref();

module.exports = {
  DURACION_SESION_MS,
  INACTIVIDAD_MAX_MIN,
  crearSesion,
  validarSesion,
  revocarSesion,
  revocarSesionesUsuario,
  revocarSesionesExcepto,
  correosConSesionActiva,
  obtenerEstadoUsuario,
  invalidarCacheUsuario,
  motivoUsuarioNoOperativo,
};
