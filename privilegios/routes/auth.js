const express = require("express");
const router = express.Router();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { pool, registrarEventoAuditoria, registrarCambioExpediente } = require("../db");
const { enviarCorreoInstitucional } = require("../mailer");
const { esCorreoValido } = require("../lib/validacion");
const sesiones = require("../lib/sesiones");

// Sin valor por defecto: un secreto ausente o corto permitiría forjar tokens de sesión.
const JWT_SECRET = String(process.env.JWT_SECRET || "");
if (JWT_SECRET.length < 32) {
  console.error("[auth] FATAL: JWT_SECRET no está definido o tiene menos de 32 caracteres. Defínalo en docker-compose / .env.");
  process.exit(1);
}
const COOKIE_NAME = "hu_priv_token";
const TRUST_COOKIE = "hu_2fa_trusted";

const BCRYPT_COSTO = 12;
const MAX_PIN = 72; // bcrypt ignora lo que pase de 72 bytes
// Hash ficticio válido de costo 12 (PIN aleatorio que nadie conoce): cuando el correo no existe o la
// cuenta no tiene hash bcrypt se compara contra él, para que el tiempo de respuesta no revele si existe.
const HASH_FICTICIO = bcrypt.hashSync(crypto.randomBytes(24).toString("hex"), BCRYPT_COSTO);
// Tiempo de referencia de un bcrypt.compare de costo 12. Mientras queden PINs con hash de costo menor
// (10, heredados), su comparación es ~4 veces más rápida y delataría que la cuenta existe: en ese caso
// se espera hasta igualar la referencia. Se calienta al arrancar y luego se ajusta con media móvil con
// cada comparación real de costo 12. Deja de usarse conforme los PINs se re-hashean (ver login).
let tiempoReferenciaCompareMs = 0;
function actualizarReferenciaCompare(ms) {
  tiempoReferenciaCompareMs = tiempoReferenciaCompareMs ? tiempoReferenciaCompareMs * 0.8 + ms * 0.2 : ms;
}
(async () => {
  for (let i = 0; i < 3; i++) {
    const t0 = process.hrtime.bigint();
    await bcrypt.compare("referencia", HASH_FICTICIO);
    if (i > 0) actualizarReferenciaCompare(Number(process.hrtime.bigint() - t0) / 1e6); // la 1.ª es en frío
  }
})().catch(() => {});
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const esHashBcrypt = (h) => /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(h);
// Respuesta única ante correo inexistente, PIN incorrecto, cuenta suspendida o bloqueada (el motivo real
// solo va a bitacora_accesos y al log del servidor).
const MENSAJE_LOGIN_GENERICO = "Correo o clave incorrectos.";

const codigosTemporales = new Map();
// Las sesiones viven en la tabla "sesiones" (lib/sesiones.js): ya no hay mapas en memoria que se pierdan
// al reiniciar el proceso ni se "adoptan" tokens desconocidos.

function limpiarCodigosExpirados() {
  const ahora = Date.now();
  for (const [key, val] of codigosTemporales.entries()) {
    if (val.expires <= ahora) codigosTemporales.delete(key);
  }
}

function generarCodigo6Digitos() {
  return String(crypto.randomInt(100000, 1000000));
}

// Comparación en tiempo constante de dos cadenas (false si difieren en longitud).
function igualesSeguro(a, b) {
  const ba = Buffer.from(String(a), "utf8");
  const bb = Buffer.from(String(b), "utf8");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function establecerCookieSesion(res, token, req) {
  const esHttps = Boolean(req && (req.secure || String(req.headers["x-forwarded-proto"] || "").includes("https")));
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: esHttps,
    maxAge: sesiones.DURACION_SESION_MS,
    path: "/",
  });
}

function limpiarCookieSesion(res) {
  res.clearCookie(COOKIE_NAME, { path: "/", httpOnly: true, sameSite: "lax" });
}

// Crea la sesión en BD (revocando las anteriores del usuario) y emite el JWT SOLO en la cookie HttpOnly.
// El JWT ya no viaja en el JSON de respuesta; solo transporta correo + sessionId (rol y área se leen de BD).
async function emitirSesion(res, req, correo) {
  const { sessionId } = await sesiones.crearSesion(correo, req);
  const token = jwt.sign({ correo, sessionId }, JWT_SECRET, { expiresIn: Math.floor(sesiones.DURACION_SESION_MS / 1000) });
  establecerCookieSesion(res, token, req);
}

// Dispositivo confiable (omite 2FA durante 30 días). Valor de la cookie: "<nonce>.<expMs>.<hmac>", donde
// hmac = HMAC-SHA256(clave derivada de JWT_SECRET, "v1|correo|huellaPin|nonce|exp"). Queda ligado al
// usuario y a su PIN actual: si el PIN cambia, los dispositivos confiables dejan de valer.
const TRUST_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const TRUST_KEY = crypto.createHmac("sha256", JWT_SECRET).update("hu_2fa_trusted:v1").digest();

function huellaPin(pinHash) {
  return crypto.createHash("sha256").update(String(pinHash || "")).digest("hex").slice(0, 16);
}

function firmarConfianza(correo, pinHash, nonce, exp) {
  return crypto
    .createHmac("sha256", TRUST_KEY)
    .update(`v1|${String(correo).toLowerCase().trim()}|${huellaPin(pinHash)}|${nonce}|${exp}`)
    .digest("hex");
}

function leerCookieAuth(req, nombre) {
  for (const parte of String(req.headers.cookie || "").split(";")) {
    const [k, ...v] = parte.trim().split("=");
    if (k === nombre) {
      try { return decodeURIComponent(v.join("=")); } catch (e) { return null; }
    }
  }
  return null;
}

function establecerDispositivoConfiable(res, req, correo, pinHash) {
  const esHttps = Boolean(req && (req.secure || String(req.headers["x-forwarded-proto"] || "").includes("https")));
  const nonce = crypto.randomBytes(32).toString("hex");
  const exp = Date.now() + TRUST_TTL_MS;
  res.cookie(TRUST_COOKIE, `${nonce}.${exp}.${firmarConfianza(correo, pinHash, nonce, exp)}`, {
    httpOnly: true,
    sameSite: "lax",
    secure: esHttps,
    maxAge: TRUST_TTL_MS,
    path: "/",
  });
}

function esDispositivoConfiable(req, correo, pinHash) {
  const valor = leerCookieAuth(req, TRUST_COOKIE);
  if (!valor) return false;
  const partes = valor.split(".");
  if (partes.length !== 3) return false;
  const [nonce, expTxt, firma] = partes;
  if (!/^[0-9a-f]{64}$/.test(nonce) || !/^\d{1,15}$/.test(expTxt) || !/^[0-9a-f]{64}$/.test(firma)) return false;
  const exp = Number(expTxt);
  if (!(exp > Date.now())) return false;
  const esperada = Buffer.from(firmarConfianza(correo, pinHash, nonce, exp), "hex");
  return crypto.timingSafeEqual(esperada, Buffer.from(firma, "hex"));
}

// Autenticación de una petición. El JWT se lee EXCLUSIVAMENTE de la cookie HttpOnly hu_priv_token:
// Authorization: Bearer y ?token= se ignoran (un token en la URL queda en historial, logs y Referer).
// Devuelve { ok: true, usuario } o { ok: false, sinCookie, motivo, mensaje }. "usuario" lleva el rol y el
// área ACTUALES de la BD, no los del momento del login.
// Claves: motivo_revocacion de la sesión o estado del usuario. Los textos en MAYÚSCULAS los reconoce
// public/api-bridge.js para mostrar el aviso adecuado.
const MENSAJES_RECHAZO = {
  NUEVO_LOGIN: "DUPLICATED_SESSION",
  BLOQUEADO: "CUENTA_BLOQUEADA_TEMPORALMENTE",
  BLOQUEO_ADMIN: "CUENTA_BLOQUEADA_TEMPORALMENTE",
  USUARIO_BLOQUEADO: "CUENTA_BLOQUEADA_TEMPORALMENTE",
  SUSPENDIDO: "Cuenta suspendida.",
  SUSPENSION_ADMIN: "Cuenta suspendida.",
  USUARIO_SUSPENDIDO: "Cuenta suspendida.",
  ACCESO_EXTERNO_SUSPENDIDO: "ACCESO_EXTERNO_SUSPENDIDO",
};
async function autenticarPeticion(req) {
  const token = leerCookieAuth(req, COOKIE_NAME);
  if (!token) return { ok: false, sinCookie: true, motivo: "SIN_COOKIE", mensaje: "Acceso denegado: Sesión no iniciada." };

  let datos;
  try {
    datos = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] });
  } catch (e) {
    return { ok: false, motivo: "JWT_INVALIDO", mensaje: "Sesión expirada o token inválido." };
  }
  const correo = String((datos && datos.correo) || "").toLowerCase().trim();
  if (!correo || !datos.sessionId) return { ok: false, motivo: "JWT_SIN_SESION", mensaje: "Sesión expirada o token inválido." };

  const v = await sesiones.validarSesion(String(datos.sessionId), correo);
  if (!v.valida) {
    const motivoRev = String(v.motivo).replace(/^REVOCADA:/, "");
    return { ok: false, motivo: v.motivo, mensaje: MENSAJES_RECHAZO[motivoRev] || "Sesión expirada o no iniciada." };
  }

  const fila = await sesiones.obtenerEstadoUsuario(correo);
  const noOperativo = sesiones.motivoUsuarioNoOperativo(fila);
  if (noOperativo) {
    await sesiones.revocarSesion(String(datos.sessionId), `USUARIO_${noOperativo}`);
    return { ok: false, motivo: `USUARIO_${noOperativo}`, mensaje: MENSAJES_RECHAZO[noOperativo] || "Sesión expirada o no iniciada." };
  }

  return {
    ok: true,
    usuario: {
      correo,
      sessionId: String(datos.sessionId),
      rol: String(fila.rol || "").trim().toUpperCase(),
      area: String(fila.area || "TOTAL").trim().toUpperCase(),
      nombre: fila.nombre_usuario || "Usuario",
    },
  };
}

// Aviso por correo de cambio/restablecimiento de PIN (nunca incluye el PIN). No interrumpe la operación.
async function notificarCambioPin(correo, nombre, origen) {
  const fecha = new Date().toLocaleString("es-MX", { timeZone: "America/Monterrey", dateStyle: "long", timeStyle: "short" });
  const esc = (t) => String(t || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  try {
    await enviarCorreoInstitucional(
      correo,
      "Aviso de seguridad: su clave de acceso fue cambiada - Sistema de Privilegios",
      `<h3 style="color:#0d6efd;">Cambio de clave de acceso</h3>
       <p>Hola <strong>${esc(nombre || correo)}</strong>,</p>
       <p>Le informamos que la clave de acceso (PIN) de su cuenta del Sistema de Privilegios fue
          <strong>${esc(origen)}</strong> el ${esc(fecha)}. Por seguridad se cerraron sus sesiones abiertas.</p>
       <p>Si usted no realizó ni solicitó este cambio, comuníquese de inmediato con la Coordinación de Calidad.</p>`
    );
  } catch (e) {
    console.error(`[auth] No se pudo enviar el aviso de cambio de PIN a ${correo}:`, e.message);
  }
}

async function obtenerPermisosRol(rolCodigo) {
  const r = String(rolCodigo || "").trim().toUpperCase();
  const todosModulos = ["consulta", "comite", "invitaciones", "ventanilla", "portal", "jefaturas", "asignacion", "creacion", "auditoria", "bitacora", "admin"];

  if (r.startsWith("DEP-") || r.startsWith("DEP_")) {
    return { modulosPermitidos: ["consulta"], soloLectura: true, requiere2FA: false };
  }

  try {
    const q = await pool.query(
      "SELECT modulos_permitidos, solo_lectura, requiere_2fa FROM catalogo_roles WHERE UPPER(TRIM(codigo)) = $1 LIMIT 1",
      [r]
    );
    if (q.rows.length > 0) {
      const mods = r === "SUPER_ADMIN"
        ? todosModulos
        : (Array.isArray(q.rows[0].modulos_permitidos) ? q.rows[0].modulos_permitidos : ["consulta"]);
      return {
        modulosPermitidos: mods,
        soloLectura: r === "SUPER_ADMIN" ? false : Boolean(q.rows[0].solo_lectura),
        requiere2FA: q.rows[0].requiere_2fa !== false,
      };
    }
  } catch (e) {}

  if (r === "SUPER_ADMIN") return { modulosPermitidos: todosModulos, soloLectura: false, requiere2FA: true };
  if (r === "ANALISTA") return { modulosPermitidos: ["consulta", "invitaciones", "creacion"], soloLectura: false, requiere2FA: true };
  if (r === "COMITE") return { modulosPermitidos: ["consulta", "comite"], soloLectura: false, requiere2FA: true };
  if (r === "CONSULTA_PRO") return { modulosPermitidos: ["consulta", "comite", "invitaciones", "ventanilla", "portal", "jefaturas"], soloLectura: false, requiere2FA: true };
  // Rol desconocido (o CONSULTA sin fila en catalogo_roles): mínimo privilegio. Nunca otorga comité.
  return { modulosPermitidos: ["consulta"], soloLectura: true, requiere2FA: false };
}

// Rol válido: registrado en catalogo_roles, o rol departamental DEP-/DEP_ (ver obtenerPermisosRol).
async function esRolValido(rolCodigo) {
  const r = String(rolCodigo || "").trim().toUpperCase();
  if (!r) return false;
  if (r.startsWith("DEP-") || r.startsWith("DEP_")) return true;
  const q = await pool.query("SELECT 1 FROM catalogo_roles WHERE UPPER(TRIM(codigo)) = $1 LIMIT 1", [r]);
  return q.rows.length > 0;
}

let _cacheEstadoApp = { ts: 0, data: null };

function invalidarCacheEstadoSistema() {
  _cacheEstadoApp = { ts: 0, data: null };
}

function esPeticionExterna(req) {
  if (!req || !req.headers) return false;
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "").toLowerCase();
  const tieneCf = Boolean(req.headers["cf-ray"] || req.headers["cf-connecting-ip"]);
  return tieneCf || host.includes("privilegios.psicmeizoso.com");
}

async function consultarEstadoSistema(forzarFresco = false) {
  const ahora = Date.now();
  if (!forzarFresco && _cacheEstadoApp.data && ahora - _cacheEstadoApp.ts < 3000) {
    return _cacheEstadoApp.data;
  }
  try {
    const res = await pool.query("SELECT * FROM config_app WHERE id = 1 LIMIT 1");
    if (res.rows.length > 0) {
      const r = res.rows[0];
      const data = {
        mantenimiento: r.mantenimiento === true,
        banner: String(r.banner || "").trim(),
        accesoExternoActivo: r.acceso_externo_activo !== false,
        avisoSuspensionActivo: r.aviso_suspension_activo === true,
        avisoSuspensionTitulo: String(r.aviso_suspension_titulo || "").trim(),
        avisoSuspensionDetalle: String(r.aviso_suspension_detalle || "").trim(),
        avisoSuspensionHorario: String(r.aviso_suspension_horario || "").trim(),
        motivoSuspensionActual: String(r.motivo_suspension_actual || "").trim(),
        novedadesActivas: r.novedades_activas === true,
        novedadesVersion: String(r.novedades_version || "").trim(),
        novedadesLista: Array.isArray(r.novedades_lista) ? r.novedades_lista : [],
        actualizadoEn: r.actualizado_en || null,
      };
      _cacheEstadoApp = { ts: ahora, data };
      return data;
    }
  } catch (err) {}
  return {
    mantenimiento: false,
    banner: "",
    accesoExternoActivo: true,
    avisoSuspensionActivo: false,
    avisoSuspensionTitulo: "",
    avisoSuspensionDetalle: "",
    avisoSuspensionHorario: "",
    motivoSuspensionActual: "",
    novedadesActivas: false,
    novedadesVersion: "",
    novedadesLista: [],
    actualizadoEn: null,
  };
}

// 1. ENDPOINT DE SESIÓN: restaura la sesión SOLO desde la cookie HttpOnly y la valida contra la BD.
//    Sin cookie -> 200 { autenticado:false } (pantalla de login normal).
//    Cookie presente pero sesión inexistente / revocada / expirada / inactiva / usuario no operativo -> 401.
router.get("/sesion", async (req, res) => {
  try {
    const a = await autenticarPeticion(req);
    if (!a.ok) {
      if (a.sinCookie) return res.json({ autenticado: false });
      limpiarCookieSesion(res);
      return res.status(401).json({ autenticado: false, mensaje: a.mensaje });
    }
    const u = a.usuario;
    const estApp = await consultarEstadoSistema();
    if (!estApp.accesoExternoActivo && esPeticionExterna(req)) {
      await sesiones.revocarSesion(u.sessionId, "ACCESO_EXTERNO_SUSPENDIDO");
      limpiarCookieSesion(res);
      return res.json({ autenticado: false, mantenimiento: true, accesoExternoSuspendido: true, mensaje: "Acceso externo suspendido por actualización." });
    }
    const perms = await obtenerPermisosRol(u.rol);
    return res.json({
      autenticado: true,
      correo: u.correo,
      rol: u.rol,
      accesoArea: u.area,
      nombre: u.nombre,
      modulosPermitidos: perms.modulosPermitidos,
      soloLectura: perms.soloLectura,
    });
  } catch (err) {
    console.error("[auth] GET /sesion:", err);
    return res.status(500).json({ autenticado: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/estado-sistema", async (req, res) => {
  const est = await consultarEstadoSistema(true);
  res.json({ ...est, esAccesoExterno: esPeticionExterna(req) });
});

// 2. LOGIN (Controla PIN, Sesión Única y 2FA)
router.post("/login", async (req, res) => {
  try {
    limpiarCodigosExpirados();
    const correoClean = String(req.body.correo || "").toLowerCase().trim();
    const pinClean = String(req.body.pin || "").trim();

    if (!correoClean || !pinClean) return res.status(400).json({ autenticado: false, mensaje: "Ingrese correo y clave." });
    if (correoClean.length > 254 || pinClean.length > MAX_PIN) {
      await registrarEventoAuditoria("LOGIN_FALLIDO", correoClean.slice(0, 150), "Motivo: CAMPOS_EXCEDEN_LONGITUD", req);
      return res.status(401).json({ autenticado: false, mensaje: MENSAJE_LOGIN_GENERICO });
    }

    const estadoApp = await consultarEstadoSistema();

    if (!estadoApp.accesoExternoActivo && esPeticionExterna(req)) {
      const detalleMotivo = estadoApp.motivoSuspensionActual ? " Motivo: " + estadoApp.motivoSuspensionActual : "";
      return res.status(503).json({
        autenticado: false,
        mantenimiento: true,
        accesoExternoSuspendido: true,
        mensaje: "⛔ El acceso externo al sistema se encuentra temporalmente suspendido por actualización." + detalleMotivo,
      });
    }

    if (estadoApp.mantenimiento === true) {
      return res.status(503).json({ autenticado: false, mantenimiento: true, mensaje: "⛔ SISTEMA EN MANTENIMIENTO." });
    }

    const result = await pool.query("SELECT * FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1 LIMIT 1", [correoClean]);
    const u = result.rows[0] || null;
    const pinGuardado = u ? String(u.pin || "").trim() : "";

    // bcrypt.compare SIEMPRE se ejecuta (contra el hash real o el ficticio) y ANTES de mirar el estado de
    // la cuenta: así correo inexistente, PIN incorrecto, suspendida y bloqueada tardan lo mismo. Ya no
    // existe comparación en texto plano: un PIN guardado sin hash bcrypt nunca es válido.
    const hashParaComparar = u && esHashBcrypt(pinGuardado) ? pinGuardado : HASH_FICTICIO;
    const t0Compare = process.hrtime.bigint();
    const pinCoincide = await bcrypt.compare(pinClean, hashParaComparar);
    const transcurridoMs = Number(process.hrtime.bigint() - t0Compare) / 1e6;
    if (bcrypt.getRounds(hashParaComparar) < BCRYPT_COSTO) {
      if (tiempoReferenciaCompareMs > transcurridoMs) await esperar(tiempoReferenciaCompareMs - transcurridoMs);
    } else {
      actualizarReferenciaCompare(transcurridoMs);
    }
    const pinValido = Boolean(u) && hashParaComparar === pinGuardado && pinCoincide;

    let motivoRechazo = null;
    if (!u) {
      motivoRechazo = "CORREO_INEXISTENTE";
    } else if (!esHashBcrypt(pinGuardado)) {
      motivoRechazo = "PIN_SIN_HASH_BCRYPT";
      console.warn(`[auth] El usuario ${correoClean} no tiene un PIN con hash bcrypt: debe restablecerse.`);
    } else if (!pinValido) {
      motivoRechazo = "PIN_INCORRECTO";
    }

    if (u) {
      if (u.bloqueado_hasta) {
        const hasta = new Date(u.bloqueado_hasta);
        if (hasta > new Date()) {
          if (!motivoRechazo) {
            const fmt = hasta.toLocaleString("es-MX", { timeZone: "America/Monterrey", dateStyle: "short", timeStyle: "short" });
            motivoRechazo = `CUENTA_BLOQUEADA hasta ${fmt}${u.motivo_bloqueo ? " (" + u.motivo_bloqueo + ")" : ""}`;
          } else {
            motivoRechazo += " | CUENTA_BLOQUEADA";
          }
        } else {
          await pool.query(
            "UPDATE usuarios SET bloqueado_hasta = NULL, motivo_bloqueo = NULL, estatus = CASE WHEN UPPER(TRIM(estatus)) = 'BLOQUEADO_TEMP' THEN 'ACTIVO' ELSE estatus END WHERE LOWER(TRIM(correo_usuario)) = $1",
            [correoClean]
          );
          u.bloqueado_hasta = null;
          u.motivo_bloqueo = null;
          if (String(u.estatus || "").toUpperCase() === "BLOQUEADO_TEMP") u.estatus = "ACTIVO";
        }
      }
      if (!motivoRechazo && String(u.estatus || "ACTIVO").trim().toUpperCase() !== "ACTIVO") {
        motivoRechazo = `CUENTA_SUSPENDIDA (estatus ${String(u.estatus).trim().toUpperCase()})`;
      }
    }

    if (motivoRechazo) {
      await registrarEventoAuditoria("LOGIN_FALLIDO", correoClean, `Motivo: ${motivoRechazo}`, req);
      return res.status(401).json({ autenticado: false, mensaje: MENSAJE_LOGIN_GENERICO });
    }

    // PIN correcto con hash de costo menor al actual: se re-hashea a BCRYPT_COSTO de forma transparente,
    // para que con el tiempo todas las cuentas tarden lo mismo que el hash ficticio.
    let pinHashActual = pinGuardado;
    if (bcrypt.getRounds(pinGuardado) < BCRYPT_COSTO) {
      pinHashActual = await bcrypt.hash(pinClean, BCRYPT_COSTO);
      await pool.query("UPDATE usuarios SET pin = $1 WHERE correo_usuario = $2", [pinHashActual, u.correo_usuario]);
    }

    // Sin rol válido asignado no hay acceso (nunca se asume SUPER_ADMIN ni se usa el área como rol).
    // Aquí el PIN ya es correcto, así que el mensaje específico no permite enumerar cuentas.
    const rolFinal = String(u.rol || "").trim().toUpperCase();
    if (!(await esRolValido(rolFinal))) {
      await registrarEventoAuditoria("LOGIN_DENEGADO_SIN_ROL", String(u.correo_usuario || correoClean), `Rol no válido: "${rolFinal || "(vacío)"}"`, req);
      return res.status(403).json({ autenticado: false, mensaje: "⛔ Su cuenta no tiene un rol válido asignado. Contacte al Administrador." });
    }
    const areaFinal = String(u.area || "TOTAL").trim().toUpperCase();
    const correoReal = String(u.correo_usuario).toLowerCase().trim();
    const nombreReal = u.nombre_usuario || "Usuario Registrado";

    const perms2faRol = await obtenerPermisosRol(rolFinal);
    const requiere2FA = perms2faRol.requiere2FA === true;

    if (requiere2FA && !esDispositivoConfiable(req, correoReal, pinHashActual)) {
      const codigo = generarCodigo6Digitos();
      codigosTemporales.set(`2FA:${correoReal}`, {
        code: codigo,
        expires: Date.now() + 5 * 60 * 1000,
        attempts: 0,
        userPayload: { correo: correoReal, nombre: nombreReal, rol: rolFinal, accesoArea: areaFinal, pinHash: pinHashActual },
      });

      // El código va solo en el cuerpo: el asunto se ve en notificaciones y vistas previas de bloqueo.
      await enviarCorreoInstitucional(
        correoReal,
        "Código de verificación de acceso - Sistema de Privilegios",
        `<h3 style="color:#0d6efd;">Verificación de Acceso (2FA)</h3>
         <p>Se ha solicitado acceso. Tu código de seguridad es:</p>
         <h2 style="letter-spacing:6px;color:#0d6efd;font-family:monospace;">${codigo}</h2>`
      );
      return res.json({ autenticado: false, requiere2FA: true, correo: correoReal, mensaje: "Se envió un código a su correo." });
    }

    await emitirSesion(res, req, correoReal); // revoca en BD cualquier sesión previa del usuario
    await registrarEventoAuditoria("LOGIN_EXITOSO", correoReal, `Inicio de sesión. Rol: ${rolFinal}`, req);

    return res.json({ autenticado: true, correo: correoReal, nombre: nombreReal, rol: rolFinal, accesoArea: areaFinal, modulosPermitidos: perms2faRol.modulosPermitidos, soloLectura: perms2faRol.soloLectura });
  } catch (error) {
    console.error("[auth] POST /login:", error);
    res.status(500).json({ autenticado: false, mensaje: "Error interno del servidor." });
  }
});

// 3. VERIFICAR 2FA Y EMITIR SESIÓN ÚNICA
router.post("/verificar-2fa", async (req, res) => {
  try {
    limpiarCodigosExpirados();
    const correoClean = String(req.body.correo || "").toLowerCase().trim();
    const codigoClean = String(req.body.codigo || "").trim();

    const est2fa = await consultarEstadoSistema();
    if (!est2fa.accesoExternoActivo && esPeticionExterna(req)) {
      return res.status(503).json({ autenticado: false, mantenimiento: true, accesoExternoSuspendido: true, mensaje: "⛔ El acceso externo al sistema se encuentra suspendido por actualización." });
    }
    const registro = codigosTemporales.get(`2FA:${correoClean}`);
    if (!registro) {
      await registrarEventoAuditoria("2FA_FALLIDO", correoClean.slice(0, 150), "Motivo: CODIGO_EXPIRADO_O_INEXISTENTE", req);
      return res.status(401).json({ autenticado: false, mensaje: "El código expiró o no existe." });
    }

    registro.attempts += 1;
    if (registro.attempts > 5 || !igualesSeguro(registro.code, codigoClean)) {
      if (registro.attempts > 5) {
        codigosTemporales.delete(`2FA:${correoClean}`);
        await registrarEventoAuditoria("2FA_FALLIDO", correoClean, "Motivo: BLOQUEO_POR_INTENTOS (más de 5 códigos incorrectos; código invalidado)", req);
      } else {
        await registrarEventoAuditoria("2FA_FALLIDO", correoClean, `Motivo: CODIGO_INCORRECTO (intento ${registro.attempts} de 5)`, req);
      }
      return res.status(401).json({ autenticado: false, mensaje: "Código incorrecto." });
    }

    codigosTemporales.delete(`2FA:${correoClean}`);
    const u = registro.userPayload;
    
    // Revalida el estado de la cuenta: pudo suspenderse o bloquearse durante los 5 min del código.
    sesiones.invalidarCacheUsuario(u.correo);
    if (sesiones.motivoUsuarioNoOperativo(await sesiones.obtenerEstadoUsuario(u.correo))) {
      await registrarEventoAuditoria("2FA_FALLIDO", u.correo, "Motivo: CUENTA_NO_OPERATIVA al verificar el código", req);
      return res.status(401).json({ autenticado: false, mensaje: MENSAJE_LOGIN_GENERICO });
    }

    await emitirSesion(res, req, u.correo); // revoca en BD cualquier sesión previa del usuario
    establecerDispositivoConfiable(res, req, u.correo, u.pinHash);

    await registrarEventoAuditoria("LOGIN_2FA_EXITOSO", u.correo, "Acceso verificado.", req);
    const perms2fa = await obtenerPermisosRol(u.rol);
    return res.json({ autenticado: true, correo: u.correo, nombre: u.nombre, rol: u.rol, accesoArea: u.accesoArea, modulosPermitidos: perms2fa.modulosPermitidos, soloLectura: perms2fa.soloLectura });
  } catch (error) {
    console.error("[auth] POST /verificar-2fa:", error);
    res.status(500).json({ autenticado: false, mensaje: "Error interno del servidor." });
  }
});

// 4. RECUPERACIÓN DE CLAVE COMPLETA
router.post("/recuperar-solicitar", async (req, res) => {
  try {
    limpiarCodigosExpirados();
    const correoClean = String(req.body.correo || "").toLowerCase().trim();
    if (!esCorreoValido(correoClean)) return res.status(400).json({ exito: false, mensaje: "Correo inválido." });

    const result = await pool.query("SELECT correo_usuario, nombre_usuario FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1 AND UPPER(TRIM(estatus)) = 'ACTIVO' LIMIT 1", [correoClean]);

    if (result.rows.length > 0) {
      const u = result.rows[0];
      const codigo = generarCodigo6Digitos();
      codigosTemporales.set(`REC:${correoClean}`, { code: codigo, expires: Date.now() + 10 * 60 * 1000, attempts: 0 });

      await enviarCorreoInstitucional(
        correoClean,
        "Recuperación de clave de acceso - Sistema de Privilegios",
        `<h3 style="color:#0d6efd;">Restablecimiento de Clave</h3>
         <p>Hola <strong>${u.nombre_usuario}</strong>,</p>
         <p>CÓDIGO DE RECUPERACIÓN (Válido por 10 min):</p>
         <h2 style="letter-spacing:6px;color:#664d03;font-family:monospace;">${codigo}</h2>`
      );
      await registrarEventoAuditoria("RECUPERACION_CLAVE_SOLICITADA", correoClean, "Código de recuperación enviado.", req);
    }
    res.json({ exito: true, mensaje: "Si el correo está registrado, recibirá instrucciones en unos segundos." });
  } catch (error) {
    console.error("[auth] POST /recuperar-solicitar:", error);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/recuperar-confirmar", async (req, res) => {
  try {
    limpiarCodigosExpirados();
    const correoClean = String(req.body.correo || "").toLowerCase().trim();
    const codigoClean = String(req.body.codigo || "").trim();
    const nuevoPin = String(req.body.nuevoPin || "").trim();

    if (nuevoPin.length < 6) return res.status(400).json({ exito: false, mensaje: "La clave debe tener al menos 6 caracteres." });
    if (nuevoPin.length > MAX_PIN) return res.status(400).json({ exito: false, mensaje: `La clave no puede exceder ${MAX_PIN} caracteres.` });

    const registro = codigosTemporales.get(`REC:${correoClean}`);
    if (!registro) {
      await registrarEventoAuditoria("RECUPERACION_FALLIDA", correoClean.slice(0, 150), "Motivo: CODIGO_EXPIRADO_O_INEXISTENTE", req);
      return res.status(401).json({ exito: false, mensaje: "El código expiró o no es válido." });
    }

    registro.attempts += 1;
    if (registro.attempts > 5 || !igualesSeguro(registro.code, codigoClean)) {
      if (registro.attempts > 5) codigosTemporales.delete(`REC:${correoClean}`);
      await registrarEventoAuditoria(
        "RECUPERACION_FALLIDA",
        correoClean,
        registro.attempts > 5 ? "Motivo: BLOQUEO_POR_INTENTOS (código invalidado)" : `Motivo: CODIGO_INCORRECTO (intento ${registro.attempts} de 5)`,
        req
      );
      return res.status(401).json({ exito: false, mensaje: "Código incorrecto." });
    }

    const hashNuevo = await bcrypt.hash(nuevoPin, BCRYPT_COSTO);
    const upd = await pool.query(
      "UPDATE usuarios SET pin = $1 WHERE LOWER(TRIM(correo_usuario)) = $2 RETURNING nombre_usuario",
      [hashNuevo, correoClean]
    );
    codigosTemporales.delete(`REC:${correoClean}`);

    // Revocar en BD todas las sesiones abiertas tras el cambio de clave.
    const revocadas = await sesiones.revocarSesionesUsuario(correoClean, "CAMBIO_PIN");

    await registrarEventoAuditoria("CLAVE_RESTABLECIDA", correoClean, `El usuario restableció su clave. Sesiones revocadas: ${revocadas}.`, req);
    if (upd.rows.length) await notificarCambioPin(correoClean, upd.rows[0].nombre_usuario, "restablecida mediante el código de recuperación enviado a su correo");
    res.json({ exito: true, mensaje: "Clave actualizada con éxito. Inicie sesión." });
  } catch (error) {
    console.error("[auth] POST /recuperar-confirmar:", error);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// 5. CERRAR SESIÓN: revoca la sesión en BD (la misma cookie deja de valer aunque se reenvíe).
router.post("/logout", async (req, res) => {
  limpiarCookieSesion(res);
  const token = leerCookieAuth(req, COOKIE_NAME);
  if (token) {
    try {
      // Firma verificada; se acepta un JWT caducado solo para poder marcar su sesión como revocada.
      const datos = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"], ignoreExpiration: true });
      if (datos && datos.sessionId && (await sesiones.revocarSesion(String(datos.sessionId), "LOGOUT"))) {
        await registrarEventoAuditoria("LOGOUT", String(datos.correo || ""), "Cierre de sesión.", req);
      }
    } catch (e) {
      /* token inválido o error de BD: la cookie ya se borró */
    }
  }
  res.json({ exito: true });
});

router.post("/bloqueo", async (req, res) => { res.json({ exito: true }); });

module.exports = {
  router,
  JWT_SECRET,
  COOKIE_NAME,
  autenticarPeticion,
  limpiarCookieSesion,
  notificarCambioPin,
  obtenerPermisosRol,
  consultarEstadoSistema,
  invalidarCacheEstadoSistema,
  esPeticionExterna,
};
