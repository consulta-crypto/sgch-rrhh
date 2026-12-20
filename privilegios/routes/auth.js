const express = require("express");
const router = express.Router();
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const { pool, registrarEventoAuditoria, registrarCambioExpediente } = require("../db");
const { enviarCorreoInstitucional } = require("../mailer");
const { esCorreoValido } = require("../lib/validacion");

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
const sesionesActivas = new Map();
const bloqueosActivas = new Map(); // NUEVO: Control de sesión única por usuario

function limpiarCodigosExpirados() {
  const ahora = Date.now();
  for (const [key, val] of codigosTemporales.entries()) {
    if (val.expires <= ahora) codigosTemporales.delete(key);
  }
}

function generarCodigo6Digitos() {
  return String(crypto.randomInt(100000, 1000000));
}

function generarSessionId() {
  return crypto.randomBytes(32).toString("hex");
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
    maxAge: 8 * 60 * 60 * 1000,
    path: "/",
  });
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

// 1. ENDPOINT DE SESIÓN (Restaura la sesión y valida que no haya otro dispositivo activo)
router.get("/sesion", (req, res) => {
  const raw = req.headers.cookie || "";
  let token = null;
  for (const parte of raw.split(";")) {
    const [k, ...v] = parte.trim().split("=");
    if (k === COOKIE_NAME) token = decodeURIComponent(v.join("="));
  }
  if (!token && req.headers.authorization) token = req.headers.authorization.split(" ")[1];
  if (!token) return res.json({ autenticado: false });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.json({ autenticado: false });

    consultarEstadoSistema().then((estApp) => {
      if (!estApp.accesoExternoActivo && esPeticionExterna(req)) {
        sesionesActivas.delete(user.correo);
        res.clearCookie(COOKIE_NAME, { path: "/" });
        return res.json({ autenticado: false, mantenimiento: true, accesoExternoSuspendido: true, mensaje: "Acceso externo suspendido por actualización." });
      }
      continuarValidacionSesion();
    });
    return;
    function continuarValidacionSesion() {
    const activeId = sesionesActivas.get(user.correo);
    if (activeId && activeId !== user.sessionId) return res.json({ autenticado: false });
    if (!activeId) sesionesActivas.set(user.correo, user.sessionId);

    pool.query("SELECT nombre_usuario, estatus, rol, area, bloqueado_hasta FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1", [user.correo])
      .then(async (r) => {
        if (r.rows.length > 0) {
          const uRow = r.rows[0];
          if (uRow.bloqueado_hasta && new Date(uRow.bloqueado_hasta) > new Date()) {
            sesionesActivas.delete(user.correo);
            return res.json({ autenticado: false, mensaje: "Cuenta bloqueada temporalmente." });
          }
          if (String(uRow.estatus || "ACTIVO").trim().toUpperCase() !== "ACTIVO") {
            sesionesActivas.delete(user.correo);
            return res.json({ autenticado: false, mensaje: "Cuenta suspendida." });
          }
          const rolActual = String(uRow.rol || uRow.area || user.rol || "").trim().toUpperCase();
          const areaActual = String(uRow.area || user.area || "TOTAL").trim().toUpperCase();
          const perms = await obtenerPermisosRol(rolActual);
          return res.json({
            autenticado: true,
            token,
            correo: user.correo,
            rol: rolActual,
            accesoArea: areaActual,
            nombre: uRow.nombre_usuario || "Usuario",
            modulosPermitidos: perms.modulosPermitidos,
            soloLectura: perms.soloLectura,
          });
        }
        const permsDef = await obtenerPermisosRol(user.rol);
        res.json({ autenticado: true, correo: user.correo, rol: user.rol, accesoArea: user.area, nombre: "Usuario", modulosPermitidos: permsDef.modulosPermitidos, soloLectura: permsDef.soloLectura });
      })
      .catch(async () => {
        const permsDef = await obtenerPermisosRol(user.rol);
        res.json({ autenticado: true, correo: user.correo, rol: user.rol, accesoArea: user.area, nombre: "Usuario", modulosPermitidos: permsDef.modulosPermitidos, soloLectura: permsDef.soloLectura });
      });
    }
  });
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

      await enviarCorreoInstitucional(
        correoReal,
        `Código de Seguridad (${codigo}) - Sistema de Privilegios`,
        `<h3 style="color:#0d6efd;">Verificación de Acceso (2FA)</h3>
         <p>Se ha solicitado acceso. Tu código de seguridad es:</p>
         <h2 style="letter-spacing:6px;color:#0d6efd;font-family:monospace;">${codigo}</h2>`
      );
      return res.json({ autenticado: false, requiere2FA: true, correo: correoReal, mensaje: "Se envió un código a su correo." });
    }

    const sessionId = generarSessionId();
    sesionesActivas.set(correoReal, sessionId); // Invalida cualquier sesión previa
    const token = jwt.sign({ correo: correoReal, rol: rolFinal, area: areaFinal, sessionId }, JWT_SECRET, { expiresIn: "8h" });
    establecerCookieSesion(res, token, req);
    await registrarEventoAuditoria("LOGIN_EXITOSO", correoReal, `Inicio de sesión. Rol: ${rolFinal}`, req);

    return res.json({ autenticado: true, token, correo: correoReal, nombre: nombreReal, rol: rolFinal, accesoArea: areaFinal, modulosPermitidos: perms2faRol.modulosPermitidos, soloLectura: perms2faRol.soloLectura });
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
    
    const sessionId = generarSessionId();
    sesionesActivas.set(u.correo, sessionId); // Cierra sesiones en otros navegadores
    const token = jwt.sign({ correo: u.correo, rol: u.rol, area: u.accesoArea, sessionId }, JWT_SECRET, { expiresIn: "8h" });
    
    establecerCookieSesion(res, token, req);
    establecerDispositivoConfiable(res, req, u.correo, u.pinHash);

    await registrarEventoAuditoria("LOGIN_2FA_EXITOSO", u.correo, "Acceso verificado.", req);
    const perms2fa = await obtenerPermisosRol(u.rol);
    return res.json({ autenticado: true, token, correo: u.correo, nombre: u.nombre, rol: u.rol, accesoArea: u.accesoArea, modulosPermitidos: perms2fa.modulosPermitidos, soloLectura: perms2fa.soloLectura });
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
        `Recuperación de Clave (${codigo})`,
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
    await pool.query("UPDATE usuarios SET pin = $1 WHERE LOWER(TRIM(correo_usuario)) = $2", [hashNuevo, correoClean]);
    codigosTemporales.delete(`REC:${correoClean}`);
    
    // Invalidar sesiones activas tras cambio de clave
    sesionesActivas.delete(correoClean);

    await registrarEventoAuditoria("CLAVE_RESTABLECIDA", correoClean, "El usuario restableció su clave.", req);
    res.json({ exito: true, mensaje: "Clave actualizada con éxito. Inicie sesión." });
  } catch (error) {
    console.error("[auth] POST /recuperar-confirmar:", error);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// 5. CERRAR SESIÓN
router.post("/logout", async (req, res) => {
  res.clearCookie(COOKIE_NAME, { path: "/" });
  
  // Extraer token para identificar usuario y eliminar su sesión en memoria
  const raw = req.headers.cookie || "";
  let token = null;
  for (const parte of raw.split(";")) {
    const [k, ...v] = parte.trim().split("=");
    if (k === COOKIE_NAME) token = decodeURIComponent(v.join("="));
  }
  if (token) {
    jwt.verify(token, JWT_SECRET, (err, user) => {
      if (!err && user && user.correo) sesionesActivas.delete(user.correo);
    });
  }
  res.json({ exito: true });
});

router.post("/bloqueo", async (req, res) => { res.json({ exito: true }); });

module.exports = { router, JWT_SECRET, COOKIE_NAME, sesionesActivas, bloqueosActivas, obtenerPermisosRol, consultarEstadoSistema, invalidarCacheEstadoSistema, esPeticionExterna };
