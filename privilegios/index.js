const express = require("express");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const { pool } = require("./db");
const { router: authRouter, JWT_SECRET, COOKIE_NAME, sesionesActivas, bloqueosActivas, consultarEstadoSistema, esPeticionExterna } = require("./routes/auth");
const { exigirPermiso, operadorDe, registrarBitacoraAuditoria, registrarEventoSeguridad } = require("./lib/autorizacion");
const medicosRouter = require("./routes/medicos");
const comiteRouter = require("./routes/comite");
const preregistroRouter = require("./routes/preregistro");
const portalRouter = require("./routes/portal");
const adminRouter = require("./routes/admin");
const { iniciarCronJobs, ejecutarRobotVigilanciaDiaria } = require("./robot");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const VIEWS_DIR = path.join(__dirname, "views");
const EXPEDIENTES_DIR = path.join(__dirname, "expedientes");

// trust proxy desde TRUST_PROXY (por defecto false). Sin proxy delante, confiar en X-Forwarded-For
// permitiría falsificar req.ip y evadir el rate limiting por IP.
//   ""/"false" -> false | "true" -> true | "loopback"/"uniquelocal"/IPs/CIDR separados por coma | "1","2"... -> saltos
function resolverTrustProxy(valor) {
  const v = String(valor == null ? "" : valor).trim();
  if (v === "" || v.toLowerCase() === "false" || v === "0") return false;
  if (v.toLowerCase() === "true") return true;
  if (/^\d+$/.test(v)) return Number(v);
  return v.split(",").map((s) => s.trim()).filter(Boolean);
}
app.set("trust proxy", resolverTrustProxy(process.env.TRUST_PROXY));
app.use(helmet({ contentSecurityPolicy: false, crossOriginOpenerPolicy: false }));
app.use(cors());
// Límite del cuerpo (Controles 6 y 18): 1 MB por defecto. Solo las rutas que reciben archivos en Base64
// tienen un límite mayor (Base64 ocupa ~4/3 del binario):
//   - un archivo de hasta 20 MB (lib/subidas.js) -> 30 MB de cuerpo
//   - PDF de expediente completo para la IA, hasta 38 MB en View_Auditoria -> 55 MB de cuerpo
// Un cuerpo mayor se corta en el parser con 413 antes de llegar a la lógica de la ruta.
const LIMITE_CUERPO_DEFECTO = "1mb";
const LIMITES_CUERPO_POR_RUTA = [
  { re: /^\/api\/ia\/(procesar-expediente-completo|reseparar-paginas)$/, limite: "55mb" },
  { re: /^\/api\/ia\/extraer-documento$/, limite: "30mb" },
  { re: /^\/api\/medicos\/[^/]+\/renovar-certificado$/, limite: "30mb" },
  { re: /^\/api\/medicos\/auditoria\/guardar(-documento)?$/, limite: "30mb" },
  { re: /^\/api\/preregistro\/expediente\/subir-archivo$/, limite: "30mb" },
  // Listado del padrón para generar el PDF (sin archivos, pero puede incluir cientos de filas).
  { re: /^\/api\/medicos\/pdf\/listado$/, limite: "5mb" },
];
const parsersJson = new Map();
const parsersUrlencoded = new Map();
function parserPara(mapa, crear, limite) {
  if (!mapa.has(limite)) mapa.set(limite, crear(limite));
  return mapa.get(limite);
}
function limiteCuerpoDe(req) {
  const ruta = req.path;
  const regla = LIMITES_CUERPO_POR_RUTA.find((r) => r.re.test(ruta));
  return regla ? regla.limite : LIMITE_CUERPO_DEFECTO;
}
app.use((req, res, next) => parserPara(parsersJson, (limit) => express.json({ limit }), limiteCuerpoDe(req))(req, res, next));
app.use((req, res, next) =>
  parserPara(parsersUrlencoded, (limit) => express.urlencoded({ extended: true, limit }), limiteCuerpoDe(req))(req, res, next)
);

// Respuesta 429 del rate limiter: se registra en bitacora_accesos solo la PRIMERA petición rechazada de
// cada ventana (req.rateLimit.used === limit + 1), para no inundar la bitácora durante un ataque.
function manejadorLimite(nombre) {
  return (req, res, next, options) => {
    const info = req.rateLimit || {};
    if (info.used === Number(info.limit) + 1) {
      const correo = String((req.body && req.body.correo) || "").toLowerCase().trim().slice(0, 150);
      registrarEventoSeguridad(
        "RATE_LIMIT_429",
        req,
        `Limitador: ${nombre} | ${info.limit} peticiones por ventana excedidas (bloqueo temporal automático)`,
        correo || undefined
      );
    }
    res.status(options.statusCode).json(options.message);
  };
}

const authLimiter = rateLimit({
  handler: manejadorLimite("auth-ip"),
  windowMs: 3 * 60 * 1000,
  max: 20,
  skipSuccessfulRequests: true,
  message: { autenticado: false, exito: false, mensaje: "Demasiados intentos de seguridad. Intente de nuevo en 3 minutos." },
  standardHeaders: true,
  legacyHeaders: false,
});

// Límites por cuenta (correo), además de por IP: frenan la fuerza bruta distribuida sobre PIN y códigos.
// Los fallos de login/2FA/recuperación responden 4xx, así que skipSuccessfulRequests solo cuenta fallos.
const correoDeLaPeticion = (req) => String((req.body && req.body.correo) || "").toLowerCase().trim();
const cuentaLimiter = rateLimit({
  handler: manejadorLimite("auth-cuenta"),
  windowMs: 15 * 60 * 1000,
  max: 10,
  skipSuccessfulRequests: true,
  keyGenerator: (req) => "cuenta:" + correoDeLaPeticion(req),
  skip: (req) => !correoDeLaPeticion(req),
  message: { autenticado: false, exito: false, mensaje: "Demasiados intentos fallidos para esta cuenta. Intente de nuevo en 15 minutos." },
  standardHeaders: true,
  legacyHeaders: false,
});
// recuperar-solicitar siempre responde 200 (no revela si la cuenta existe): se cuentan todas las peticiones.
const recuperacionIpLimiter = rateLimit({
  handler: manejadorLimite("recuperacion-ip"),
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: { exito: false, mensaje: "Demasiadas solicitudes de recuperación. Intente de nuevo en 15 minutos." },
  standardHeaders: true,
  legacyHeaders: false,
});
const recuperacionCuentaLimiter = rateLimit({
  handler: manejadorLimite("recuperacion-cuenta"),
  windowMs: 15 * 60 * 1000,
  max: 3,
  keyGenerator: (req) => "recuperacion:" + correoDeLaPeticion(req),
  skip: (req) => !correoDeLaPeticion(req),
  message: { exito: false, mensaje: "Ya se enviaron varios códigos a esta cuenta. Intente de nuevo en 15 minutos." },
  standardHeaders: true,
  legacyHeaders: false,
});

function leerCookie(req, nombre) {
  const raw = req.headers.cookie;
  if (!raw) return null;
  for (const parte of raw.split(";")) {
    const [k, ...v] = parte.trim().split("=");
    if (k === nombre) return decodeURIComponent(v.join("="));
  }
  return null;
}

// 🛡️ MIDDLEWARE: PROTECCIÓN Y SESIÓN ÚNICA ESTRICTA
function verificarJWT(req, res, next) {
  const authHeader = req.headers.authorization;
  const token =
    leerCookie(req, COOKIE_NAME) ||
    (authHeader && authHeader.split(" ")[1]) ||
    req.query.token;

  if (!token) {
    return res.status(401).json({ exito: false, mensaje: "Acceso denegado: Sesión no iniciada." });
  }

  jwt.verify(token, JWT_SECRET, async (err, user) => {
    if (err) {
      return res.status(403).json({ exito: false, mensaje: "Sesión expirada o token inválido." });
    }
    
    // Validar bloqueo activo y Sesión Única Estricta
    if (user.correo) {
      const blq = bloqueosActivas.get(user.correo);
      if (blq && blq.hasta > Date.now()) {
        sesionesActivas.delete(user.correo);
        res.clearCookie(COOKIE_NAME, { path: "/" });
        return res.status(403).json({ exito: false, mensaje: "CUENTA_BLOQUEADA_TEMPORALMENTE" });
      }
      if (user.sessionId) {
        const activeId = sesionesActivas.get(user.correo);
        if (activeId && activeId !== user.sessionId) {
          res.clearCookie(COOKIE_NAME, { path: "/" });
          return res.status(403).json({ exito: false, mensaje: "DUPLICATED_SESSION" });
        }
        if (!activeId) sesionesActivas.set(user.correo, user.sessionId);
      }
    }

    const estApi = await consultarEstadoSistema();
    if (!estApi.accesoExternoActivo && esPeticionExterna(req)) {
      if (user.correo) sesionesActivas.delete(user.correo);
      res.clearCookie(COOKIE_NAME, { path: "/" });
      return res.status(403).json({ exito: false, mensaje: "ACCESO_EXTERNO_SUSPENDIDO" });
    }
    req.usuarioSesion = user;
    req.tokenActivo = token;
    next();
  });
}

app.use(express.static(path.join(__dirname, "public")));
app.use("/api/auth/login", authLimiter, cuentaLimiter);
app.use("/api/auth/verificar-2fa", authLimiter, cuentaLimiter);
app.use("/api/auth/recuperar-solicitar", recuperacionIpLimiter, recuperacionCuentaLimiter);
app.use("/api/auth/recuperar-confirmar", authLimiter, cuentaLimiter);

function renderizarVistaGAS(nombreArchivo) {
  const candidatos = fs.existsSync(VIEWS_DIR) ? fs.readdirSync(VIEWS_DIR) : [];
  const resolverArchivo = (nombre) => {
    const limpio = nombre.replace(/\.html$/i, "");
    const match = candidatos.find((f) => f.toLowerCase() === `${limpio.toLowerCase()}.html`);
    if (!match) return null;
    return fs.readFileSync(path.join(VIEWS_DIR, match), "utf8");
  };

  let html = resolverArchivo(nombreArchivo);
  if (!html) return `<h1>Falta vista ${nombreArchivo}</h1>`;

  let iteraciones = 0;
  while (/<\?!=\s*include\(['"]([^'"]+)['"]\);?\s*\?>/.test(html) && iteraciones < 10) {
    html = html.replace(/<\?!=\s*include\(['"]([^'"]+)['"]\);?\s*\?>/g, (_, incName) => {
      const contenido = resolverArchivo(incName);
      return contenido !== null ? contenido : `<!-- Falta componente: ${incName}.html -->`;
    });
    iteraciones++;
  }

  const scriptsInyectados = '  <script src="/api-bridge.js"></script>\n  <script src="/auth-2fa-ui.js"></script>\n</head>';
  if (html.includes("</head>")) {
    html = html.replace("</head>", scriptsInyectados);
  }
  return html;
}

app.get("/", (req, res) => res.send(renderizarVistaGAS("Index")));
app.get("/preregistro.html", (req, res) => res.send(renderizarVistaGAS("Form_Preregistro")));

// IA: Creación de Expediente, Auditoría y renovación en Consulta. Los POST (procesamiento) rechazan
// roles de solo lectura; GET /estado solo exige el módulo.
app.use("/api/ia", verificarJWT, exigirPermiso("ia", { escritura: "mutaciones" }), require("./routes/ia"));

// Healthcheck mínimo: no revela nombre de BD, configuración ni errores internos.
app.get("/api/estado", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true });
  } catch (err) {
    console.error("[index] GET /api/estado: fallo de BD:", err);
    res.status(503).json({ ok: false });
  }
});

// Visor de expedientes protegido: documentos completos solo para roles con módulo de expedientes
// (CONSULTA y DEP-* quedan fuera). Cada listado y descarga queda en bitacora_auditoria.
const exigirLecturaExpedientes = exigirPermiso("expedientesLectura");
app.get("/expedientes/:carpeta", verificarJWT, exigirLecturaExpedientes, (req, res, next) => {
  const carpetaSeguro = path.basename(req.params.carpeta);
  const rutaCarpeta = path.join(EXPEDIENTES_DIR, carpetaSeguro);
  if (!fs.existsSync(rutaCarpeta) || !fs.statSync(rutaCarpeta).isDirectory()) return next();

  const listarArchivos = (dir, rel = "") => {
    let items = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        items = items.concat(listarArchivos(fullPath, relPath));
      } else {
        const encodedSub = relPath.split("/").map(encodeURIComponent).join("/");
        items.push({
          nombre: relPath,
          url: `/expedientes/${encodeURIComponent(carpetaSeguro)}/${encodedSub}?token=${encodeURIComponent(req.tokenActivo)}`,
        });
      }
    }
    return items;
  };

  const archivos = listarArchivos(rutaCarpeta);
  registrarBitacoraAuditoria("LISTADO_EXPEDIENTE", operadorDe(req), `Carpeta: ${carpetaSeguro} (${archivos.length} archivos)`);
  const filas = archivos.length
    ? archivos.map((a) => `<li><a href="${a.url}" target="_blank">📄 ${a.nombre}</a></li>`).join("")
    : "<li><em>Esta carpeta aún no contiene documentos PDF.</em></li>";

  res.send(`<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>${carpetaSeguro}</title>
    <style>body{font-family:sans-serif;background:#f4f6f9;padding:30px;} .box{max-width:750px;margin:auto;background:#fff;padding:25px;border-radius:8px;box-shadow:0 2px 10px rgba(0,0,0,.08);} li{padding:8px 0;border-bottom:1px solid #eee;} a{text-decoration:none;color:#0d6efd;font-weight:bold;}</style>
    </head><body><div class="box"><h3>📂 Expediente Digital: ${carpetaSeguro}</h3><ul>${filas}</ul></div></body></html>`);
});

function registrarDescargaExpediente(req, res, next) {
  if (req.method === "GET" || req.method === "HEAD") {
    let ruta = req.path;
    try { ruta = decodeURIComponent(req.path); } catch (e) { /* ruta mal codificada: se registra tal cual */ }
    const archivo = path.join(EXPEDIENTES_DIR, path.normalize(ruta));
    if (archivo.startsWith(EXPEDIENTES_DIR + path.sep) && fs.existsSync(archivo) && fs.statSync(archivo).isFile()) {
      registrarBitacoraAuditoria("DESCARGA_EXPEDIENTE", operadorDe(req), `Archivo: ${ruta}`);
    }
  }
  next();
}
app.use("/expedientes", verificarJWT, exigirLecturaExpedientes, registrarDescargaExpediente, express.static(EXPEDIENTES_DIR));

app.use("/api/auth", authRouter);
// Migración SGC (solo panel Admin): módulo admin; POST /resolver rechaza solo lectura.
app.use("/api/migracion-sgc", verificarJWT, exigirPermiso("admin", { escritura: "mutaciones" }), require("./routes/candidatos_sgc"));
// Médicos: el permiso se aplica ruta por ruta en routes/medicos.js (lecturas por área, escrituras por módulo).
app.use("/api/medicos", verificarJWT, medicosRouter);
// Comité: módulo comite; POST/PUT/PATCH/DELETE (dictamen, programar, cancelar...) rechazan solo lectura.
app.use("/api/comite", verificarJWT, exigirPermiso("comite", { escritura: "mutaciones" }), comiteRouter);
const publicPreregLimiter = rateLimit({
  handler: manejadorLimite("preregistro-publico"),
  windowMs: 5 * 60 * 1000,
  max: 15,
  message: { valido: false, exito: false, mensaje: "Demasiados intentos. Intente nuevamente en 5 minutos." },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use("/api/preregistro/verificar-token", publicPreregLimiter);
app.use("/api/preregistro/guardar", publicPreregLimiter);
const exigirPreregistroInterno = exigirPermiso("preregistro", { escritura: "mutaciones" });
app.use(
  "/api/preregistro",
  (req, res, next) => {
    const rutasPublicas = ["/verificar-token", "/catalogos", "/guardar"];
    if (rutasPublicas.includes(req.path)) {
      const tok = leerCookie(req, COOKIE_NAME);
      if (tok) {
        try {
          req.usuarioSesion = jwt.verify(tok, JWT_SECRET);
        } catch (e) {}
      }
      return next();
    }
    // Rutas internas (invitaciones, ventanilla, creación de expediente): sesión + módulo; las
    // mutaciones rechazan solo lectura.
    return verificarJWT(req, res, () => exigirPreregistroInterno(req, res, next));
  },
  preregistroRouter
);
// Todas las rutas del portal se usan desde la app autenticada (pestañas Portal del Médico,
// Consulta y Jefaturas); el permiso por módulo se valida en cada ruta de routes/portal.js.
app.use("/api/portal", verificarJWT, portalRouter);
app.use("/api/admin", verificarJWT, exigirPermiso("admin", { escritura: "mutaciones" }), adminRouter);

app.post("/api/robot/ejecutar", verificarJWT, exigirPermiso("admin", { escritura: true }), async (req, res) => {
  try {
    const resultado = await ejecutarRobotVigilanciaDiaria(req.body.enviarCorreo !== false);
    res.json(resultado);
  } catch (err) {
    console.error("[index] POST /api/robot/ejecutar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// Manejador global de errores (debe ir después de todas las rutas). Sustituye la página HTML con
// traza de pila de Express por JSON limpio; el detalle completo queda solo en el log del servidor.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = Number(err && (err.status || err.statusCode)) || 500;

  // JSON mal formado (body-parser): 400 sin trazas.
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ exito: false, mensaje: "Solicitud con JSON mal formado." });
  }
  // Cuerpo mayor que el límite de express.json/urlencoded.
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({ exito: false, mensaje: "La solicitud excede el tamaño máximo permitido." });
  }
  // Otros 4xx de body-parser (charset/encoding no soportado, etc.): mensaje genérico de solicitud.
  if (status >= 400 && status < 500 && err && err.expose) {
    return res.status(status).json({ exito: false, mensaje: "Solicitud inválida." });
  }

  console.error(`[index] Error no controlado en ${req.method} ${req.originalUrl}:`, err);
  return res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
});

iniciarCronJobs();

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Servidor Node Seguro (Sesión Única Estricta) corriendo en el puerto ${PORT}`);
});
