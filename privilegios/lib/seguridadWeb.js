// Seguridad de navegador (Lote 4): CORS con lista blanca, protección CSRF por Origin/Referer, cabeceras
// de seguridad y Content-Security-Policy en modo Report-Only.
const cors = require("cors");
const helmet = require("helmet");
const { ENABLE_HSTS } = require("./config");

// ---- Orígenes permitidos ----------------------------------------------------------------------------
// ALLOWED_ORIGINS: lista separada por comas de orígenes completos (esquema://host[:puerto]).
// Sin la variable se usan los orígenes de desarrollo. El mismo origen (Host de la petición) siempre vale.
const ORIGENES_DEV = ["http://localhost:4102", "http://localhost:4103", "http://100.108.185.116:4102"];

function normalizarOrigen(valor) {
  try {
    const u = new URL(String(valor || "").trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.origin; // minúsculas, sin ruta ni barra final, sin puerto por defecto
  } catch (e) {
    return null;
  }
}

const listaEnv = String(process.env.ALLOWED_ORIGINS || "").trim();
const ORIGENES_PERMITIDOS = new Set(
  (listaEnv ? listaEnv.split(",") : ORIGENES_DEV).map(normalizarOrigen).filter(Boolean)
);
if (!listaEnv) {
  console.warn(`[seguridad] ALLOWED_ORIGINS no definida: se usan los orígenes de desarrollo (${[...ORIGENES_PERMITIDOS].join(", ")}).`);
}

// Mismo origen: el host[:puerto] del Origin coincide con la cabecera Host. El navegador fija Host según
// el destino real, de modo que una página de otro sitio no puede hacerlo coincidir. Se compara sin
// esquema porque detrás de un proxy TLS req.protocol puede no reflejar https.
function esMismoOrigen(origen, req) {
  try {
    const host = String(req.headers.host || "").toLowerCase();
    return Boolean(host) && new URL(origen).host.toLowerCase() === host;
  } catch (e) {
    return false;
  }
}

function esOrigenPermitido(origen, req) {
  const o = normalizarOrigen(origen);
  if (!o) return false;
  return ORIGENES_PERMITIDOS.has(o) || esMismoOrigen(o, req);
}

// ---- CORS -------------------------------------------------------------------------------------------
// Solo los orígenes permitidos reciben Access-Control-Allow-Origin (con credenciales). Al resto no se le
// devuelve ninguna cabecera CORS: el navegador bloquea la lectura de la respuesta. Sin Origin (navegación
// directa, curl) la petición sigue su curso normal.
const corsListaBlanca = cors((req, cb) => {
  const origen = req.headers.origin;
  if (origen && esOrigenPermitido(origen, req)) {
    return cb(null, {
      origin: true,
      credentials: true,
      methods: ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
      allowedHeaders: ["Content-Type", "x-usuario-operador"],
      maxAge: 600,
    });
  }
  return cb(null, { origin: false });
});

// ---- CSRF -------------------------------------------------------------------------------------------
// Toda petición POST/PUT/PATCH/DELETE debe venir del mismo origen o de uno permitido, según Origin o, si
// falta, Referer. Los navegadores envían Origin en todo POST de fetch o formulario, así que un ataque CSRF
// siempre lo trae; las peticiones sin Origin ni Referer (clientes no navegador) no llevan la cookie de
// sesión de una víctima y se dejan pasar. Origin "null" (iframe sandbox, file://) se rechaza.
const METODOS_MUTABLES = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const RUTAS_EXENTAS_CSRF = new Set(["/api/csp-report"]);

function crearProteccionCsrf(registrarEventoSeguridad) {
  return function proteccionCsrf(req, res, next) {
    if (!METODOS_MUTABLES.has(req.method) || RUTAS_EXENTAS_CSRF.has(req.path)) return next();
    const origin = req.headers.origin;
    const referer = req.headers.referer;
    let fuente = null;
    let cabecera = null;
    if (origin !== undefined) {
      fuente = origin;
      cabecera = "Origin";
    } else if (referer) {
      fuente = referer;
      cabecera = "Referer";
    } else {
      return next();
    }
    if (esOrigenPermitido(fuente, req)) return next();

    const valor = String(fuente).slice(0, 200);
    registrarEventoSeguridad("CSRF_ORIGEN_RECHAZADO", req, `${cabecera} no autorizado: ${valor}`);
    return res.status(403).json({ exito: false, mensaje: "Origen no autorizado." });
  };
}

// ---- Cabeceras de seguridad ----------------------------------------------------------------------------
// CSP en Report-Only: no bloquea nada todavía. Mantiene 'unsafe-inline' en script-src/style-src porque las
// vistas aún usan <script> inline, onclick y style=; las violaciones de lo demás (scripts de otros
// dominios, object/embed, base, framing) llegan a /api/csp-report para revisarlas antes de pasar a CSP
// obligatoria.
const CDN = "https://cdn.jsdelivr.net";
const cabecerasHelmet = helmet({
  contentSecurityPolicy: {
    useDefaults: false,
    reportOnly: true,
    directives: {
      "default-src": ["'self'"],
      "script-src": ["'self'", "'unsafe-inline'", CDN],
      "style-src": ["'self'", "'unsafe-inline'", CDN],
      "img-src": ["'self'", "data:", "blob:"],
      "font-src": ["'self'", "data:", CDN],
      "connect-src": ["'self'"],
      // Los PDFs se abren en pestaña nueva (blob: o /expedientes), nunca en iframe/embed.
      "frame-src": ["'self'", "blob:"],
      "frame-ancestors": ["'none'"],
      "object-src": ["'none'"],
      "base-uri": ["'self'"],
      "form-action": ["'self'"],
      "report-uri": ["/api/csp-report"],
    },
  },
  crossOriginOpenerPolicy: false,
  // Ningún PDF ni vista se embebe en marcos: se impide todo framing (clickjacking).
  frameguard: { action: "deny" },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" },
  xContentTypeOptions: true,
  // HSTS solo con ENABLE_HSTS=true o COOKIE_SECURE=true (producción tras TLS). En dev HTTP no se envía.
  strictTransportSecurity: ENABLE_HSTS ? { maxAge: 31536000, includeSubDomains: true } : false,
});

const PERMISSIONS_POLICY = [
  "camera=()",
  "microphone=()",
  "geolocation=()",
  "payment=()",
  "usb=()",
  "magnetometer=()",
  "gyroscope=()",
  "accelerometer=()",
  "display-capture=()",
].join(", ");

function cabecerasSeguridad(req, res, next) {
  cabecerasHelmet(req, res, (err) => {
    if (err) return next(err);
    res.setHeader("Permissions-Policy", PERMISSIONS_POLICY);
    next();
  });
}

module.exports = {
  ORIGENES_PERMITIDOS,
  esOrigenPermitido,
  corsListaBlanca,
  crearProteccionCsrf,
  cabecerasSeguridad,
};
