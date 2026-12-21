// Autorización en servidor por módulo de catalogo_roles (Lote 1).
//
// Los módulos reales difieren entre entornos: dev usa "medicos" e "ia"; producción y las pestañas del
// frontend usan "auditoria", "creacion", "ventanilla", "invitaciones", "jefaturas", etc. Cada grupo de
// rutas acepta un conjunto de módulos equivalentes, de modo que la misma regla funciona en ambos.
// SUPER_ADMIN siempre pasa. soloLectura se toma de catalogo_roles (vía obtenerPermisosRol).
const { pool, registrarEventoAuditoria } = require("../db");
const { obtenerPermisosRol } = require("../routes/auth");

const GRUPOS = {
  // Panel de administración, migración SGC y robot.
  admin: ["admin"],
  // Sesiones, agenda y dictámenes de comité.
  comite: ["comite"],
  // Portal del médico (refrendo).
  portal: ["portal"],
  // Reportes y tokens por servicio. "admin" entra para ver todos los servicios; quien solo tiene
  // "jefaturas" queda limitado a su propio servicio (ver routes/portal.js).
  jefaturas: ["jefaturas", "admin"],
  // Extracción y separación de documentos con IA (Creación, Auditoría y renovación en Consulta).
  ia: ["ia", "creacion", "auditoria", "medicos", "admin"],
  // Escrituras sobre el padrón de médicos (comentarios, ubicación, renovaciones, recordatorios).
  expedientes: ["medicos", "auditoria", "creacion", "ventanilla", "admin"],
  // Auditoría de expedientes (inventario, guardado con documentos, historiales).
  auditoria: ["auditoria", "medicos", "admin"],
  // Listado y descarga de documentos completos del expediente. CONSULTA y DEP-* no los tienen.
  expedientesLectura: ["medicos", "auditoria", "comite", "creacion", "ventanilla", "admin"],
  // Rutas internas de preregistro: invitaciones, ventanilla y creación de expediente.
  preregistro: ["invitaciones", "ventanilla", "creacion", "asignacion", "medicos", "admin"],
};

const METODOS_LECTURA = new Set(["GET", "HEAD", "OPTIONS"]);

function rolDeSesion(req) {
  return String((req.usuarioSesion && req.usuarioSesion.rol) || "").trim().toUpperCase();
}

// Operador auditado: SIEMPRE el correo de la sesión verificada, nunca body/headers/query.
function operadorDe(req, porDefecto = "SISTEMA") {
  const c = String((req.usuarioSesion && req.usuarioSesion.correo) || "").trim().toLowerCase();
  return c || porDefecto;
}

// Evento de seguridad en bitacora_accesos (id_evento, ip_aplicacion = req.ip). Añade método y ruta.
// correo: el de la sesión verificada o, si no hay sesión, el que se intentó usar (o ANONIMO).
function registrarEventoSeguridad(tipoEvento, req, detalle, correo) {
  const quien = correo || operadorDe(req, "ANONIMO");
  const ruta = req ? `${req.method} ${String(req.originalUrl || req.url || "").split("?")[0]}` : "";
  return registrarEventoAuditoria(tipoEvento, quien, `${detalle}${ruta ? ` | ${ruta}` : ""}`, req);
}

// 403 de autorización: registra el evento y responde.
function denegar(req, res, motivo, mensaje) {
  registrarEventoSeguridad("ACCESO_DENEGADO_403", req, `${motivo} | Rol: ${rolDeSesion(req) || "(sin rol)"}`);
  return res.status(403).json({ exito: false, mensaje });
}

async function permisosDeSesion(req) {
  if (req.permisosSesion) return req.permisosSesion;
  const rol = rolDeSesion(req);
  const perms = await obtenerPermisosRol(rol);
  req.permisosSesion = {
    rol,
    esSuperAdmin: rol === "SUPER_ADMIN",
    modulos: (Array.isArray(perms.modulosPermitidos) ? perms.modulosPermitidos : []).map((m) => String(m).toLowerCase().trim()),
    soloLectura: rol === "SUPER_ADMIN" ? false : perms.soloLectura === true,
  };
  return req.permisosSesion;
}

function tieneAlguno(perms, modulos) {
  return perms.esSuperAdmin || modulos.some((m) => perms.modulos.includes(m));
}

async function esAdministrador(req) {
  const perms = await permisosDeSesion(req);
  return tieneAlguno(perms, GRUPOS.admin);
}

// exigirPermiso("grupo" | ["mod1","mod2"], { escritura })
//   escritura: false       -> solo exige módulo
//              true        -> además rechaza soloLectura en cualquier método
//              "mutaciones" -> rechaza soloLectura solo en POST/PUT/PATCH/DELETE
function exigirPermiso(grupoOModulos, { escritura = false } = {}) {
  const modulos = Array.isArray(grupoOModulos) ? grupoOModulos : GRUPOS[grupoOModulos];
  if (!modulos) throw new Error(`Grupo de permisos desconocido: ${grupoOModulos}`);
  return async (req, res, next) => {
    try {
      if (!req.usuarioSesion || !req.usuarioSesion.correo) {
        return res.status(401).json({ exito: false, mensaje: "Acceso denegado: Sesión no iniciada." });
      }
      const perms = await permisosDeSesion(req);
      if (perms.esSuperAdmin) return next();
      if (!tieneAlguno(perms, modulos)) {
        return denegar(req, res, `Sin módulo (${modulos.join("/")})`, "Acceso denegado: Su rol no tiene permiso en este módulo.");
      }
      const esMutacion = !METODOS_LECTURA.has(req.method);
      if (perms.soloLectura && (escritura === true || (escritura === "mutaciones" && esMutacion))) {
        return denegar(req, res, "Rol de solo lectura intentó escribir", "Acceso denegado: Su rol es de solo lectura.");
      }
      return next();
    } catch (e) {
      console.error("[autorizacion] exigirPermiso:", e);
      return denegar(req, res, "Error al evaluar permisos", "Acceso denegado.");
    }
  };
}

async function registrarBitacoraAuditoria(tipoEvento, usuario, detalle) {
  try {
    await pool.query(
      "INSERT INTO bitacora_auditoria (fecha_hora, tipo_evento, usuario, detalle) VALUES (NOW(), $1, $2, $3)",
      [String(tipoEvento || "EVENTO").slice(0, 100), String(usuario || "SISTEMA").slice(0, 150), String(detalle || "")]
    );
  } catch (e) {
    console.error("[autorizacion] No se pudo registrar en bitacora_auditoria:", e.message);
  }
}

module.exports = {
  GRUPOS,
  exigirPermiso,
  permisosDeSesion,
  esAdministrador,
  operadorDe,
  rolDeSesion,
  registrarBitacoraAuditoria,
  registrarEventoSeguridad,
  denegar,
};
