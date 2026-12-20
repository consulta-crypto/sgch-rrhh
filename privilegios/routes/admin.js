const express = require("express");
const router = express.Router();
const bcrypt = require("bcryptjs");
const { pool, registrarCambioExpediente, registrarEventoAuditoria } = require("../db");
const { invalidarCacheEstadoSistema, notificarCambioPin } = require("./auth");
const { revocarSesionesUsuario, revocarSesionesExcepto, correosConSesionActiva, invalidarCacheUsuario } = require("../lib/sesiones");
const { esAdministrador, operadorDe, rolDeSesion, denegar } = require("../lib/autorizacion");
const { validarCuerpo, validarCampos, responderInvalido, LIMITES } = require("../lib/validacion");

const BCRYPT_COSTO = 12;
const MAX_PIN = 72; // bcrypt ignora lo que pase de 72 bytes

// Acceso al panel: SUPER_ADMIN o un rol cuyo catalogo_roles incluya el módulo "admin". Se decide SOLO
// con la sesión verificada (req.usuarioSesion); ya no hay lista fija de correos ni respaldo por
// x-usuario-operador / ?usuario= / body.usuarioOperador.
async function verificarSuperAdmin(req, res, next) {
  try {
    if (await esAdministrador(req)) return next();
    return denegar(req, res, "Panel admin sin módulo admin", "ACCESO DENEGADO: Se requieren permisos de administración.");
  } catch (err) {
    console.error("[admin] verificarSuperAdmin:", err);
    return denegar(req, res, "Error al evaluar permisos de admin", "Acceso denegado.");
  }
}

const esSuperAdminSesion = (req) => rolDeSesion(req) === "SUPER_ADMIN";

async function rolActualDeUsuario(correo) {
  const r = await pool.query("SELECT rol, area FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1 LIMIT 1", [correo]);
  if (r.rows.length === 0) return null;
  return String(r.rows[0].rol || r.rows[0].area || "").trim().toUpperCase();
}

// Solo un SUPER_ADMIN puede crear, editar, bloquear o eliminar cuentas SUPER_ADMIN, o asignar ese rol.
// Devuelve true si respondió 403.
async function bloquearEscaladaSuperAdmin(req, res, correoObjetivo, rolSolicitado) {
  if (esSuperAdminSesion(req)) return false;
  const rolObjetivo = correoObjetivo ? await rolActualDeUsuario(correoObjetivo) : null;
  if (rolObjetivo === "SUPER_ADMIN" || String(rolSolicitado || "").toUpperCase() === "SUPER_ADMIN") {
    denegar(req, res, `Intento de escalada a SUPER_ADMIN sobre ${correoObjetivo || "(nuevo)"}`, "Solo un SUPER_ADMIN puede gestionar cuentas o asignar el rol SUPER_ADMIN.");
    return true;
  }
  return false;
}

// Rol asignable: registrado en catalogo_roles, o rol departamental DEP-/DEP_ cuyo código exista en
// directorio_jefaturas (los que acepta el login, ver esRolValido en routes/auth.js).
async function rolAsignableExiste(rol) {
  const r = String(rol || "").trim().toUpperCase();
  if (!r) return false;
  const cat = await pool.query("SELECT 1 FROM catalogo_roles WHERE UPPER(TRIM(codigo)) = $1 LIMIT 1", [r]);
  if (cat.rows.length > 0) return true;
  if (/^DEP[-_][A-Z0-9_-]+$/.test(r)) {
    const dep = await pool.query("SELECT 1 FROM directorio_jefaturas WHERE UPPER(TRIM(cod_dep)) = $1 LIMIT 1", [r.replace(/^DEP_/, "DEP-")]);
    return dep.rows.length > 0;
  }
  return false;
}

router.use(verificarSuperAdmin);

// ============================================================================
// 0. GESTIÓN DE CATÁLOGO DE ROLES DISPONIBLES
// ============================================================================
router.get("/roles", async (req, res) => {
  try {
    const q = await pool.query(`
      SELECT codigo, nombre_mostrar, modulos_permitidos, solo_lectura, requiere_2fa, es_sistema
      FROM catalogo_roles
      ORDER BY
        CASE WHEN codigo = 'SUPER_ADMIN' THEN 1
             WHEN codigo = 'ANALISTA' THEN 2
             WHEN codigo = 'COMITE' THEN 3
             WHEN codigo = 'CONSULTA_PRO' THEN 4
             WHEN codigo = 'CONSULTA' THEN 5
             ELSE 6 END,
        codigo ASC
    `);
    res.json({ exito: true, datos: q.rows });
  } catch (err) {
    console.error("[admin] GET /roles:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/roles", validarCuerpo({
  codigo: { etiqueta: "Código del rol", requerido: true, max: 50 },
  nombre_mostrar: { etiqueta: "Nombre del rol", max: LIMITES.corto },
  modulos_permitidos: { tipo: "lista", etiqueta: "Módulos", maxElementos: 30, maxElemento: 50 },
}), async (req, res) => {
  try {
    const operador = operadorDe(req);
    const codigo = String(req.body.codigo || "")
      .trim()
      .toUpperCase()
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
      .replace(/[^A-Z0-9_-]/g, "_");
    const nombreMostrar = String(req.body.nombre_mostrar || codigo).trim();
    const modulos = Array.isArray(req.body.modulos_permitidos) && req.body.modulos_permitidos.length > 0
      ? req.body.modulos_permitidos.map(m => String(m).trim().toLowerCase())
      : ["consulta"];
    const soloLectura = req.body.solo_lectura === true;
    const requiere2FA = req.body.requiere_2fa !== false;

    if (!codigo || codigo.length < 2) {
      return res.json({ exito: false, mensaje: "El código del rol debe tener al menos 2 caracteres." });
    }
    if (codigo === "SUPER_ADMIN" && !esSuperAdminSesion(req)) {
      return denegar(req, res, "Intento de modificar el rol SUPER_ADMIN", "Solo un SUPER_ADMIN puede modificar el rol SUPER_ADMIN.");
    }

    await pool.query(
      `INSERT INTO catalogo_roles (codigo, nombre_mostrar, modulos_permitidos, solo_lectura, requiere_2fa)
       VALUES ($1, $2, $3::jsonb, $4, $5)
       ON CONFLICT (codigo) DO UPDATE
       SET nombre_mostrar = EXCLUDED.nombre_mostrar,
           modulos_permitidos = EXCLUDED.modulos_permitidos,
           solo_lectura = EXCLUDED.solo_lectura,
           requiere_2fa = EXCLUDED.requiere_2fa`,
      [codigo, nombreMostrar, JSON.stringify(modulos), soloLectura, requiere2FA]
    );

    await registrarEventoAuditoria("GESTION_ROLES", operador, `ROL ${codigo} ACTUALIZADO: ${nombreMostrar} | MÓDULOS: ${modulos.join(", ")}`, req);
    res.json({ exito: true, mensaje: `Rol "${codigo}" guardado correctamente.` });
  } catch (err) {
    console.error("[admin] POST /roles:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.delete("/roles/:codigo", async (req, res) => {
  try {
    const codigo = decodeURIComponent(String(req.params.codigo || "")).trim().toUpperCase();
    const operador = operadorDe(req);

    if (codigo === "SUPER_ADMIN") {
      return res.json({ exito: false, mensaje: "El rol SUPER_ADMIN es protegido y no puede eliminarse." });
    }

    const enUso = await pool.query(
      "SELECT COUNT(*)::int AS total FROM usuarios WHERE UPPER(TRIM(COALESCE(rol, area, ''))) = $1",
      [codigo]
    );
    if (enUso.rows[0].total > 0) {
      return res.json({ exito: false, mensaje: `No se puede eliminar: hay ${enUso.rows[0].total} usuario(s) con el rol ${codigo}.` });
    }

    await pool.query("DELETE FROM catalogo_roles WHERE UPPER(TRIM(codigo)) = $1", [codigo]);
    await registrarEventoAuditoria("ELIMINACION_ROL", operador, `EL ROL ${codigo} FUE ELIMINADO DEL CATÁLOGO.`, req);
    res.json({ exito: true, mensaje: `Rol "${codigo}" eliminado.` });
  } catch (err) {
    console.error("[admin] DELETE /roles/:codigo:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================

// ============================================================================
// 0B. CONTROL DE ACCESO EXTERNO, AVISOS DE SUSPENSIÓN Y NOVEDADES DEL LOGIN
// ============================================================================
router.get("/estado-dominio", async (req, res) => {
  try {
    const q = await pool.query("SELECT * FROM config_app WHERE id = 1 LIMIT 1");
    res.json({ exito: true, datos: q.rows[0] || {} });
  } catch (err) {
    console.error("[admin] GET /estado-dominio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/estado-dominio", validarCuerpo({
  aviso_suspension_titulo: { etiqueta: "Título del aviso", max: 200 },
  aviso_suspension_detalle: { etiqueta: "Detalle del aviso", max: LIMITES.comentario },
  aviso_suspension_horario: { etiqueta: "Horario del aviso", max: 200 },
  motivo_suspension_actual: { etiqueta: "Motivo de suspensión", max: LIMITES.motivo },
  novedades_version: { etiqueta: "Versión de novedades", max: 50 },
  novedades_lista: { tipo: "lista", etiqueta: "Novedades", maxElementos: 50, maxElemento: LIMITES.texto },
}), async (req, res) => {
  try {
    const operador = operadorDe(req);
    const accesoExternoActivo = req.body.acceso_externo_activo !== false;
    const avisoSuspensionActivo = req.body.aviso_suspension_activo === true;
    const avisoSuspensionTitulo = String(req.body.aviso_suspension_titulo || "").trim();
    const avisoSuspensionDetalle = String(req.body.aviso_suspension_detalle || "").trim();
    const avisoSuspensionHorario = String(req.body.aviso_suspension_horario || "").trim();
    const motivoSuspensionActual = String(req.body.motivo_suspension_actual || "").trim();
    const novedadesActivas = req.body.novedades_activas === true;
    const novedadesVersion = String(req.body.novedades_version || "").trim();
    const novedadesLista = Array.isArray(req.body.novedades_lista)
      ? req.body.novedades_lista.map(x => String(x || "").trim()).filter(Boolean)
      : [];
    const cerrarSesionesExternas = req.body.cerrar_sesiones_externas === true;

    await pool.query(
      `INSERT INTO config_app (
        id, mantenimiento, banner, acceso_externo_activo,
        aviso_suspension_activo, aviso_suspension_titulo, aviso_suspension_detalle, aviso_suspension_horario,
        motivo_suspension_actual, novedades_activas, novedades_version, novedades_lista,
        actualizado_por, actualizado_en
      ) VALUES (1, FALSE, '', $1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, NOW())
      ON CONFLICT (id) DO UPDATE SET
        acceso_externo_activo = EXCLUDED.acceso_externo_activo,
        aviso_suspension_activo = EXCLUDED.aviso_suspension_activo,
        aviso_suspension_titulo = EXCLUDED.aviso_suspension_titulo,
        aviso_suspension_detalle = EXCLUDED.aviso_suspension_detalle,
        aviso_suspension_horario = EXCLUDED.aviso_suspension_horario,
        motivo_suspension_actual = EXCLUDED.motivo_suspension_actual,
        novedades_activas = EXCLUDED.novedades_activas,
        novedades_version = EXCLUDED.novedades_version,
        novedades_lista = EXCLUDED.novedades_lista,
        actualizado_por = EXCLUDED.actualizado_por,
        actualizado_en = NOW()`,
      [
        accesoExternoActivo,
        avisoSuspensionActivo,
        avisoSuspensionTitulo,
        avisoSuspensionDetalle,
        avisoSuspensionHorario,
        motivoSuspensionActual,
        novedadesActivas,
        novedadesVersion,
        JSON.stringify(novedadesLista),
        operador,
      ]
    );

    invalidarCacheEstadoSistema();

    if (!accesoExternoActivo && cerrarSesionesExternas) {
      const adminsRes = await pool.query(
        "SELECT LOWER(TRIM(correo_usuario)) AS correo FROM usuarios WHERE UPPER(TRIM(COALESCE(rol, area, ''))) = 'SUPER_ADMIN'"
      );
      const correosAdmin = new Set(adminsRes.rows.map(r => r.correo));
      correosAdmin.add("calidad.rh.hu@gmail.com");
      correosAdmin.add("consulta@psicmeizoso.com");
      await revocarSesionesExcepto(correosAdmin, "ACCESO_EXTERNO_SUSPENDIDO");
    }

    await registrarEventoAuditoria(
      "CONFIG_ESTADO_DOMINIO",
      operador,
      `ACCESO EXTERNO: ${accesoExternoActivo ? "ACTIVO" : "SUSPENDIDO"} | AVISO PREV.: ${avisoSuspensionActivo ? "SÍ" : "NO"} | NOVEDADES: ${novedadesActivas ? "SÍ" : "NO"}`,
      req
    );

    res.json({
      exito: true,
      mensaje: accesoExternoActivo
        ? "Configuración guardada y publicada en el Dashboard de Login (Acceso Externo ACTIVO)."
        : "Acceso Externo SUSPENDIDO y aviso publicado en el Dashboard de Login.",
    });
  } catch (err) {
    console.error("[admin] POST /estado-dominio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 1. GESTIÓN DE USUARIOS, ROLES Y BLOQUEO TEMPORAL
// ============================================================================
router.get("/usuarios", async (req, res) => {
  try {
    await pool.query(`
      UPDATE usuarios
      SET bloqueado_hasta = NULL,
          motivo_bloqueo = NULL,
          estatus = CASE WHEN UPPER(TRIM(estatus)) = 'BLOQUEADO_TEMP' THEN 'ACTIVO' ELSE estatus END
      WHERE bloqueado_hasta IS NOT NULL AND bloqueado_hasta <= NOW()
    `);

    const result = await pool.query(`
      SELECT correo_usuario, nombre_usuario, area, estatus, rol, bloqueado_hasta, motivo_bloqueo
      FROM usuarios
      ORDER BY
        CASE WHEN UPPER(COALESCE(rol, area, '')) = 'SUPER_ADMIN' THEN 1
             WHEN UPPER(COALESCE(rol, area, '')) = 'ANALISTA' THEN 2
             ELSE 3 END,
        nombre_usuario ASC NULLS LAST,
        correo_usuario ASC
    `);

    const conSesion = await correosConSesionActiva();
    const datos = result.rows.map((u) => {
      const correoNorm = String(u.correo_usuario || "").trim().toLowerCase();
      const bloqueadoActivo = Boolean(u.bloqueado_hasta && new Date(u.bloqueado_hasta) > new Date());
      return {
        ...u,
        nombre_completo: u.nombre_usuario || "",
        rol_efectivo: String(u.rol || u.area || "CONSULTA").trim().toUpperCase(),
        bloqueado_activo: bloqueadoActivo,
        sesion_activa: Boolean(correoNorm && conSesion.has(correoNorm)),
        pin: "••••••",
      };
    });
    res.json({ exito: true, datos });
  } catch (err) {
    console.error("[admin] GET /usuarios:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/usuarios", async (req, res) => {
  try {
    const datos = req.body.datos || req.body;
    const esNuevo = req.body.esNuevo === true;
    const operador = operadorDe(req);

    const correo = String(datos.correo || "").trim().toLowerCase();
    const pin = String(datos.pin || "").trim();
    const nombre = String(datos.nombre || "").trim().toUpperCase();
    const rol = String(datos.rol || "ANALISTA").trim().toUpperCase();
    const area = String(datos.area || rol).trim().toUpperCase();
    const estatus = String(datos.estatus || "ACTIVO").trim().toUpperCase();

    const erroresVal = validarCampos(datos, {
      correo: { tipo: "correo", etiqueta: "Correo electrónico", requerido: true },
      nombre: { etiqueta: "Nombre completo", requerido: true, max: 150 },
      rol: { etiqueta: "Rol", max: 50 },
      area: { etiqueta: "Área", max: 50 },
      estatus: { etiqueta: "Estatus", max: 30 },
    });
    if (pin && pin !== "••••••" && pin.length > MAX_PIN) erroresVal.push(`La clave/NIP no puede exceder ${MAX_PIN} caracteres.`);
    if (erroresVal.length) return responderInvalido(res, erroresVal);
    if (!(await rolAsignableExiste(rol))) {
      return res.status(400).json({ exito: false, mensaje: `El rol "${rol}" no existe en el catálogo de roles.` });
    }
    if (await bloquearEscaladaSuperAdmin(req, res, correo, rol)) return;

    const pinCambiado = Boolean(pin && pin !== "••••••");
    if (esNuevo) {
      const existe = await pool.query("SELECT 1 FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1", [correo]);
      if (existe.rows.length > 0) {
        return res.json({ exito: false, mensaje: "Ya existe un usuario registrado con ese correo." });
      }
      if (!pin || pin.length < 6) {
        return res.json({ exito: false, mensaje: "Para usuarios nuevos, la clave/NIP debe tener al menos 6 caracteres." });
      }
      const hashPin = await bcrypt.hash(pin, BCRYPT_COSTO);
      await pool.query(
        `INSERT INTO usuarios (correo_usuario, pin, nombre_usuario, area, estatus, rol)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [correo, hashPin, nombre, area, estatus, rol]
      );
    } else {
      if (pin && pin !== "••••••") {
        if (pin.length < 6) {
          return res.json({ exito: false, mensaje: "La nueva clave/NIP debe tener al menos 6 caracteres." });
        }
        const hashPin = await bcrypt.hash(pin, BCRYPT_COSTO);
        await pool.query(
          `UPDATE usuarios SET pin = $1, nombre_usuario = $2, area = $3, rol = $4, estatus = $5
           WHERE LOWER(TRIM(correo_usuario)) = $6`,
          [hashPin, nombre, area, rol, estatus, correo]
        );
      } else {
        await pool.query(
          `UPDATE usuarios SET nombre_usuario = $1, area = $2, rol = $3, estatus = $4
           WHERE LOWER(TRIM(correo_usuario)) = $5`,
          [nombre, area, rol, estatus, correo]
        );
      }

      // Edición (rol, estatus, área o PIN): se revocan en BD las sesiones del usuario para que el cambio
      // surta efecto de inmediato. Si el administrador se edita a sí mismo conserva su sesión actual.
      const motivoRev = pinCambiado ? "CAMBIO_PIN" : estatus !== "ACTIVO" ? "SUSPENSION_ADMIN" : "EDICION_ADMIN";
      const esPropia = correo === String(operador).toLowerCase();
      await revocarSesionesUsuario(correo, motivoRev, {
        exceptoSessionId: esPropia && req.usuarioSesion ? req.usuarioSesion.sessionId : null,
      });
      if (pinCambiado) await notificarCambioPin(correo, nombre, "cambiada por un administrador del sistema");
    }
    invalidarCacheUsuario(correo);

    await registrarEventoAuditoria(
      esNuevo ? "NUEVO_USUARIO" : "EDICION_USUARIO",
      operador,
      `USUARIO: ${correo} | ROL: ${rol} | ÁREA: ${area} | ESTATUS: ${estatus}${pin && pin !== "••••••" ? " | CLAVE ESTABLECIDA" : ""}`,
      req
    );

    res.json({ exito: true, mensaje: esNuevo ? "Usuario creado correctamente." : "Usuario actualizado correctamente." });
  } catch (err) {
    console.error("[admin] POST /usuarios:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/usuarios/:correo/bloqueo", async (req, res) => {
  try {
    const correo = decodeURIComponent(String(req.params.correo || "")).trim().toLowerCase();
    const operador = operadorDe(req);
    const desbloquear = req.body.desbloquear === true;
    const motivo = String(req.body.motivo || "").trim();

    // Cuenta ya existente: basta con que no esté vacía ni exceda la longitud (puede ser un correo heredado).
    const erroresBloq = validarCampos({ correo, motivo }, {
      correo: { etiqueta: "Correo", requerido: true, max: LIMITES.correo },
      motivo: { etiqueta: "Motivo del bloqueo", max: LIMITES.motivo },
    });
    if (erroresBloq.length) return responderInvalido(res, erroresBloq);
    if (await bloquearEscaladaSuperAdmin(req, res, correo, null)) return;
    if (correo === String(operador).toLowerCase() && !desbloquear) {
      return res.json({ exito: false, mensaje: "No puedes bloquear tu propia cuenta de SUPER_ADMIN activa." });
    }

    if (desbloquear) {
      await pool.query(
        `UPDATE usuarios
         SET bloqueado_hasta = NULL,
             motivo_bloqueo = NULL,
             estatus = CASE WHEN UPPER(TRIM(estatus)) = 'BLOQUEADO_TEMP' THEN 'ACTIVO' ELSE estatus END
         WHERE LOWER(TRIM(correo_usuario)) = $1`,
        [correo]
      );
      invalidarCacheUsuario(correo);
      await registrarEventoAuditoria("DESBLOQUEO_USUARIO", operador, `USUARIO: ${correo} | ACCESO REHABILITADO MANUALMENTE.`, req);
      return res.json({ exito: true, mensaje: "Bloqueo retirado. El usuario ya puede ingresar." });
    }

    let fechaHasta = null;
    if (req.body.hastaIso) {
      fechaHasta = new Date(req.body.hastaIso);
    } else {
      const minutos = Number(req.body.minutos || 0);
      if (minutos > 0) fechaHasta = new Date(Date.now() + minutos * 60 * 1000);
    }

    if (!fechaHasta || isNaN(fechaHasta.getTime()) || fechaHasta <= new Date()) {
      return res.json({ exito: false, mensaje: "Seleccione una duración o fecha futura válida para el bloqueo temporal." });
    }

    await pool.query(
      `UPDATE usuarios
       SET bloqueado_hasta = $1,
           motivo_bloqueo = $2
       WHERE LOWER(TRIM(correo_usuario)) = $3`,
      [fechaHasta.toISOString(), motivo || "Bloqueo temporal aplicado por SUPER_ADMIN", correo]
    );

    await revocarSesionesUsuario(correo, "BLOQUEO_ADMIN");

    const fmt = fechaHasta.toLocaleString("es-MX", { timeZone: "America/Monterrey", dateStyle: "short", timeStyle: "short" });
    await registrarEventoAuditoria(
      "BLOQUEO_TEMPORAL_USUARIO",
      operador,
      `USUARIO: ${correo} | BLOQUEADO HASTA: ${fmt}${motivo ? " | MOTIVO: " + motivo : ""}`,
      req
    );

    res.json({ exito: true, mensaje: `Usuario bloqueado temporalmente hasta ${fmt}.` });
  } catch (err) {
    console.error("[admin] POST /usuarios/:correo/bloqueo:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.delete("/usuarios/:correo", async (req, res) => {
  try {
    const correo = decodeURIComponent(String(req.params.correo || "")).trim().toLowerCase();
    const operador = operadorDe(req);

    if (correo === String(operador).toLowerCase()) {
      return res.json({ exito: false, mensaje: "No puedes eliminar tu propia cuenta activa." });
    }
    if (await bloquearEscaladaSuperAdmin(req, res, correo, null)) return;

    await pool.query("DELETE FROM usuarios WHERE LOWER(TRIM(correo_usuario)) = $1", [correo]);
    await revocarSesionesUsuario(correo, "ELIMINACION_USUARIO");

    await registrarEventoAuditoria(
      "ELIMINACION_USUARIO",
      operador,
      `USUARIO: ${correo} | EL USUARIO FUE ELIMINADO DEL SISTEMA PERMANENTEMENTE.`,
      req
    );
    res.json({ exito: true, mensaje: "Usuario eliminado correctamente." });
  } catch (err) {
    console.error("[admin] DELETE /usuarios/:correo:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 2. GESTIÓN DE DIRECTORIO DE JEFATURAS
// ============================================================================
router.get("/directorio", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM directorio_jefaturas ORDER BY cod_dep ASC");
    res.json({ exito: true, datos: result.rows });
  } catch (err) {
    console.error("[admin] GET /directorio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/directorio", validarCuerpo({
  codDep: { etiqueta: "Código de departamento", max: 30 },
  servicio: { etiqueta: "Servicio", max: 150 },
  nombramiento: { etiqueta: "Nombramiento", max: 150 },
  jefe: { etiqueta: "Nombre del jefe", max: 150 },
  correo: { tipo: "correo", etiqueta: "Correo de la jefatura" },
}, { raiz: "datos" }), async (req, res) => {
  try {
    const datos = req.body.datos || req.body;
    const esNuevo = req.body.esNuevo === true;
    const operador = operadorDe(req);

    const cod = String(datos.codDep || "").trim().toUpperCase();
    const servicio = String(datos.servicio || "").trim().toUpperCase();
    const nombramiento = String(datos.nombramiento || "").trim().toUpperCase();
    const jefe = String(datos.jefe || "").trim().toUpperCase();
    const correo = String(datos.correo || "").trim().toLowerCase();

    if (!cod) return res.json({ exito: false, mensaje: "Código de Departamento (DEP) obligatorio." });

    if (esNuevo) {
      await pool.query(
        `INSERT INTO directorio_jefaturas (cod_dep, servicio_departamento, nombramiento, nombre_titulo, correo_jefatura)
         VALUES ($1, $2, $3, $4, $5)`,
        [cod, servicio, nombramiento, jefe, correo]
      );
    } else {
      const upd = await pool.query(
        `UPDATE directorio_jefaturas
         SET servicio_departamento = $1, nombramiento = $2, nombre_titulo = $3, correo_jefatura = $4
         WHERE UPPER(TRIM(cod_dep)) = $5 RETURNING cod_dep`,
        [servicio, nombramiento, jefe, correo, cod]
      );
      if (upd.rows.length === 0) {
        return res.json({ exito: false, mensaje: `No se encontró departamento con código "${cod}".` });
      }
    }

    await registrarCambioExpediente(
      cod,
      esNuevo ? "NUEVO DEPARTAMENTO" : "EDICIÓN DE DIRECTORIO",
      `JEFE: ${jefe} | SERVICIO: ${servicio}`,
      operador
    );

    res.json({ exito: true, mensaje: "Departamento guardado y confirmado en base de datos." });
  } catch (err) {
    console.error("[admin] POST /directorio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 3. GESTIÓN DE CATÁLOGO DE PRIVILEGIOS Y BLOQUES DPM
// ============================================================================
router.get("/privilegios", async (req, res) => {
  try {
    const privRes = await pool.query("SELECT * FROM catalogo_privilegios ORDER BY codigo_dpm ASC, CASE WHEN REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_p, '-', 2), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, CASE WHEN REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_p, '-', 3), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, codigo_p ASC");
    const listRes = await pool.query("SELECT codigo_dpm, titulo_dpm FROM listado_dpm");

    const titulosDpm = {};
    listRes.rows.forEach((r) => {
      if (r.codigo_dpm) titulosDpm[String(r.codigo_dpm).trim().toUpperCase()] = r.titulo_dpm;
    });

    const datos = privRes.rows.map((p) => {
      const cDpm = String(p.codigo_dpm || "").trim().toUpperCase();
      return {
        ...p,
        titulo_dpm_real: titulosDpm[cDpm] || p.dep_serv || "SIN TÍTULO",
      };
    });

    res.json({ exito: true, datos });
  } catch (err) {
    console.error("[admin] GET /privilegios:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/privilegios/item", validarCuerpo({
  codigo_dpm: { etiqueta: "Código DPM", max: 30 },
  prefijo_subcat: { etiqueta: "Subcategoría", max: 50 },
  privilegio: { etiqueta: "Privilegio", max: LIMITES.textoLargo },
  titulo_dpm: { etiqueta: "Título DPM", max: 200 },
}, { raiz: "datos" }), async (req, res) => {
  try {
    const datos = req.body.datos || req.body;
    const operador = operadorDe(req);
    const dpm = String(datos.codigo_dpm || "").trim().toUpperCase();

    const rowsRes = await pool.query("SELECT codigo_p FROM catalogo_privilegios WHERE UPPER(TRIM(codigo_dpm)) = $1", [dpm]);
    let nuevoCodigoP = "";

    if (datos.esNuevaSubcat) {
      let maxSub = 0;
      rowsRes.rows.forEach((r) => {
        const parts = String(r.codigo_p || "").split("-");
        if (parts.length >= 2) {
          const subNum = parseInt(parts[1], 10);
          if (!isNaN(subNum) && subNum > maxSub) maxSub = subNum;
        }
      });
      nuevoCodigoP = `${dpm}-${String(maxSub + 1).padStart(2, "0")}-01`;
    } else {
      const prefijo = String(datos.prefijo_subcat || "").trim().toUpperCase();
      let maxPriv = 0;
      rowsRes.rows.forEach((r) => {
        const codP = String(r.codigo_p || "").trim().toUpperCase();
        if (codP.startsWith(`${prefijo}-`)) {
          const parts = codP.split("-");
          if (parts.length >= 3) {
            const pNum = parseInt(parts[2], 10);
            if (!isNaN(pNum) && pNum > maxPriv) maxPriv = pNum;
          }
        }
      });
      nuevoCodigoP = `${prefijo}-${String(maxPriv + 1).padStart(2, "0")}`;
    }

    const nuevoCodigoSubcat = nuevoCodigoP.split("-").slice(0, 2).join("-");
    const privTexto = String(datos.privilegio || "").trim().toUpperCase();

    await pool.query(
      `INSERT INTO catalogo_privilegios (dep_serv, codigo_dpm, codigo_subcat, subcategoria, codigo_p, privilegio, cod_dep)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        String(datos.titulo_dpm || "").toUpperCase(),
        dpm,
        nuevoCodigoSubcat,
        String(datos.subcategoria || "").toUpperCase(),
        nuevoCodigoP,
        privTexto,
        datos.cod_dep ? String(datos.cod_dep).toUpperCase() : "POR ASIGNAR",
      ]
    );

    await registrarCambioExpediente(
      nuevoCodigoP,
      "NUEVO PROCEDIMIENTO AGREGADO",
      `DPM: ${dpm} | PROCEDIMIENTO: ${privTexto}`,
      operador
    );

    res.json({ exito: true, codigoGenerado: nuevoCodigoP, mensaje: `Se generó con éxito el código: ${nuevoCodigoP}` });
  } catch (err) {
    console.error("[admin] POST /privilegios/item:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/privilegios/siguiente-dpm", async (req, res) => {
  try {
    const result = await pool.query("SELECT codigo_dpm FROM listado_dpm");
    let max = 0;
    result.rows.forEach((r) => {
      const match = String(r.codigo_dpm || "").match(/DPM(\d+)/i);
      if (match) {
        const num = parseInt(match[1], 10);
        if (num > max) max = num;
      }
    });
    res.json({ exito: true, siguienteDPM: `DPM${String(max + 1).padStart(2, "0")}` });
  } catch (err) {
    console.error("[admin] GET /privilegios/siguiente-dpm:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/privilegios/bloque", validarCuerpo({
  codigo_dpm: { etiqueta: "Código DPM", max: 30 },
  cod_dep: { etiqueta: "Código de departamento", max: 30 },
  titulo_dpm: { etiqueta: "Título DPM", max: 200 },
}, { raiz: "datos" }), async (req, res) => {
  const client = await pool.connect();
  try {
    const datos = req.body.datos || req.body;
    const operador = operadorDe(req);
    const cDPM = String(datos.codigo_dpm || "").trim().toUpperCase();
    const titDPM = String(datos.titulo_dpm || "").trim().toUpperCase();
    const codDep = String(datos.cod_dep || "").trim().toUpperCase();

    await client.query("BEGIN");

    for (let sIdx = 0; sIdx < (datos.subcategorias || []).length; sIdx++) {
      const sub = datos.subcategorias[sIdx];
      const codSub = `${cDPM}-${String(sIdx + 1).padStart(2, "0")}`;
      for (let pIdx = 0; pIdx < (sub.procedimientos || []).length; pIdx++) {
        const proc = sub.procedimientos[pIdx];
        const codProc = `${codSub}-${String(pIdx + 1).padStart(2, "0")}`;
        await client.query(
          `INSERT INTO catalogo_privilegios (dep_serv, codigo_dpm, codigo_subcat, subcategoria, codigo_p, privilegio, cod_dep)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [titDPM, cDPM, codSub, String(sub.nombre || "").toUpperCase(), codProc, String(proc || "").toUpperCase(), codDep]
        );
      }
    }

    await client.query(
      "INSERT INTO listado_dpm (codigo_dpm, titulo_dpm, cod_dep) VALUES ($1, $2, $3)",
      [cDPM, titDPM, codDep]
    );

    await client.query("COMMIT");

    await registrarCambioExpediente(cDPM, "NUEVO BLOQUE DPM CREADO", `BLOQUE MAESTRO DE PRIVILEGIOS: ${titDPM}`, operador);
    res.json({ exito: true, mensaje: "Bloque de privilegios creado." });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[admin] POST /privilegios/bloque:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

router.delete("/privilegios/:codigoP", async (req, res) => {
  try {
    const codigoP = String(req.params.codigoP || "").trim().toUpperCase();
    const operador = operadorDe(req);
    await pool.query("DELETE FROM catalogo_privilegios WHERE UPPER(TRIM(codigo_p)) = $1", [codigoP]);
    await registrarCambioExpediente(codigoP, "PROCEDIMIENTO ELIMINADO", "SE ELIMINÓ EL CÓDIGO DEL CATÁLOGO MAESTRO.", operador);
    res.json({ exito: true, mensaje: "Privilegio eliminado de la base de datos." });
  } catch (err) {
    console.error("[admin] DELETE /privilegios/:codigoP:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 4. GESTIÓN INTEGRAL DE EXPEDIENTES, BITÁCORA Y CONFIGURACIÓN
// ============================================================================
router.get("/medicos", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT folio, a_paterno, a_materno, nombre, curp, dpm_esp, estatus_medico, rel_hosp, correo, t_celular, ub FROM medicos ORDER BY folio DESC"
    );
    res.json({ exito: true, datos: result.rows });
  } catch (err) {
    console.error("[admin] GET /medicos:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/medicos/:folio/historial", async (req, res) => {
  try {
    const folio = String(req.params.folio || "").trim().toUpperCase();
    const result = await pool.query("SELECT * FROM cambios WHERE UPPER(TRIM(folio)) = $1 ORDER BY fecha DESC", [folio]);
    res.json({ exito: true, datos: result.rows });
  } catch (err) {
    console.error("[admin] GET /medicos/:folio/historial:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/medicos/:folio/gestion", validarCuerpo({
  estatus: { etiqueta: "Estatus", max: 30 },
  relacion: { etiqueta: "Relación", max: 30 },
  ubicacion: { etiqueta: "Ubicación", max: LIMITES.corto },
  correo: { tipo: "correo", etiqueta: "Correo" },
  telefono: { tipo: "telefono", etiqueta: "Teléfono" },
  motivo: { etiqueta: "Motivo", max: LIMITES.motivo },
}, { raiz: "datos" }), async (req, res) => {
  try {
    const folio = String(req.params.folio || "").trim().toUpperCase();
    const datos = req.body.datos || req.body;
    const operador = operadorDe(req);

    const estatus = String(datos.estatus || "ACTIVO").trim().toUpperCase();
    const relacion = String(datos.relacion || "HU").trim().toUpperCase();
    const ubicacion = String(datos.ubicacion || "ARCHIVO RRHH").trim().toUpperCase();
    const correo = String(datos.correo || "").trim().toLowerCase();
    const telefono = String(datos.telefono || "").trim();

    await pool.query(
      `UPDATE medicos SET estatus_medico = $1, rel_hosp = $2, ub = $3, correo = $4, t_celular = $5
       WHERE UPPER(TRIM(folio)) = $6`,
      [estatus, relacion, ubicacion, correo, telefono, folio]
    );

    await registrarCambioExpediente(
      folio,
      estatus === "BAJA" ? "BAJA DE EXPEDIENTE" : "GESTIÓN DE EXPEDIENTE",
      String(datos.motivo || "ACTUALIZACIÓN").trim().toUpperCase(),
      operador
    );

    res.json({ exito: true, mensaje: `Expediente ${folio} gestionado.` });
  } catch (err) {
    console.error("[admin] POST /medicos/:folio/gestion:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/bitacora-accesos", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM bitacora_accesos ORDER BY fecha_hora DESC LIMIT 500");
    const datos = result.rows.map((r) => ({
      ...r,
      fechaHora: r.fecha_hora,
      usuario: r.correo_usuario,
      tipoEvento: r.tipo_evento,
      detalle: r.detalle_accion,
      ip: r.ip_aplicacion,
    }));
    res.json(datos);
  } catch (err) {
    console.error("[admin] GET /bitacora-accesos:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/config-app", validarCuerpo({ banner: { etiqueta: "Banner", max: LIMITES.texto } }), async (req, res) => {
  try {
    const mantenimiento = req.body.mantenimiento === true;
    const banner = String(req.body.banner || "").trim();
    await pool.query("UPDATE config_app SET mantenimiento = $1, banner = $2", [mantenimiento, banner]);
    res.json({ exito: true, mantenimiento, banner });
  } catch (err) {
    console.error("[admin] POST /config-app:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

module.exports = router;
