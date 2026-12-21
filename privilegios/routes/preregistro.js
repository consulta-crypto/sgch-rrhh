const express = require("express");
const router = express.Router();
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const {
  pool,
  obtenerFechaHoyLocal,
  obtenerFechaDDMMYYYYLocal,
  registrarEventoAuditoria,
} = require("../db");
const { enviarCorreoInstitucional } = require("../mailer");
const { escaparHtml } = require("../lib/html");
const {
  validarFolio,
  sanitizarNombreBase,
  rutaDentroDeExpedientes,
  decodificarArchivo,
  responderErrorSubida,
} = require("../lib/subidas");
const { operadorDe } = require("../lib/autorizacion");
const { validarCuerpo, LIMITES } = require("../lib/validacion");
const { ErrorSubida } = require("../lib/subidas");

// Reglas compartidas de datos personales del candidato.
const R_NOMBRE = { etiqueta: "Nombre(s)", max: LIMITES.nombre };
const R_APELLIDO = (etiqueta) => ({ etiqueta, max: LIMITES.apellido });
const R_DIRECCION = (etiqueta) => ({ etiqueta, max: LIMITES.direccion });

// Ruta PÚBLICA /guardar: todos los obligatorios y formatos se validan antes de abrir transacción.
const validarPreregistroPublico = validarCuerpo({
  nombres: { ...R_NOMBRE, requerido: true },
  apePat: { ...R_APELLIDO("Apellido paterno"), requerido: true },
  apeMat: R_APELLIDO("Apellido materno"),
  fechaNac: { tipo: "fecha", etiqueta: "Fecha de nacimiento", requerido: true },
  correo: { tipo: "correo", etiqueta: "Correo electrónico", requerido: true },
  telefono: { tipo: "telefono", etiqueta: "Teléfono celular", requerido: true },
  telParticular: { tipo: "telefono", etiqueta: "Teléfono particular" },
  telConsultorio: { tipo: "telefono", etiqueta: "Teléfono del consultorio" },
  dirParticular: R_DIRECCION("Dirección particular"),
  dirConsultorio: R_DIRECCION("Dirección del consultorio"),
  estadoCivil: { etiqueta: "Estado civil", max: 30 },
  idEmpl: { etiqueta: "Número de empleado", max: 30 },
  tipoRelacion: { etiqueta: "Tipo de relación", max: 30 },
  relHosp: { etiqueta: "Relación hospitalaria", max: 30 },
  depSolicitado: { etiqueta: "Departamentos solicitados", max: 1000 },
  dpmInstitucional: { etiqueta: "Áreas solicitadas", max: 2000 },
  privSolicitadosCarta: { etiqueta: "Privilegios solicitados", max: LIMITES.textoLargo },
  privilegiosList: { tipo: "lista", etiqueta: "Procedimientos seleccionados", requerido: true, maxElementos: 500, maxElemento: 600 },
  tokenUtilizado: { etiqueta: "Clave de invitación", requerido: true, max: 100 },
}, { maxTextoLibre: 1000 });

// Subidas al expediente en bitacora_accesos (operador + req.ip), incluidos los rechazos 400/413.
function registrarSubida(req, carpeta, archivo, destino) {
  return registrarEventoAuditoria("SUBIDA_ARCHIVO", operadorDe(req), `Carpeta: ${carpeta} | Archivo: ${archivo} | Destino: ${destino}`, req);
}
function responderErrorSubidaRegistrada(req, res, err, contexto) {
  if (!(err instanceof ErrorSubida)) return false;
  registrarEventoAuditoria("SUBIDA_RECHAZADA", operadorDe(req, "ANONIMO"), `${contexto} | HTTP ${err.status}: ${err.message}`, req);
  return responderErrorSubida(res, err);
}

// Respuesta 500 genérica: el detalle real solo queda en el log del servidor.
function responderError500(res, contexto, err, extra = {}) {
  console.error(`[preregistro] ${contexto}:`, err);
  return res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", ...extra });
}

// La carpeta del expediente se crea SOLO después de confirmar la escritura en BD, para no dejar
// carpetas huérfanas si el INSERT/UPDATE falla. Un fallo de disco se registra en el log y no
// revierte una transacción ya confirmada.
function crearCarpetaExpediente(nombreCarpeta) {
  try {
    // Un único segmento de carpeta, contenido estrictamente en expedientes/ (defensa en profundidad:
    // los folios ya se validan antes de llegar aquí).
    const nombre = String(nombreCarpeta || "");
    if (!nombre || nombre !== path.basename(nombre) || nombre.includes("..")) {
      throw new Error("nombre de carpeta inválido");
    }
    fs.mkdirSync(rutaDentroDeExpedientes(nombre), { recursive: true });
  } catch (e) {
    console.error(`No se pudo crear la carpeta de expediente "${nombreCarpeta}":`, e.message);
  }
}

// Violación de unicidad (23505) => 409 Conflict con mensaje claro; devuelve true si respondió.
const MENSAJES_DUPLICADO = {
  ux_medicos_curp_real: "Ya existe un médico registrado con la misma CURP.",
  ux_medicos_folio_candidato: "Esta pre-solicitud ya fue aprobada: existe un médico asociado a este folio de candidato.",
  medicos_folio_key: "El folio oficial asignado ya existe en el padrón de médicos.",
};
function responderDuplicado(res, err) {
  if (!err || err.code !== "23505") return false;
  const valor = (String(err.detail || "").match(/=\((.*)\) already exists/) || [])[1] || null;
  res.status(409).json({
    exito: false,
    duplicado: true,
    restriccion: err.constraint || null,
    valor,
    mensaje: MENSAJES_DUPLICADO[err.constraint] || "Ya existe un registro con datos duplicados; revise el padrón de médicos.",
  });
  return true;
}

// Primer valor no vacío (para aceptar varios nombres de campo en el payload).
function primerValor(...vals) {
  for (const v of vals) {
    if (v !== undefined && v !== null && String(v).trim() !== "") return String(v).trim();
  }
  return null;
}

function normalizarFechaISO(val) {
  if (!val) return null;
  const str = String(val).trim();
  const mLat = str.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})$/);
  if (mLat) return `${mLat[3]}-${mLat[2].padStart(2, "0")}-${mLat[1].padStart(2, "0")}`;
  const mIso = str.match(/^(\d{4})[\/\-](\d{1,2})[\/\-](\d{1,2})/);
  if (mIso) return `${mIso[1]}-${mIso[2].padStart(2, "0")}-${mIso[3].padStart(2, "0")}`;
  return null;
}

// ============================================================================
// 1. VALIDAR TOKEN MÁGICO Y GENERAR / ENVIAR INVITACIONES
// ============================================================================
router.post("/verificar-token", async (req, res) => {
  try {
    const clave = String(req.body.clave || req.body.token || "").replace(/\s+/g, "").trim().toUpperCase();
    if (!clave) return res.json({ valido: false, mensaje: "Clave vacía." });

    if (clave === "ADMIN_ASISTIDO") {
      if (req.usuarioSesion && String(req.usuarioSesion.rol || "").toUpperCase() === "SUPER_ADMIN") {
        return res.json({
          valido: true,
          tipo: "ADMIN_ASISTIDO",
          operador: req.usuarioSesion.correo || "SUPER_ADMIN",
        });
      }
      return res.status(403).json({ valido: false, mensaje: "Acceso restringido exclusivamente a SUPER_ADMIN." });
    }

    const result = await pool.query(
      "SELECT tipo, clave, correo_asignado, usado, dpm_asignados, privilegios_paquete, fecha_creacion FROM accesos_portal WHERE UPPER(TRIM(clave)) = $1 LIMIT 1",
      [clave]
    );

    if (result.rows.length > 0) {
      const acceso = result.rows[0];
      if (acceso.tipo === "VENTANILLA") {
        return res.json({ valido: true, tipo: "VENTANILLA" });
      }
      if (acceso.tipo === "TOKEN_CORREO") {
        if (acceso.usado !== false) {
          return res.json({ valido: false, mensaje: "Este enlace de invitación ya fue utilizado y desactivado." });
        }
        if (acceso.fecha_creacion) {
          const creada = new Date(acceso.fecha_creacion).getTime();
          const sieteDiasMs = 7 * 24 * 60 * 60 * 1000;
          if (!isNaN(creada) && (Date.now() - creada) > sieteDiasMs) {
            return res.json({ valido: false, mensaje: "Este enlace de invitación ha expirado (vigencia máxima de 7 días). Solicite uno nuevo." });
          }
        }
        return res.json({
          valido: true,
          tipo: "TOKEN_CORREO",
          correo: acceso.correo_asignado,
          dpmPermitidos: acceso.dpm_asignados,
          privilegiosPaquete: acceso.privilegios_paquete || null,
        });
      }
    }

    res.json({ valido: false, mensaje: "Clave de acceso incorrecta o no encontrada." });
  } catch (err) {
    console.error("[preregistro] POST /verificar-token:", err);
    res.status(500).json({ valido: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/areas-invitaciones", async (req, res) => {
  try {
    const catRes = await pool.query(`
      SELECT
        UPPER(TRIM(c.codigo_dpm)) AS codigo_dpm,
        COALESCE(
          NULLIF(TRIM(l.titulo_dpm), ''),
          MIN(NULLIF(TRIM(c.subcategoria), '')),
          UPPER(TRIM(c.codigo_dpm))
        ) AS titulo_dpm
      FROM catalogo_privilegios c
      LEFT JOIN listado_dpm l
        ON UPPER(TRIM(l.codigo_dpm)) = UPPER(TRIM(c.codigo_dpm))
      WHERE c.codigo_dpm IS NOT NULL
        AND TRIM(c.codigo_dpm) <> ''
      GROUP BY UPPER(TRIM(c.codigo_dpm)), l.titulo_dpm
    `);

    const servicios = catRes.rows
      .map((r) => ({
        depId: String(r.codigo_dpm || "").trim().toUpperCase(),
        dpmNombre: String(r.titulo_dpm || r.codigo_dpm || "").trim().toUpperCase(),
      }))
      .sort((a, b) => a.dpmNombre.localeCompare(b.dpmNombre));

    res.json({ exito: true, servicios });
  } catch (err) {
    console.error("[preregistro] GET /areas-invitaciones:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/invitaciones", validarCuerpo({
  correo: { tipo: "correo", etiqueta: "Correo del médico", requerido: true },
  dpmSeleccionados: { etiqueta: "DPM seleccionados", max: 1000 },
  privilegiosPaquete: { tipo: "lista", etiqueta: "Paquete de privilegios", maxElementos: 1000, maxElemento: 600 },
}), async (req, res) => {
  try {
    const correoDoctor = String(req.body.correo || "").trim().toLowerCase();
    const rawPaquete = Array.isArray(req.body.privilegiosPaquete) ? req.body.privilegiosPaquete : [];
    const codigosPaquete = [...new Set(rawPaquete.map((x) => String(typeof x === "object" ? (x.codigoP || x.codigo || "") : x).trim().toUpperCase()).filter(Boolean))];
    const dpmsDePaquete = [...new Set(rawPaquete.map((x) => String(typeof x === "object" ? (x.depId || "") : "").trim().toUpperCase()).filter(Boolean))];
    const dpmsManual = String(req.body.dpmSeleccionados || "").split(",").map((d) => d.trim().toUpperCase()).filter(Boolean);
    const dpmSeleccionados = [...new Set([...dpmsManual, ...dpmsDePaquete])].join(",");
    const paqueteJson = codigosPaquete.length > 0 ? JSON.stringify(codigosPaquete) : null;

    if (!correoDoctor || !correoDoctor.includes("@")) {
      return res.json({ exito: false, mensaje: "Correo electrónico no válido." });
    }

    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const bytes = crypto.randomBytes(12);
    let rand = "";
    for (let i = 0; i < 12; i++) rand += chars.charAt(bytes[i] % chars.length);
    const tokenGenerado = "HU-" + rand;

    await pool.query(
      "INSERT INTO accesos_portal (tipo, clave, correo_asignado, usado, dpm_asignados, privilegios_paquete, fecha_creacion) VALUES ('TOKEN_CORREO', $1, $2, false, $3, $4, NOW())",
      [tokenGenerado, correoDoctor, dpmSeleccionados, paqueteJson]
    );

    const baseUrl = process.env.APP_PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
    const enlaceMagico = `${baseUrl}/preregistro.html?token=${tokenGenerado}`;

    const asunto = "Invitación a Registro de Privilegios Médicos - Hospital Universitario";
    const cuerpoHtml = `
      <p>Estimado/a Especialista,</p>
      <p>Se ha generado una invitación para que inicie su proceso de solicitud de privilegios médicos en nuestra institución.</p>
      <p>Se le ha habilitado el acceso exclusivamente a los departamentos correspondientes a su perfil. Haga clic en el siguiente enlace seguro para acceder a su formulario personalizado (o ingrese la clave <strong>${escaparHtml(tokenGenerado)}</strong>):</p>
      <div style="text-align: center; margin: 28px 0;">
        <a href="${escaparHtml(enlaceMagico)}" style="background-color: #198754; color: white; padding: 12px 24px; text-decoration: none; border-radius: 5px; font-weight: bold; font-size: 15px;">Acceder al Portal de Registro</a>
      </div>
      <div style="text-align: center; margin: 16px 0 24px 0;">
        <p style="font-size: 13px; color: #555; margin-bottom: 10px;">Antes de comenzar, puede consultar la guía paso a paso para completar su solicitud:</p>
        <a href="https://drive.google.com/file/d/1BgCLw-18qlf7wh1kF77mgSrbs_R8lML0/view?usp=drive_link" target="_blank" style="background-color: #0d6efd; color: white; padding: 10px 20px; text-decoration: none; border-radius: 5px; font-weight: bold; font-size: 14px;">Ver Instructivo de Pre-Registro</a>
      </div>
      <p style="font-size: 12px; color: #777;">* Este enlace es de un solo uso y está vinculado exclusivamente a la cuenta: ${escaparHtml(correoDoctor)}</p>
    `;

    await enviarCorreoInstitucional(correoDoctor, asunto, cuerpoHtml);
    res.json({ exito: true, token: tokenGenerado, enlace: enlaceMagico, mensaje: "Invitación enviada correctamente a " + correoDoctor });
  } catch (err) {
    console.error("[preregistro] POST /invitaciones:", err);
    res.status(500).json({ exito: false, mensaje: "No se pudo generar/enviar la invitación. Intente de nuevo o contacte al Administrador." });
  }
});

router.get("/invitaciones/historial", async (req, res) => {
  try {
    const baseUrl = process.env.APP_PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
    const r = await pool.query(
      `SELECT id, clave, correo_asignado, usado, dpm_asignados, privilegios_paquete, fecha_creacion
       FROM accesos_portal
       WHERE tipo = 'TOKEN_CORREO'
       ORDER BY id DESC
       LIMIT 30`
    );
    const invitaciones = r.rows.map((row) => ({
      ...row,
      enlace: `${baseUrl}/preregistro.html?token=${encodeURIComponent(row.clave)}`,
    }));
    res.json({ exito: true, invitaciones });
  } catch (err) {
    console.error("[preregistro] GET /invitaciones/historial:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.delete("/invitaciones/:id", async (req, res) => {
  try {
    await pool.query("DELETE FROM accesos_portal WHERE id = $1 AND tipo = 'TOKEN_CORREO'", [req.params.id]);
    res.json({ exito: true, mensaje: "Invitación eliminada correctamente." });
  } catch (err) {
    console.error("[preregistro] DELETE /invitaciones/:id:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 2. CATÁLOGOS Y GUARDADO DE PRE-REGISTRO DE CANDIDATO
// ============================================================================
router.get("/catalogos", async (req, res) => {
  try {
    const dirRes = await pool.query("SELECT cod_dep, servicio_departamento FROM directorio_jefaturas");
    const mapaJefaturas = {};
    dirRes.rows.forEach((j) => {
      if (j.cod_dep) mapaJefaturas[String(j.cod_dep).trim().toUpperCase()] = String(j.servicio_departamento || "").trim().toUpperCase();
    });

    const catRes = await pool.query("SELECT * FROM catalogo_privilegios ORDER BY codigo_dpm ASC, CASE WHEN REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_p, '-', 2), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, CASE WHEN REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_p, '-', 3), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, codigo_p ASC");
    const servicios = [];
    const procedimientos = [];
    const dpmsUnicos = new Set();

    catRes.rows.forEach((row) => {
      const cDpm = String(row.codigo_dpm || "").trim().toUpperCase();
      const cDep = String(row.cod_dep || "").trim().toUpperCase();
      const tDpm = mapaJefaturas[cDep] || String(row.dep_serv || cDpm).trim().toUpperCase();
      const codP = String(row.codigo_p || "").trim().toUpperCase();
      const nomP = String(row.privilegio || "").trim().toUpperCase();
      const subP = String(row.subcategoria || row.codigo_subcat || "GENERAL").trim().toUpperCase();

      if (cDpm && !dpmsUnicos.has(cDpm)) {
        dpmsUnicos.add(cDpm);
        servicios.push({ depId: cDpm, dpmNombre: tDpm, codDep: cDep || cDpm });
      }
      if (codP && nomP) {
        procedimientos.push({ depId: cDpm, depIdAlt: cDep, codigoP: codP, privilegio: nomP, subcategoria: subP });
      }
    });

    servicios.sort((a, b) => a.dpmNombre.localeCompare(b.dpmNombre));
    res.json({ exito: true, servicios, procedimientos });
  } catch (err) {
    console.error("[preregistro] GET /catalogos:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/guardar", validarPreregistroPublico, async (req, res) => {
  const client = await pool.connect();
  try {
    const p = req.body;

    const anioActual = new Date().getFullYear();
    const ultRes = await client.query(
      "SELECT folio_candidato FROM candidatos WHERE folio_candidato LIKE $1 ORDER BY folio_candidato DESC LIMIT 1",
      [`ESP-${anioActual}-%`]
    );

    let consecutivo = 1;
    if (ultRes.rows.length > 0 && ultRes.rows[0].folio_candidato) {
      const partes = String(ultRes.rows[0].folio_candidato).split("-");
      const num = parseInt(partes[partes.length - 1], 10);
      if (!isNaN(num) && num >= consecutivo) consecutivo = num + 1;
    }

    const folioGenerado = `ESP-${anioActual}-${String(consecutivo).padStart(3, "0")}`;
    const fechaHoy = obtenerFechaHoyLocal();
    const curpPlaceholder = `PENDIENTE-${folioGenerado}`;

    const dirRes = await client.query("SELECT cod_dep, servicio_departamento FROM directorio_jefaturas");
    const mapaJefaturas = {};
    dirRes.rows.forEach((j) => {
      if (j.cod_dep) mapaJefaturas[String(j.cod_dep).trim().toUpperCase()] = String(j.servicio_departamento || "").trim().toUpperCase();
    });

    const catRes = await client.query("SELECT codigo_p, codigo_subcat, codigo_dpm, cod_dep, subcategoria FROM catalogo_privilegios");
    const mapaJerarquia = {};
    catRes.rows.forEach((c) => {
      if (c.codigo_p) {
        const k = c.codigo_p.trim().toUpperCase();
        const cDep = String(c.cod_dep || "").trim().toUpperCase();
        mapaJerarquia[k] = {
          subcat: c.codigo_subcat,
          dpm: String(c.codigo_dpm || "").trim().toUpperCase(),
          dep: cDep,
          subcatNombre: c.subcategoria,
          deptoNombre: mapaJefaturas[cDep] || "SERVICIO GENERAL",
        };
      }
    });

    let arrayPrivilegios = [];
    const agrupacionDeptos = {};
    let htmlListaPrivilegios = "";

    if (Array.isArray(p.privilegiosList) && p.privilegiosList.length > 0) {
      p.privilegiosList.forEach((itemRaw) => {
        const partes = String(itemRaw).split("|");
        const codPriv = (partes[0] || "").trim().toUpperCase();
        const jerarquia = mapaJerarquia[codPriv] || {};
        const nomP = (partes[1] || "").trim().toUpperCase();
        const subCatNom = (jerarquia.subcatNombre || partes[3] || "GENERAL").trim().toUpperCase();
        const dpmCod = jerarquia.dpm || (codPriv.startsWith("DPM") ? codPriv.split("-")[0] : null);
        const deptoNom = jerarquia.deptoNombre || dpmCod || "GENERAL";

        arrayPrivilegios.push({
          codigo_priv: codPriv,
          privilegio: nomP,
          codigo_dpm: dpmCod,
          cod_dep: jerarquia.dep || null,
          codigo_subcat: jerarquia.subcat || null,
          subcategoria: subCatNom,
          departamento: deptoNom,
        });

        if (!agrupacionDeptos[deptoNom]) agrupacionDeptos[deptoNom] = {};
        if (!agrupacionDeptos[deptoNom][subCatNom]) agrupacionDeptos[deptoNom][subCatNom] = [];
        agrupacionDeptos[deptoNom][subCatNom].push(`<strong>${escaparHtml(codPriv)}</strong> - ${escaparHtml(nomP)}`);
      });

      for (const depKey in agrupacionDeptos) {
        htmlListaPrivilegios += `<div style="margin-top: 15px; margin-bottom: 8px; background-color: #0d6efd; color: white; padding: 6px 10px; border-radius: 4px; font-weight: bold; font-size: 13px; text-transform: uppercase;">${escaparHtml(depKey)}</div>`;
        for (const subKey in agrupacionDeptos[depKey]) {
          htmlListaPrivilegios += `<h4 style="margin: 10px 0 4px 10px; color: #495057; font-size: 12px; border-bottom: 1px dashed #bbb; padding-bottom: 2px;">${escaparHtml(subKey)}</h4><ul style="margin: 0 0 10px 10px; padding-left: 20px; font-size: 12px; color: #444;">`;
          agrupacionDeptos[depKey][subKey].forEach((item) => {
            htmlListaPrivilegios += `<li style="margin-bottom: 3px;">${item}</li>`;
          });
          htmlListaPrivilegios += "</ul>";
        }
      }
    }

    const tokenLimpio = String(p.tokenUtilizado || "").replace(/\s+/g, "").trim().toUpperCase();
    if (!tokenLimpio) {
      return res.status(403).json({ exito: false, mensaje: "Acceso denegado: Se requiere una clave o enlace de invitación válido." });
    }

        const esModoSuperAdmin =
      tokenLimpio === "ADMIN_ASISTIDO" &&
      req.usuarioSesion &&
      String(req.usuarioSesion.rol || "").toUpperCase() === "SUPER_ADMIN";

    if (tokenLimpio === "ADMIN_ASISTIDO" && !esModoSuperAdmin) {
      return res.status(403).json({ exito: false, mensaje: "Sesión de SUPER_ADMIN requerida para captura asistida." });
    }

    await client.query("BEGIN");

    if (!esModoSuperAdmin) {
      const tokRes = await client.query(
        "SELECT tipo, usado, dpm_asignados, fecha_creacion FROM accesos_portal WHERE UPPER(TRIM(clave)) = $1 FOR UPDATE",
        [tokenLimpio]
      );
      if (tokRes.rows.length === 0) {
        await client.query("ROLLBACK");
        return res.status(403).json({ exito: false, mensaje: "Clave de invitación inválida o inexistente." });
      }
      const accesoTok = tokRes.rows[0];
      if (accesoTok.tipo === "TOKEN_CORREO") {
        if (accesoTok.usado !== false) {
          await client.query("ROLLBACK");
          return res.status(403).json({ exito: false, mensaje: "Este enlace de invitación ya fue utilizado anteriormente." });
        }
        if (accesoTok.fecha_creacion) {
          const creadaMs = new Date(accesoTok.fecha_creacion).getTime();
          if (!isNaN(creadaMs) && (Date.now() - creadaMs) > 7 * 24 * 60 * 60 * 1000) {
            await client.query("ROLLBACK");
            return res.status(403).json({ exito: false, mensaje: "Este enlace de invitación ha expirado." });
          }
        }
        if (accesoTok.dpm_asignados) {
          const permitidos = new Set(String(accesoTok.dpm_asignados).split(",").map(s => s.trim().toUpperCase()).filter(Boolean));
          arrayPrivilegios = arrayPrivilegios.filter(item => {
            const dpmItem = String(item.codigo_dpm || "").trim().toUpperCase();
            const depItem = String(item.cod_dep || "").trim().toUpperCase();
            const prefItem = String(item.codigo_priv || "").split("-")[0].trim().toUpperCase();
            return permitidos.has(dpmItem) || permitidos.has(depItem) || permitidos.has(prefItem);
          });
          if (arrayPrivilegios.length === 0) {
            await client.query("ROLLBACK");
            return res.status(403).json({ exito: false, mensaje: "Los procedimientos enviados no corresponden a las áreas autorizadas en su invitación." });
          }
        }
      }
    }

    await client.query(
      `INSERT INTO candidatos (
        folio_candidato, curp, id_empl, f_solic_priv, a_paterno, a_materno, nombres,
        fecha_nac, correo, telefono, relacion, dpm_solicitados, priv_sol,
        estado_civil, dir_particular, tel_particular, dir_consultorio, tel_consultorio,
        estatus, privilegios_json
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,'PRE_REGISTRO',$19)`,
      [
        folioGenerado,
        curpPlaceholder,
        String(p.idEmpl || "NA").trim(),
        fechaHoy,
        String(p.apePat).trim().toUpperCase(),
        String(p.apeMat || "").trim().toUpperCase(),
        String(p.nombres).trim().toUpperCase(),
        String(p.fechaNac || "").trim(),
        String(p.correo || "").trim().toLowerCase(),
        String(p.telefono || "").trim(),
        String(p.relHosp || p.tipoRelacion || "EXT").trim().toUpperCase(),
        String(p.depSolicitado || "").trim().toUpperCase(),
        String(p.privSolicitadosCarta || "").trim().toUpperCase(),
        String(p.estadoCivil || "").trim().toUpperCase(),
        String(p.dirParticular || "").trim().toUpperCase(),
        String(p.telParticular || "").trim(),
        String(p.dirConsultorio || "").trim().toUpperCase(),
        String(p.telConsultorio || "").trim(),
        JSON.stringify(arrayPrivilegios),
      ]
    );

    await client.query(
      `INSERT INTO medicos (
        folio, nombre, a_paterno, a_materno, correo, t_celular, curp,
        rel_hosp, dpm_esp, area_priv, priv_sol, estado_civil,
        dir_particular, tel_particular, dir_consultorio, tel_consultorio,
        est_reg, estatus_medico
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,$13,$14,$15,'PRE_REGISTRO','CANDIDATO')`,
      [
        folioGenerado,
        String(p.nombres).trim().toUpperCase(),
        String(p.apePat).trim().toUpperCase(),
        String(p.apeMat || "").trim().toUpperCase(),
        String(p.correo || "").trim().toLowerCase(),
        String(p.telefono || "").trim(),
        curpPlaceholder,
        String(p.relHosp || p.tipoRelacion || "EXT").trim().toUpperCase(),
        String(p.depSolicitado || "").trim().toUpperCase(),
        String(p.privSolicitadosCarta || "").trim().toUpperCase(),
        String(p.estadoCivil || "").trim().toUpperCase(),
        String(p.dirParticular || "").trim().toUpperCase(),
        String(p.telParticular || "").trim(),
        String(p.dirConsultorio || "").trim().toUpperCase(),
        String(p.telConsultorio || "").trim(),
      ]
    );

    if (p.tokenUtilizado) {
      await client.query(
        "UPDATE accesos_portal SET usado = true WHERE UPPER(TRIM(clave)) = $1 AND tipo = 'TOKEN_CORREO'",
        [String(p.tokenUtilizado).trim().toUpperCase()]
      );
    }

    await client.query("COMMIT");

    // Correos de confirmación al médico y alerta a Calidad
    if (p.correo && String(p.correo).includes("@")) {
      try {
        const htmlMedico = `
          <h3 style="color: #198754; margin-top: 0;">¡Pre-Registro Exitoso!</h3>
          <p>Estimado(a) Dr(a). <strong>${escaparHtml(p.nombres)} ${escaparHtml(p.apePat)}</strong>,</p>
          <p>Su solicitud como candidato a privilegios médicos ha sido registrada correctamente en el sistema.</p>
          <p><strong>Folio Asignado:</strong> <span style="font-size: 16px; font-weight: bold; color: #0d6efd;">${escaparHtml(folioGenerado)}</span></p>
          <div style="background-color: #f8f9fa; border-left: 4px solid #0d6efd; padding: 15px; margin: 20px 0;">
            <strong style="color: #0d6efd;">Título de Privilegios Solicitados:</strong><br>
            <span style="font-weight: bold; text-transform: uppercase;">${escaparHtml(p.privSolicitadosCarta)}</span><br><br>
            <strong style="color: #0d6efd;">Detalle de Procedimientos por Servicio Clínico:</strong>
            ${htmlListaPrivilegios}
          </div>
          <div style="background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin: 20px 0; color: #664d03;">
            <strong>Siguiente Paso:</strong><br>Favor de pasar a la oficina de <strong>Reclutamiento y Selección de Recursos Humanos</strong> (sótano del hospital, frente al comedor) de <strong>8:00 am a 3:30 pm</strong> para recoger sus formatos impresos.
          </div>
        `;
        await enviarCorreoInstitucional(p.correo, `Confirmación de Pre-Registro de Privilegios Médicos - Folio: ${folioGenerado}`, htmlMedico);
      } catch (eMail) {
        console.warn("Error correo médico pre-registro:", eMail.message);
      }
    }

    try {
      const htmlAdmin = `
        <h3 style="color: #0d6efd; margin-top: 0;">Aviso de Nuevo Pre-Registro</h3>
        <ul style="line-height: 1.6;">
          <li><strong>Folio:</strong> ${escaparHtml(folioGenerado)}</li>
          <li><strong>Médico:</strong> ${escaparHtml(p.nombres)} ${escaparHtml(p.apePat)} ${escaparHtml(p.apeMat || "")}</li>
          <li><strong>Relación/Estatus:</strong> ${escaparHtml(String(p.relHosp || p.tipoRelacion || "No Definida").replace(/_/g, " "))}</li>
          <li><strong>Correo:</strong> ${escaparHtml(p.correo)}</li>
          <li><strong>Teléfono:</strong> ${escaparHtml(p.telefono)}</li>
        </ul>
        <div style="background-color: #f8f9fa; padding: 15px; border-radius: 6px; border: 1px solid #dee2e6;">
          <strong>Título Solicitado:</strong> ${escaparHtml(p.privSolicitadosCarta)}
          ${htmlListaPrivilegios}
        </div>
      `;
      await enviarCorreoInstitucional("calidad.rh.hu@gmail.com", `NUEVO PRE-REGISTRO: ${folioGenerado}`, htmlAdmin);
    } catch (eAdmin) {
      console.warn("Error correo admin pre-registro:", eAdmin.message);
    }

    res.json({ exito: true, folio: folioGenerado });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[preregistro] POST /guardar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

// ============================================================================
// 3. BANDEJA DE CANDIDATOS Y CREACIÓN ESCALONADA DE EXPEDIENTES (5 PASOS)
// ============================================================================
router.get("/candidatos", async (req, res) => {
  try {
    const candRes = await pool.query(
      `SELECT * FROM candidatos
       WHERE UPPER(TRIM(estatus)) IN ('PRE_REGISTRO', 'PENDIENTE_REVISION', 'SOLICITADO', 'FOLIO_ASIGNADO')
       ORDER BY f_solic_priv DESC`
    );

    const foliosRes = await pool.query("SELECT folio FROM medicos");
    let maxFolio = 0;
    foliosRes.rows.forEach((r) => {
      const folStr = String(r.folio || "").trim();
      if (/^\d+$/.test(folStr)) {
        const num = parseInt(folStr, 10);
        if (num > maxFolio) maxFolio = num;
      }
    });
    const folioSugerido = String(maxFolio + 1);

    const candidatos = candRes.rows.map((row) => {
      let privs = [];
      if (row.privilegios_json) {
        try {
          const parsed = typeof row.privilegios_json === "string" ? JSON.parse(row.privilegios_json) : row.privilegios_json;
          privs = parsed.map((p) => ({ codigo: p.codigo_priv, nombre: p.privilegio }));
        } catch (e) {}
      }
      const nombreComp = `${row.a_paterno || ""} ${row.a_materno || ""} ${row.nombres || ""}`.replace(/\s+/g, " ").trim() || "SIN NOMBRE";
      return {
        folio: row.folio_candidato || "",
        fechaSolicitud: row.f_solic_priv || "",
        nombreCompleto: nombreComp,
        dpm: row.dpm_solicitados || "POR ASIGNAR",
        relacion: row.relacion || "HU",
        fechaNac: row.fecha_nac || "",
        idEmpl: row.id_empl || "NA",
        folioSugeridoConsecutivo: folioSugerido,
        recogioSolicitud: row.recogio_solicitud || "NO",
        fechaRecogioSolicitud: row.fecha_recogio_solicitud || "",
        entregadoSolicitudA: row.entregado_solicitud_a || "",
        privilegios: privs,
        nombresRaw: row.nombres || "",
        apePatRaw: row.a_paterno || "",
        apeMatRaw: row.a_materno || "",
        privSolRaw: row.priv_sol || "",
        fechaRegistro: row.f_solic_priv ? String(row.f_solic_priv).slice(0, 10) : "",
        depSolicitado: row.dpm_solicitados || "POR ASIGNAR",
        cedulaMCYP: (row.curp && !String(row.curp).startsWith("PENDIENTE")) ? row.curp : "PRE-REGISTRO",
        correo: row.correo || "",
        telefono: row.telefono || "",
        correoRaw: row.correo || "",
        telefonoRaw: row.telefono || "",
        dirParticularRaw: row.dir_particular || "",
        telParticularRaw: row.tel_particular || "",
        dirConsultorioRaw: row.dir_consultorio || "",
        telConsultorioRaw: row.tel_consultorio || "",
      };
    });

    res.json({ exito: true, candidatos });
  } catch (err) {
    console.error("[preregistro] GET /candidatos:", err);
    res.status(500).json({ exito: false, error: "Error interno del servidor." });
  }
});

async function calcularSiguienteFolioNumerico(dbClient) {
  const foliosRes = await dbClient.query("SELECT folio FROM medicos");
  let maxFolio = 0;
  foliosRes.rows.forEach((r) => {
    const folStr = String(r.folio || "").trim();
    if (/^\d+$/.test(folStr)) {
      const num = parseInt(folStr, 10);
      if (num > maxFolio) maxFolio = num;
    }
  });
  return String(maxFolio + 1);
}

router.get("/siguiente-folio", async (req, res) => {
  try {
    const folio = await calcularSiguienteFolioNumerico(pool);
    res.json({ exito: true, folio });
  } catch (err) {
    console.error("[preregistro] GET /siguiente-folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/ventanilla/alta-manual", validarCuerpo({
  nombre: { ...R_NOMBRE, requerido: true },
  apPaterno: { ...R_APELLIDO("Apellido paterno"), requerido: true },
  apMaterno: R_APELLIDO("Apellido materno"),
  curp: { tipo: "curp", etiqueta: "CURP" },
  correo: { tipo: "correo", etiqueta: "Correo electrónico" },
  telefono: { tipo: "telefono", etiqueta: "Teléfono" },
  fechaSolicitud: { tipo: "fechaFlexible", etiqueta: "Fecha de solicitud" },
  folio: { etiqueta: "Folio", max: 20 },
  idEmpleado: { etiqueta: "Número de empleado", max: 30 },
  nacionalidad: { etiqueta: "Nacionalidad", max: 50 },
}, { maxTextoLibre: LIMITES.texto }), async (req, res) => {
  const client = await pool.connect();
  try {
    const p = req.body || {};
    if (!p.nombre || !p.apPaterno) {
      return res.json({ exito: false, mensaje: "Nombre y Apellido Paterno son obligatorios." });
    }

    let folioFinal = String(p.folio || "").trim().toUpperCase();
    const folioAutomatico = !folioFinal || folioFinal === "GENERANDO...";
    // El folio de padrón asignado en Ventanilla es numérico (ver calcularSiguienteFolioNumerico):
    // cualquier otro valor (p. ej. con "/", "\\" o "..") se rechaza antes de tocar BD o disco.
    if (!folioAutomatico) folioFinal = validarFolio(folioFinal, { soloNumerico: true });

    await client.query("BEGIN");
    if (folioAutomatico) {
      folioFinal = await calcularSiguienteFolioNumerico(client);
    } else {
      const existe = await client.query("SELECT 1 FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folioFinal]);
      if (existe.rows.length > 0) {
        folioFinal = await calcularSiguienteFolioNumerico(client);
      }
    }

    const nombreComp = `${p.apPaterno || ""} ${p.apMaterno || ""} ${p.nombre || ""}`.replace(/\s+/g, " ").trim().toUpperCase();
    const folderName = `${folioFinal} - ${nombreComp.replace(/[^a-zA-Z0-9 _-]/g, "").substring(0, 45)}`;
    const folderUrl = `/expedientes/${encodeURIComponent(folderName)}`;

    // Detectar columnas reales de la tabla medicos para inserción segura
    const colsRes = await client.query("SELECT column_name FROM information_schema.columns WHERE table_name = 'medicos'");
    const colsSet = new Set(colsRes.rows.map((c) => c.column_name));

    const valoresPosibles = {
      folio: folioFinal,
      id_empl: p.idEmpleado ? String(p.idEmpleado).trim().toUpperCase() : "NA",
      curp: p.curp ? String(p.curp).trim().toUpperCase() : `PENDIENTE-${folioFinal}`,
      f_solic_priv: normalizarFechaISO(p.fechaSolicitud) || obtenerFechaHoyLocal(),
      a_paterno: String(p.apPaterno).trim().toUpperCase(),
      a_materno: String(p.apMaterno || "").trim().toUpperCase(),
      nombre: String(p.nombre).trim().toUpperCase(),
      correo: p.correo ? String(p.correo).trim().toLowerCase() : null,
      t_celular: p.telefono ? String(p.telefono).trim() : null,
      nacion: p.nacionalidad ? String(p.nacionalidad).trim().toUpperCase() : "MEXICANA",
      // Columnas reales de medicos. Acepta (en orden): nombre de columna exacto, clave anterior
      // (cedula / tit_esp / cedula_esp) o campo del formulario de Ventanilla.
      // titulo_esp NO usa p.especialidad: en el formulario es un código DPM (ya va a dpm_esp).
      ced_mcp: primerValor(p.ced_mcp, p.cedula, p.cedulaMCYP),
      titulo_esp: (primerValor(p.titulo_esp, p.tit_esp) || "").toUpperCase() || null,
      ced_esp: primerValor(p.ced_esp, p.cedula_esp, p.cedulaEsp),
      dpm_esp: p.especialidad ? String(p.especialidad).trim().toUpperCase() : null,
      area_priv: p.areaPrivilegios ? String(p.areaPrivilegios).trim().toUpperCase() : null,
      rel_hosp: p.relacionHospital ? String(p.relacionHospital).trim().toUpperCase() : "HU",
      enlace_exp: folderUrl,
      est_reg: "REGISTRADO",
      estatus_medico: "ACTIVO",
      estatus_proceso: "NUEVO_INGRESO",
    };

    const colsInsert = [];
    const paramsInsert = [];
    const placeholders = [];
    let idx = 1;
    for (const [col, val] of Object.entries(valoresPosibles)) {
      if (colsSet.has(col)) {
        colsInsert.push(col);
        paramsInsert.push(val);
        placeholders.push(`$${idx++}`);
      }
    }

    await client.query(
      `INSERT INTO medicos (${colsInsert.join(", ")}) VALUES (${placeholders.join(", ")})`,
      paramsInsert
    );

    await client.query("COMMIT");
    crearCarpetaExpediente(folderName);

    await registrarEventoAuditoria(
      "ALTA_MANUAL_VENTANILLA",
      operadorDe(req, "VENTANILLA"),
      `Alta manual en Ventanilla: Folio #${folioFinal} - ${nombreComp}`,
      req
    );

    res.json({ exito: true, folioAsignado: folioFinal, folderUrl });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    if (responderErrorSubida(res, err)) return;
    if (responderDuplicado(res, err)) return;
    responderError500(res, "ventanilla/alta-manual", err);
  } finally {
    client.release();
  }
});

router.post("/ventanilla/aprobar", async (req, res) => {
  const client = await pool.connect();
  try {
    const idSol = String(req.body.idSolicitud || "").trim().toUpperCase();
    const usuarioOp = operadorDe(req, "VENTANILLA");
    if (!idSol) return res.json({ exito: false, mensaje: "Folio de solicitud no recibido." });

    await client.query("BEGIN");
    const candRes = await client.query(
      "SELECT * FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1 LIMIT 1",
      [idSol]
    );
    if (candRes.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.json({ exito: false, mensaje: "Pre-solicitud no encontrada en candidatos." });
    }

    const cand = candRes.rows[0];
    const folioOficial = await calcularSiguienteFolioNumerico(client);
    const nombreComp = `${cand.a_paterno || ""} ${cand.a_materno || ""} ${cand.nombres || ""}`.replace(/\s+/g, " ").trim().toUpperCase();
    const folderName = `${folioOficial} - ${nombreComp.replace(/[^a-zA-Z0-9 _-]/g, "").substring(0, 45)}`;
    const folderUrl = `/expedientes/${encodeURIComponent(folderName)}`;

    // Verificar si ya existía fila preliminar en medicos con folio_candidato
    const medPrelim = await client.query(
      "SELECT folio FROM medicos WHERE UPPER(TRIM(folio)) = $1 OR UPPER(TRIM(folio_candidato)) = $1 LIMIT 1",
      [idSol]
    );

    if (medPrelim.rows.length > 0) {
      await client.query(
        `UPDATE medicos SET
          folio = $1,
          folio_candidato = $2,
          enlace_exp = $3,
          est_reg = 'REGISTRADO',
          estatus_medico = 'ACTIVO',
          estatus_proceso = 'NUEVO_INGRESO'
         WHERE UPPER(TRIM(folio)) = $4`,
        [folioOficial, idSol, folderUrl, String(medPrelim.rows[0].folio).trim().toUpperCase()]
      );
    } else {
      await client.query(
        `INSERT INTO medicos (
          folio, folio_candidato, a_paterno, a_materno, nombre, curp, id_empl,
          fecha_nac, t_celular, correo, rel_hosp, dpm_esp, area_priv,
          priv_sol, enlace_exp, est_reg, estatus_medico, estatus_proceso
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::text,$12::text,$13,$14,'REGISTRADO','ACTIVO','NUEVO_INGRESO')`,
        [
          folioOficial,
          idSol,
          String(cand.a_paterno || "").toUpperCase(),
          String(cand.a_materno || "").toUpperCase(),
          String(cand.nombres || "").toUpperCase(),
          String(cand.curp || `PENDIENTE-${folioOficial}`).toUpperCase(),
          cand.id_empl || "NA",
          normalizarFechaISO(cand.fecha_nac),
          cand.telefono || null,
          cand.correo ? String(cand.correo).toLowerCase() : null,
          cand.relacion || "HU",
          cand.dpm_solicitados || "GENERAL",
          cand.priv_sol || null,
          folderUrl,
        ]
      );
    }

    await client.query(
      "UPDATE candidatos SET estatus = 'FOLIO_ASIGNADO' WHERE UPPER(TRIM(folio_candidato)) = $1",
      [idSol]
    );

    await client.query("COMMIT");
    crearCarpetaExpediente(folderName);

    await registrarEventoAuditoria(
      "APROBACION_VENTANILLA",
      usuarioOp,
      `Pre-solicitud ${idSol} aprobada en Ventanilla. Folio oficial asignado: #${folioOficial} (${nombreComp}).`,
      req
    );

    res.json({
      exito: true,
      folioOficial,
      mensaje: `Solicitud ${idSol} aprobada correctamente. Folio oficial asignado: #${folioOficial}.`,
    });
  } catch (err) {
    await client.query("ROLLBACK");
    if (responderDuplicado(res, err)) return;
    console.error("[preregistro] POST /ventanilla/aprobar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

router.put("/candidatos/:folio", validarCuerpo({
  nombres: { ...R_NOMBRE, requerido: true },
  a_paterno: { ...R_APELLIDO("Apellido paterno"), requerido: true },
  a_materno: R_APELLIDO("Apellido materno"),
  correo: { tipo: "correo", etiqueta: "Correo electrónico" },
  telefono: { tipo: "telefono", etiqueta: "Teléfono" },
  tel_particular: { tipo: "telefono", etiqueta: "Teléfono particular" },
  tel_consultorio: { tipo: "telefono", etiqueta: "Teléfono del consultorio" },
  dir_particular: R_DIRECCION("Dirección particular"),
  dir_consultorio: R_DIRECCION("Dirección del consultorio"),
  priv_sol: { etiqueta: "Privilegios solicitados", max: LIMITES.textoLargo },
  relacion: { etiqueta: "Relación", max: 30 },
}), async (req, res) => {
  const client = await pool.connect();
  try {
    const folio = String(req.params.folio || "").trim().toUpperCase();
    const p = req.body;

    await client.query("BEGIN");
    await client.query(
      `UPDATE candidatos SET
        nombres=$1, a_paterno=$2, a_materno=$3, priv_sol=$4, correo=$5, telefono=$6,
        dir_particular=$7, tel_particular=$8, dir_consultorio=$9, tel_consultorio=$10, relacion=$11
       WHERE UPPER(TRIM(folio_candidato)) = $12`,
      [
        p.nombres, p.a_paterno, p.a_materno, p.priv_sol, p.correo, p.telefono,
        p.dir_particular, p.tel_particular, p.dir_consultorio, p.tel_consultorio, p.relacion, folio,
      ]
    );
    await client.query(
      `UPDATE medicos SET
        nombre=$1, a_paterno=$2, a_materno=$3, priv_sol=$4, correo=$5, t_celular=$6,
        dir_particular=$7, tel_particular=$8, dir_consultorio=$9, tel_consultorio=$10, rel_hosp=$11
       WHERE UPPER(TRIM(folio)) = $12`,
      [
        p.nombres, p.a_paterno, p.a_materno, p.priv_sol, p.correo, p.telefono,
        p.dir_particular, p.tel_particular, p.dir_consultorio, p.tel_consultorio, p.relacion, folio,
      ]
    );
    await client.query("COMMIT");

    res.json({ exito: true, mensaje: "Datos actualizados correctamente." });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[preregistro] PUT /candidatos/:folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

router.delete("/candidatos/:folio", async (req, res) => {
  const client = await pool.connect();
  try {
    const folio = String(req.params.folio || "").trim().toUpperCase();
    await client.query("BEGIN");
    await client.query("DELETE FROM medicos WHERE UPPER(TRIM(folio)) = $1", [folio]);
    await client.query("DELETE FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1", [folio]);
    await client.query("COMMIT");
    res.json({ exito: true, mensaje: "Folio eliminado de la bandeja exitosamente." });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[preregistro] DELETE /candidatos/:folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

router.get("/formato-impresion/:folio", async (req, res) => {
  try {
    const folio = String(req.params.folio || "").trim().toUpperCase();
    let cRes = await pool.query("SELECT * FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1 LIMIT 1", [folio]);
    const mRes = await pool.query(
      "SELECT * FROM medicos WHERE UPPER(TRIM(folio)) = $1 OR UPPER(TRIM(folio_candidato)) = $1 LIMIT 1",
      [folio]
    );

    if (cRes.rows.length === 0 && mRes.rows.length > 0 && mRes.rows[0].folio_candidato) {
      cRes = await pool.query("SELECT * FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1 LIMIT 1", [
        String(mRes.rows[0].folio_candidato).trim().toUpperCase(),
      ]);
    }

    if (cRes.rows.length === 0 && mRes.rows.length === 0) {
      return res.json({ exito: false, mensaje: "Expediente o candidato no encontrado." });
    }

    const candidato = cRes.rows[0] || {};
    const medico = mRes.rows[0] || {};
    if (!medico.priv_sol && candidato.priv_sol) medico.priv_sol = candidato.priv_sol;

    let privs = [];
    if (candidato.privilegios_json) {
      try {
        privs = typeof candidato.privilegios_json === "string"
          ? JSON.parse(candidato.privilegios_json)
          : candidato.privilegios_json;
      } catch (e) {}
    }

    if (!Array.isArray(privs) || privs.length === 0) {
      const folReg = String(medico.folio || folio).trim().toUpperCase();
      const regRes = await pool.query(
        "SELECT dpm AS codigo_dpm, subcategoria, codigo_priv, privilegio FROM registro_privilegios WHERE UPPER(TRIM(folio)) = $1 ORDER BY CASE WHEN REPLACE(UPPER(TRIM(dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_priv, '-', 2), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, CASE WHEN REPLACE(UPPER(TRIM(dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_priv, '-', 3), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, subcategoria, codigo_priv",
        [folReg]
      );
      if (regRes.rows.length > 0) privs = regRes.rows;
    }

    const dirRes = await pool.query("SELECT * FROM directorio_jefaturas");
    const mapaDep = {};
    dirRes.rows.forEach((j) => {
      const codDep = String(j.cod_dep || "").trim().toUpperCase();
      const jfNom = String(j.nombre_titulo || "Jefe de Servicio").trim();
      const depNom = String(j.servicio_departamento || codDep).trim().toUpperCase();
      if (codDep) {
        mapaDep[codDep] = { codigo: codDep, dep: depNom, jefe: jfNom };
        const num = codDep.match(/\d+/);
        if (num) {
          mapaDep[`DPM${num[0]}`] = mapaDep[codDep];
          mapaDep[`DEP-${num[0]}`] = mapaDep[codDep];
        }
      }
    });

    const deptosAgrupados = {};
    privs.forEach((item) => {
      const lookKey = String(item.cod_dep || item.codigo_dpm || (item.codigo_priv ? item.codigo_priv.split("-")[0] : ""))
        .trim()
        .toUpperCase();
      const info = mapaDep[lookKey];
      const depNombre = info ? info.dep : item.departamento || lookKey || "SERVICIO GENERAL";
      const jefeNombre = info ? info.jefe : "Jefe de Servicio";

      if (!deptosAgrupados[depNombre]) {
        deptosAgrupados[depNombre] = { depCodigo: lookKey, depNombre, jefeNombre, privilegios: [] };
      }
      deptosAgrupados[depNombre].privilegios.push(item);
    });

    const listaDeptos = Object.values(deptosAgrupados);
    const depFallback = String(medico.area_priv || medico.dpm_esp || candidato.dpm_solicitados || "SERVICIO MÉDICO").trim();

    res.json({
      exito: true,
      candidato,
      medico,
      privilegios: privs,
      departamentos: listaDeptos,
      jefes: listaDeptos.map((d) => ({ dep: d.depNombre, jefe: d.jefeNombre })),
      dep: listaDeptos.length > 0 ? listaDeptos.map((d) => d.depNombre).join(" / ") : depFallback,
    });
  } catch (err) {
    console.error("[preregistro] GET /formato-impresion/:folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// PASOS DE CREACIÓN OFICIAL DE EXPEDIENTE
router.post("/expediente/paso1", validarCuerpo({
  folioTemporal: { etiqueta: "Folio temporal", requerido: true, max: 50 },
  folioDefinitivo: { etiqueta: "Folio definitivo", max: 50 },
  idEmpleado: { etiqueta: "Número de empleado", max: 30 },
  nacion: { etiqueta: "Nacionalidad", max: 50 },
  relacionDetalle: { etiqueta: "Relación", max: LIMITES.corto },
  curpDetectada: { tipo: "curp", etiqueta: "CURP" },
}), async (req, res) => {
  try {
    const { folioTemporal, folioDefinitivo, idEmpleado, nacion, relacionDetalle, curpDetectada } = req.body;
    const usuarioOperador = operadorDe(req);
    const candRes = await pool.query("SELECT * FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1 LIMIT 1", [
      String(folioTemporal).trim().toUpperCase(),
    ]);
    if (candRes.rows.length === 0) return res.json({ exito: false, mensaje: "Pre-registro no encontrado." });

    const cand = candRes.rows[0];
 const nombreCompleto = `${cand.a_paterno || ""} ${cand.a_materno || ""} ${cand.nombres || ""}`.replace(/\s+/g, " ").trim();
 const folTempClean = String(folioTemporal).trim().toUpperCase();

 const existenteRes = await pool.query(
   `SELECT folio FROM medicos
    WHERE UPPER(TRIM(folio_candidato)) = $1
      AND UPPER(TRIM(folio)) <> $1
    ORDER BY folio ASC LIMIT 1`,
   [folTempClean]
 );
 if (existenteRes.rows.length > 0) {
   const folExistente = String(existenteRes.rows[0].folio).trim().toUpperCase();
   const folderExistente = `${folExistente} - ${nombreCompleto.replace(/[^a-zA-Z0-9 _-]/g, "").substring(0, 45)}`;
   const folderUrlExistente = `/expedientes/${encodeURIComponent(folderExistente)}`;
   await pool.query(
     `UPDATE medicos
      SET id_empl = $1, nacion = $2, rel_hosp = $3, enlace_exp = $4
      WHERE UPPER(TRIM(folio)) = $5`,
     [
       idEmpleado ? String(idEmpleado).trim().toUpperCase() : cand.id_empl || "NA",
       nacion || "MEXICANA",
       relacionDetalle || "HU",
       folderUrlExistente,
       folExistente,
     ]
   );
   crearCarpetaExpediente(folderExistente);
   return res.json({
     exito: true,
     folderId: folderExistente,
     folioOficial: folExistente,
     folderUrl: folderUrlExistente,
     reutilizado: true,
   });
 }
    // Folio oficial capturado en el wizard: letras, números y guiones (sin "/", "\\" ni "..").
    const folDefClean = validarFolio(folioDefinitivo);

    const folderName = `${folDefClean} - ${nombreCompleto.replace(/[^a-zA-Z0-9 _-]/g, "").substring(0, 45)}`;
    const folderUrl = `/expedientes/${encodeURIComponent(folderName)}`;

    await pool.query(
      `INSERT INTO medicos (
        folio, folio_candidato, a_paterno, a_materno, nombre, curp, id_empl,
        fecha_nac, nacion, t_celular, correo, rel_hosp, dpm_esp, area_priv,
        priv_sol, carta_dir, enlace_exp, est_reg, estatus_medico, estatus_proceso,
        estado_civil, dir_particular, tel_particular, dir_consultorio, tel_consultorio
      ) VALUES (
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::text,$13::text,$14,$15,$16,
        'REGISTRADO','ACTIVO','NUEVO_INGRESO',$17,$18,$19,$20,$21
      )`,
      [
        folDefClean,
        folioTemporal,
        String(cand.a_paterno || "").toUpperCase(),
        String(cand.a_materno || "").toUpperCase(),
        String(cand.nombres || "").toUpperCase(),
        (curpDetectada && /^[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d$/i.test(String(curpDetectada).trim()) ? String(curpDetectada).trim().toUpperCase() : String(cand.curp || "").toUpperCase()),
        idEmpleado ? String(idEmpleado).trim().toUpperCase() : cand.id_empl || "NA",
        normalizarFechaISO(cand.fecha_nac),
        nacion || "MEXICANA",
        cand.telefono || null,
        cand.correo ? String(cand.correo).toLowerCase() : null,
        relacionDetalle || "HU",
        cand.dpm_solicitados || "GENERAL",
        cand.priv_sol || null,
        cand.priv_sol || "SOLICITADA",
        folderUrl,
        cand.estado_civil,
        cand.dir_particular,
        cand.tel_particular,
        cand.dir_consultorio,
        cand.tel_consultorio,
      ]
    );

    crearCarpetaExpediente(folderName);

    await registrarEventoAuditoria(
      "CREACION_EXPEDIENTE_PASO1",
      usuarioOperador || "SISTEMA",
      `Paso 1 completado. Folio Oficial #${folDefClean} aperturado para ${nombreCompleto}.`,
      req
    );

    res.json({ exito: true, folderId: folderName, folioOficial: folDefClean, folderUrl });
  } catch (err) {
    if (responderErrorSubida(res, err)) return;
    if (responderDuplicado(res, err)) return;
    responderError500(res, "expediente/paso1", err);
  }
});

router.patch("/expediente/paso2", validarCuerpo({}, { maxTextoLibre: LIMITES.texto }), async (req, res) => {
  try {
    const { folioOficial, cedMcp, foTitEsp, tituloEsp, cedEsp } = req.body;
    await pool.query(
      "UPDATE medicos SET ced_mcp=$1, fo_tit_esp=$2, titulo_esp=$3, ced_esp=$4 WHERE UPPER(TRIM(folio)) = $5",
      [cedMcp || null, foTitEsp || null, tituloEsp || null, cedEsp || null, String(folioOficial).trim().toUpperCase()]
    );
    res.json({ exito: true });
  } catch (err) {
    console.error("[preregistro] PATCH /expediente/paso2:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.patch("/expediente/paso3", validarCuerpo({}, { maxTextoLibre: LIMITES.texto }), async (req, res) => {
  try {
    const { folioOficial, titCons, titCert, inicioCert, finCert, folioCert } = req.body;
    await pool.query(
      "UPDATE medicos SET tit_cons=$1, tit_cert=$2, inic_vig_cer=$3, fin_vig_cer=$4, folio_cert=$5 WHERE UPPER(TRIM(folio)) = $6",
      [titCons || null, titCert || null, inicioCert || null, finCert || null, folioCert || null, String(folioOficial).trim().toUpperCase()]
    );
    res.json({ exito: true });
  } catch (err) {
    console.error("[preregistro] PATCH /expediente/paso3:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.patch("/expediente/paso4", validarCuerpo({}, { maxTextoLibre: LIMITES.texto }), async (req, res) => {
  try {
    const { folioOficial, expRc, numCont, inicioRc, finRc } = req.body;
    await pool.query(
      "UPDATE medicos SET exp_rc=$1, num_cont=$2, f_inic_rc=$3, f_ter_rc=$4 WHERE UPPER(TRIM(folio)) = $5",
      [expRc || null, numCont || null, inicioRc || null, finRc || null, String(folioOficial).trim().toUpperCase()]
    );
    res.json({ exito: true });
  } catch (err) {
    console.error("[preregistro] PATCH /expediente/paso4:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/expediente/subir-archivo", async (req, res) => {
  try {
    const { folderId, archivoObj } = req.body;
    if (!folderId || !archivoObj || !archivoObj.data) {
      return res.json({ exito: false, mensaje: "Archivo o carpeta inválida." });
    }
    // folderId debe ser un único nombre de carpeta de expediente (p. ej. "101 - APELLIDO NOMBRE" o
    // "19_NOMBRE_APELLIDO"): sin separadores de ruta ni puntos, para impedir path traversal.
    const folderRaw = String(folderId);
    const folderSeguro = path.basename(folderRaw);
    if (folderSeguro !== folderRaw || !/^[A-Za-z0-9][A-Za-z0-9 _\-ÑñÁÉÍÓÚáéíóúÜü]{0,119}$/.test(folderSeguro)) {
      return res.status(400).json({ exito: false, mensaje: "Identificador de carpeta de expediente inválido." });
    }
    // Tipo real por magic bytes (PDF/JPEG/PNG) y límite de 20 MB; la extensión sale del tipo
    // detectado, nunca de archivoObj.name (un .html/.svg nunca llega a disco).
    const { buffer, ext } = decodificarArchivo(archivoObj);
    const safeFile = sanitizarNombreBase(archivoObj.name, "documento", 100) + ext;
    const targetDir = rutaDentroDeExpedientes(folderSeguro);
    const targetFile = rutaDentroDeExpedientes(folderSeguro, safeFile);
    if (!targetFile.startsWith(targetDir + path.sep)) {
      return res.status(400).json({ exito: false, mensaje: "Ruta de archivo fuera del directorio de expedientes." });
    }
    fs.mkdirSync(targetDir, { recursive: true });
    fs.writeFileSync(targetFile, buffer);
    await registrarSubida(req, folderSeguro, safeFile, `/expedientes/${encodeURIComponent(folderSeguro)}/${encodeURIComponent(safeFile)}`);

    res.json({ exito: true, url: `/expedientes/${encodeURIComponent(folderSeguro)}/${encodeURIComponent(safeFile)}` });
  } catch (err) {
    if (responderErrorSubidaRegistrada(req, res, err, "expediente/subir-archivo")) return;
    responderError500(res, "expediente/subir-archivo", err);
  }
});

router.post("/expediente/finalizar", validarCuerpo({
  folioTemporal: { etiqueta: "Folio temporal", requerido: true, max: 50 },
  folioOficial: { etiqueta: "Folio oficial", requerido: true, max: 50 },
  entregadoAPriv: { etiqueta: "Entregado a", max: 150 },
  profesor1: { etiqueta: "Profesor 1", max: 150 },
  profesor2: { etiqueta: "Profesor 2", max: 150 },
  privilegiosDictamen: { tipo: "lista", etiqueta: "Privilegios del dictamen", maxElementos: 2000, maxElemento: 2000, objetos: true },
}, { maxTextoLibre: LIMITES.texto }), async (req, res) => {
  const client = await pool.connect();
  try {
    const { folioTemporal, folioOficial, fechaFormatoPriv, fechaEntregaPriv, entregadoAPriv, profesor1, profesor2, privilegiosDictamen } = req.body;
    const folTemp = String(folioTemporal).trim().toUpperCase();
    const folDef = String(folioOficial).trim().toUpperCase();
    const profesoresStr = `${profesor1 || ""} | ${profesor2 || ""}`.toUpperCase();

    await client.query("BEGIN");

    const candRes = await client.query("SELECT priv_sol, fecha_recogio_solicitud, entregado_solicitud_a FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1 LIMIT 1", [folTemp]);
    const textoPrivSol = candRes.rows[0]?.priv_sol || "SOLICITADA";

    await client.query(
      `UPDATE medicos SET
        f_solic_priv = $1, carta_rec_1 = $2,
        priv_sol = $3, carta_dir = $4, estatus_proceso = 'INTEGRACION_EXPEDIENTE',
        fecha_entrega_priv = COALESCE($6, fecha_entrega_priv),
        entregado_a_priv = COALESCE(NULLIF($7, ''), entregado_a_priv)
       WHERE UPPER(TRIM(folio)) = $5`,
      [normalizarFechaISO(fechaFormatoPriv), profesoresStr, textoPrivSol !== "SOLICITADA" ? textoPrivSol : null, textoPrivSol, folDef, normalizarFechaISO(fechaEntregaPriv || candRes.rows[0]?.fecha_recogio_solicitud), entregadoAPriv || candRes.rows[0]?.entregado_solicitud_a || ""]
    );

    if (Array.isArray(privilegiosDictamen) && privilegiosDictamen.length > 0) {
      for (const p of privilegiosDictamen) {
        const estatusDB = p.estatus === "DENEGADO_JEFE" ? "DENEGADO" : "SOLICITADO";
        const codClean = String(p.codigo || "").trim().toUpperCase();
        const catRow = (await client.query(
          "SELECT cod_dep, codigo_dpm, codigo_subcat, subcategoria, privilegio FROM catalogo_privilegios WHERE UPPER(TRIM(codigo_p)) = $1 LIMIT 1",
          [codClean]
        )).rows[0] || {};
        await client.query(
          `INSERT INTO registro_privilegios (folio, cod_dep, dpm, codigo_subcat, subcategoria, codigo_priv, privilegio, vig_priv, motivo_denegacion)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [
            folDef,
            catRow.cod_dep || null,
            catRow.codigo_dpm || null,
            catRow.codigo_subcat || null,
            catRow.subcategoria || null,
            codClean,
            catRow.privilegio || p.nombre || "",
            estatusDB,
            "Dictamen inicial de Jefatura de Servicio",
          ]
        );
      }
    }

    await client.query("DELETE FROM medicos WHERE UPPER(TRIM(folio)) = $1", [folTemp]);
    await client.query("UPDATE candidatos SET estatus = 'EXPEDIENTE_CREADO' WHERE UPPER(TRIM(folio_candidato)) = $1", [folTemp]);

    await client.query("COMMIT");

    // Envío de correo de confirmación de expediente creado al médico
    try {
      const medInfo = await pool.query(
        "SELECT nombre, a_paterno, a_materno, correo FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1",
        [folDef]
      );
      const med = medInfo.rows[0];
      if (med && med.correo && String(med.correo).includes("@")) {
        const nombreCompleto = `${med.nombre || ""} ${med.a_paterno || ""} ${med.a_materno || ""}`.replace(/\s+/g, " ").trim();
        const asunto = `Confirmación de Expediente Creado - Folio Oficial ${folDef}`;
        const html = `
          <div style="font-family: Arial, sans-serif; color: #333; max-width: 600px; margin: auto; border: 1px solid #ddd; border-radius: 8px; overflow: hidden;">
            <div style="background-color: #0d47a1; color: #fff; padding: 18px 24px;">
              <h2 style="margin: 0; font-size: 18px;">Hospital Universitario "Dr. José Eleuterio González"</h2>
              <p style="margin: 4px 0 0; font-size: 13px; opacity: 0.9;">Sistema de Privilegios Médicos — Jefatura de Recursos Humanos</p>
            </div>
            <div style="padding: 24px;">
              <p>Estimado(a) <strong>Dr(a). ${escaparHtml(nombreCompleto)}</strong>,</p>
              <p>Le confirmamos que su documentación ha sido validada y su expediente de credencialización médica ha sido creado exitosamente.</p>
              <div style="background: #f4f7fb; border-left: 4px solid #0d47a1; padding: 12px 16px; margin: 16px 0;">
                <strong>Folio Oficial Asignado:</strong> ${escaparHtml(folDef)}<br>
                <strong>Estatus Actual:</strong> Integración de Expediente / En turno para Comité de Credenciales
              </div>
              <p style="font-size: 13px; color: #555;">Se le notificará por este mismo medio una vez que el Comité de Credenciales emita el dictamen correspondiente sobre sus privilegios.</p>
              <p style="margin-top: 24px; font-size: 12px; color: #777;">Atentamente,<br><strong>Jefatura de Recursos Humanos — Área de Calidad y Privilegios Médicos</strong></p>
            </div>
          </div>`;
        await enviarCorreoInstitucional(String(med.correo).trim().toLowerCase(), asunto, html);
        const operador = operadorDe(req);
        await pool.query(
          "INSERT INTO historial_correos (fecha_envio, folio, correo_destino, tipo_aviso, enviado_por) VALUES (NOW(), $1, $2, $3, $4)",
          [folDef, String(med.correo).trim().toLowerCase(), "CONFIRMACIÓN DE EXPEDIENTE CREADO", operador]
        );
      }
    } catch (eMail) {
      console.warn("Aviso correo confirmación expediente finalizado:", eMail.message);
    }

    res.json({ exito: true, mensaje: `Expediente oficial ${folDef} aperturado y finalizado exitosamente.` });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[preregistro] POST /expediente/finalizar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});


router.patch("/candidatos/:folio/entrega-solicitud", validarCuerpo({
  fechaRecogioSolicitud: { tipo: "fechaFlexible", etiqueta: "Fecha en que recogió la solicitud" },
  entregadoSolicitudA: { etiqueta: "Entregado a", max: 150 },
}), async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").trim().toUpperCase();
    const { recogioSolicitud, fechaRecogioSolicitud, entregadoSolicitudA } = req.body || {};
    if (!folClean) {
      return res.status(400).json({ exito: false, mensaje: "Folio temporal requerido." });
    }
    const recogio = String(recogioSolicitud || "NO").toUpperCase() === "SI" ? "SI" : "NO";
    const fecha = recogio === "SI" ? (String(fechaRecogioSolicitud || "").trim() || null) : null;
    const receptor = recogio === "SI" ? (String(entregadoSolicitudA || "").trim().toUpperCase() || null) : null;

    const upd = await pool.query(
      `UPDATE candidatos
       SET recogio_solicitud = $1,
           fecha_recogio_solicitud = $2,
           entregado_solicitud_a = $3
       WHERE UPPER(TRIM(folio_candidato)) = $4
       RETURNING folio_candidato`,
      [recogio, fecha, receptor, folClean]
    );
    if (upd.rowCount === 0) {
      return res.status(404).json({ exito: false, mensaje: "No se encontró el candidato en la bandeja." });
    }
    res.json({ exito: true });
  } catch (err) {
    console.error("Error en /candidatos/:folio/entrega-solicitud:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

module.exports = router;
