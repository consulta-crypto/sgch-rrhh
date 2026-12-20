const express = require("express");
const crypto = require("crypto");
const router = express.Router();
const {
  pool,
  obtenerFechaHoraLocal,
  obtenerFechaDDMMYYYYLocal,
  registrarCambioExpediente,
  registrarHistorialVigencia,
} = require("../db");
const { enviarCorreoInstitucional } = require("../mailer");
const { escaparHtml } = require("../lib/html");
const { exigirPermiso, esAdministrador, operadorDe, rolDeSesion } = require("../lib/autorizacion");
const { validarCuerpo, LIMITES } = require("../lib/validacion");
const R_FOLIO = { etiqueta: "Folio", max: 50 };

const CORREO_REMITENTE_CALIDAD = "calidad.rh.hu@gmail.com";

// Token de refrendo: "TK-" + 10 caracteres de un alfabeto sin caracteres ambiguos (0/O, 1/I/L),
// generado con crypto (≈50 bits). /autenticar lo normaliza a mayúsculas y sin espacios.
const ALFABETO_TOKEN = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function generarTokenRefrendo() {
  let t = "";
  for (let i = 0; i < 10; i++) t += ALFABETO_TOKEN[crypto.randomInt(ALFABETO_TOKEN.length)];
  return "TK-" + t;
}

// Autorización por módulo (lib/autorizacion.js). El router se monta detrás de verificarJWT (index.js).
// Basta con tener uno de los módulos indicados; con { escritura: true } además se rechazan los roles
// de solo lectura.
const exigirModulos = (modulos, { escritura = false } = {}) => exigirPermiso(modulos, { escritura });

// Ámbito de jefaturas: administradores (SUPER_ADMIN o módulo admin) ven todos los servicios; cualquier
// otro usuario solo su propio servicio, deducido de su rol DEP-xxx o de su área (cod_dep o nombre del
// servicio en directorio_jefaturas). Devuelve null = sin restricción, o un Set de cod_dep permitidos.
async function serviciosPermitidos(req) {
  if (await esAdministrador(req)) return null;
  const rol = rolDeSesion(req);
  const area = String((req.usuarioSesion && req.usuarioSesion.area) || "").trim().toUpperCase();
  const codigos = [rol, area].filter((v) => /^DEP[-_]/.test(v)).map((v) => v.replace(/^DEP_/, "DEP-"));
  const r = await pool.query(
    `SELECT DISTINCT UPPER(TRIM(cod_dep)) AS cod FROM directorio_jefaturas
     WHERE UPPER(TRIM(cod_dep)) = ANY($1::text[]) OR ($2 <> '' AND UPPER(TRIM(servicio_departamento)) = $2)`,
    [codigos, area]
  );
  return new Set(r.rows.map((x) => x.cod).filter(Boolean));
}
async function exigirServicioPropio(req, res, codigo) {
  const permitidos = await serviciosPermitidos(req);
  if (permitidos === null) return true;
  const cod = String(codigo || "").trim().toUpperCase().replace(/^DEP_/, "DEP-");
  if (cod && cod !== "TODOS" && permitidos.has(cod)) return true;
  res.status(403).json({ exito: false, mensaje: "Acceso denegado: solo puede consultar su propio servicio." });
  return false;
}

// ============================================================================
// 1. AUTENTICAR MÉDICO POR FOLIO Y TOKEN DE REFRENDO
// ============================================================================
router.post("/autenticar", exigirModulos(["portal", "consulta"]), validarCuerpo({
  folio: { ...R_FOLIO, requerido: true },
  token: { etiqueta: "Clave de refrendo", requerido: true, max: 50 },
}), async (req, res) => {
  try {
    const folClean = String(req.body.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const tokenClean = String(req.body.token || "").trim().toUpperCase().replace(/\s+/g, "");

    if (!folClean || !tokenClean) {
      return res.json({
        exito: false,
        mensaje: "Debe ingresar su Folio Único y la Clave Token de acceso proporcionada por su Servicio.",
      });
    }

    const tokRes = await pool.query(
      "SELECT * FROM tokens_refrendo WHERE UPPER(TRIM(folio)) = $1 AND UPPER(TRIM(token_acceso)) = $2 LIMIT 1",
      [folClean, tokenClean]
    );

    if (tokRes.rows.length === 0) {
      return res.json({
        exito: false,
        mensaje: "La Clave Token ingresada no es válida para este Folio o no existe.",
      });
    }

    const estTok = String(tokRes.rows[0].estatus_token || "").trim().toUpperCase();
    if (estTok === "CONSUMIDO" || estTok.startsWith("USADO")) {
      return res.json({
        exito: false,
        mensaje: "⚠️ Este TOKEN ya fue consumido y se encuentra inhabilitado. Si requiere actualizar sus datos nuevamente, solicite un nuevo Token a la Jefatura de su Servicio o al equipo de Calidad.",
      });
    }
    if (estTok !== "ACTIVO") {
      return res.json({ exito: false, mensaje: "La Clave Token ingresada ha sido inhabilitada o cancelada." });
    }

    const medRes = await pool.query("SELECT * FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folClean]);
    if (medRes.rows.length === 0) {
      return res.json({ exito: false, mensaje: "El Folio fue validado pero no se encontraron sus datos en el padrón." });
    }

    const rowM = medRes.rows[0];
    const nombreComp = `${rowM.a_paterno || ""} ${rowM.a_materno || ""} ${rowM.nombre || ""}`
      .replace(/\s+/g, " ")
      .trim() || "SIN NOMBRE";

    res.json({
      exito: true,
      medico: {
        folio: rowM.folio,
        nombreCompleto: nombreComp,
        relacionHospital: String(rowM.rel_hosp || "HU").trim(),
        dpm: String(rowM.dpm_esp || rowM.area_priv || "").trim(),
        correo: String(rowM.correo || "").trim(),
        telefono: String(rowM.t_celular || "").trim(),
      },
    });
  } catch (err) {
    console.error("[portal] POST /autenticar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 2. PROCESAR REFRENDO Y CONSUMIR TOKEN
// ============================================================================
router.post("/refrendo", exigirModulos(["portal"], { escritura: true }), validarCuerpo({
  folio: { ...R_FOLIO, requerido: true },
  correo: { tipo: "correo", etiqueta: "Correo electrónico", requerido: true },
  telefono: { tipo: "telefono", etiqueta: "Teléfono" },
}, { maxTextoLibre: LIMITES.texto }), async (req, res) => {
  const client = await pool.connect();
  try {
    const folClean = String(req.body.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const correoClean = String(req.body.correo || "").trim().toLowerCase();
    const telClean = String(req.body.telefono || "").trim();
    const esSoloConfirmacion = req.body.esSoloConfirmacion === true;

    if (!correoClean || !correoClean.includes("@")) {
      return res.json({ exito: false, mensaje: "Proporcione una dirección de correo válida." });
    }

    const fechaHora = obtenerFechaHoraLocal();
    const [d, m, y] = obtenerFechaDDMMYYYYLocal().split("/");
    const fechaDosAnios = `${d}/${m}/${Number(y) + 2}`;

    await client.query("BEGIN");

    await client.query(
      `UPDATE tokens_refrendo
       SET estatus_token = 'CONSUMIDO', fecha_consum = $1
       WHERE UPPER(TRIM(folio)) = $2 AND UPPER(TRIM(estatus_token)) = 'ACTIVO'`,
      [fechaHora, folClean]
    );

    await client.query(
      "UPDATE medicos SET correo = $1, t_celular = $2 WHERE UPPER(TRIM(folio)) = $3",
      [correoClean, telClean, folClean]
    );

    await client.query("COMMIT");

    const descAuditoria = esSoloConfirmacion
      ? "RATIFICACIÓN DE DATOS (TOKEN CONSUMIDO)"
      : "ACTUALIZACIÓN DE DATOS (TOKEN CONSUMIDO)";

    await registrarCambioExpediente(
      folClean,
      "REFRENDO BIANUAL PORTAL",
      `${descAuditoria} -> CORREO: ${correoClean} | TEL: ${telClean}`,
      "MÉDICO_PORTAL"
    );
    await registrarHistorialVigencia(folClean, "REFRENDO DATOS", fechaDosAnios, "PORTAL_MEDICO");

    res.json({
      exito: true,
      mensaje: esSoloConfirmacion
        ? "¡Gracias por ratificar sus datos! Su información ha sido refrendada por 2 años. Su clave TOKEN ha sido inhabilitada."
        : "¡Datos guardados exitosamente! Su información fue actualizada y refrendada por 2 años. Su clave TOKEN ha sido inhabilitada.",
    });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[portal] POST /refrendo:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor al registrar el refrendo." });
  } finally {
    client.release();
  }
});

// ============================================================================
// 3. GENERAR TOKEN INDIVIDUAL PARA MÉDICO
// ============================================================================
router.post("/generar-token", exigirModulos(["consulta", "portal", "jefaturas"], { escritura: true }), validarCuerpo({
  folio: { ...R_FOLIO, requerido: true },
}), async (req, res) => {
  try {
    const folClean = String(req.body.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const creador = operadorDe(req, CORREO_REMITENTE_CALIDAD);
    const fechaHora = obtenerFechaHoraLocal();

    await pool.query(
      `UPDATE tokens_refrendo
       SET estatus_token = 'CANCELADO_REEMPLAZADO'
       WHERE UPPER(TRIM(folio)) = $1 AND UPPER(TRIM(estatus_token)) = 'ACTIVO'`,
      [folClean]
    );

    const nuevoToken = generarTokenRefrendo();

    await pool.query(
      `INSERT INTO tokens_refrendo (folio, token_acceso, estatus_token, fecha_genera, fecha_consum, creado_por)
       VALUES ($1, $2, 'ACTIVO', $3, NULL, $4)`,
      [folClean, nuevoToken, fechaHora, creador]
    );

    res.json({
      exito: true,
      folio: folClean,
      tokenGenerado: nuevoToken,
      mensaje: `Nuevo Token ${nuevoToken} generado exitosamente para el Folio ${folClean}`,
    });
  } catch (err) {
    console.error("[portal] POST /generar-token:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor al generar el token." });
  }
});

// ============================================================================
// 4. REPORTES MASIVOS A JEFATURAS DE SERVICIO (Por COD_DEP)
// ============================================================================
async function obtenerMedicosDeServicio(codigoTarget) {
  const codTargetUpper = String(codigoTarget || "").trim().toUpperCase();

  const tokRes = await pool.query("SELECT folio, token_acceso FROM tokens_refrendo WHERE UPPER(TRIM(estatus_token)) = 'ACTIVO'");
  const mapTokens = {};
  tokRes.rows.forEach((t) => {
    if (t.folio) mapTokens[String(t.folio).trim().toUpperCase()] = t.token_acceso;
  });

  const dpmsDelDepto = [];
  if (codTargetUpper !== "TODOS" && codTargetUpper.startsWith("DEP-")) {
    const catRes = await pool.query("SELECT DISTINCT codigo_dpm FROM catalogo_privilegios WHERE UPPER(TRIM(cod_dep)) = $1", [codTargetUpper]);
    catRes.rows.forEach((p) => {
      const dpm = String(p.codigo_dpm || "").trim().toUpperCase();
      if (dpm) dpmsDelDepto.push(dpm);
    });
  } else {
    dpmsDelDepto.push(codTargetUpper);
  }

  const medRes = await pool.query("SELECT * FROM medicos WHERE UPPER(TRIM(estatus_medico)) = 'ACTIVO'");
  const medicosFiltrados = [];

  medRes.rows.forEach((row) => {
    const folio = String(row.folio || "").trim().toUpperCase();
    if (!folio || folio.startsWith("ERR-") || folio.startsWith("ESP-")) return;

    const dpmMedico = String(row.dpm_esp || row.area_priv || "").toUpperCase();
    let match = codTargetUpper === "TODOS";
    if (!match) {
      dpmsDelDepto.forEach((dpm) => {
        if (dpm && (dpmMedico.includes(dpm) || dpmMedico.includes(codTargetUpper))) match = true;
      });
    }

    if (match) {
      const nombreComp = `${row.a_paterno || ""} ${row.a_materno || ""} ${row.nombre || ""}`.replace(/\s+/g, " ").trim();
      medicosFiltrados.push({
        folio,
        nombreCompleto: nombreComp,
        relacion: String(row.rel_hosp || "HU").trim(),
        dpmAsignado: dpmMedico,
        correo: String(row.correo || "").trim(),
        estatusOperativo: String(row.estatus_proceso || "VIGENTE").toUpperCase().trim(),
        tokenAcceso: mapTokens[folio] || "SIN_TOKEN",
      });
    }
  });

  medicosFiltrados.sort((a, b) => a.nombreCompleto.localeCompare(b.nombreCompleto));
  return medicosFiltrados;
}

router.get("/servicios-jefaturas", exigirModulos("jefaturas"), async (req, res) => {
  try {
    const dirRes = await pool.query("SELECT * FROM directorio_jefaturas ORDER BY servicio_departamento ASC");
    const permitidos = await serviciosPermitidos(req);
    const listaServicios = [];
    const vistos = new Set();

    dirRes.rows.forEach((row) => {
      const codDep = String(row.cod_dep || "").trim().toUpperCase();
      const nomServ = String(row.servicio_departamento || "").trim();
      const nomJefe = String(row.nombre_titulo || "").trim() || "Jefe de Servicio";
      const correoJefe = String(row.correo_jefatura || "").trim().toLowerCase() || CORREO_REMITENTE_CALIDAD;

      if (permitidos !== null && !permitidos.has(codDep)) return;
      if (codDep && nomServ && !vistos.has(codDep)) {
        vistos.add(codDep);
        listaServicios.push({
          codigoDpm: codDep,
          nombreServicio: nomServ,
          jefe: nomJefe,
          correo: correoJefe,
        });
      }
    });

    res.json({ exito: true, servicios: listaServicios });
  } catch (err) {
    console.error("[portal] GET /servicios-jefaturas:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/medicos-servicio/:codigo", exigirModulos("jefaturas"), async (req, res) => {
  try {
    if (!(await exigirServicioPropio(req, res, req.params.codigo))) return;
    const medicos = await obtenerMedicosDeServicio(req.params.codigo);
    res.json({ exito: true, total: medicos.length, medicos });
  } catch (err) {
    console.error("[portal] GET /medicos-servicio/:codigo:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/tokens-masivos", exigirModulos("jefaturas", { escritura: true }), validarCuerpo({
  codigoTarget: { etiqueta: "Código de servicio", max: 30 },
}), async (req, res) => {
  try {
    const { codigoTarget } = req.body;
    if (!(await exigirServicioPropio(req, res, codigoTarget))) return;
    const medicos = await obtenerMedicosDeServicio(codigoTarget);
    const fechaHora = obtenerFechaHoraLocal();
    const creador = operadorDe(req, CORREO_REMITENTE_CALIDAD);
    let generados = 0;

    for (const m of medicos) {
      if (m.tokenAcceso === "SIN_TOKEN") {
        const nuevoToken = generarTokenRefrendo();
        await pool.query(
          `INSERT INTO tokens_refrendo (folio, token_acceso, estatus_token, fecha_genera, fecha_consum, creado_por)
           VALUES ($1, $2, 'ACTIVO', $3, NULL, $4)`,
          [m.folio, nuevoToken, fechaHora, creador]
        );
        generados++;
      }
    }

    res.json({ exito: true, mensaje: `Se generaron ${generados} nuevos Tokens de acceso.` });
  } catch (err) {
    console.error("[portal] POST /tokens-masivos:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/enviar-reporte-jefatura", exigirModulos("jefaturas", { escritura: true }), validarCuerpo({
  codigoDep: { etiqueta: "Código de servicio", requerido: true, max: 30 },
  nombreServicio: { etiqueta: "Nombre del servicio", max: 200 },
  correoJefeTarget: { tipo: "correo", etiqueta: "Correo de la jefatura", requerido: true },
  mensajePersonalizado: { etiqueta: "Mensaje personalizado", max: LIMITES.comentario },
}), async (req, res) => {
  try {
    const { codigoDep, nombreServicio, correoJefeTarget, mensajePersonalizado } = req.body;
    if (!(await exigirServicioPropio(req, res, codigoDep))) return;
    // Una jefatura (no administrador) solo puede enviar el reporte, que incluye los tokens de refrendo,
    // al correo registrado de su propio servicio en directorio_jefaturas.
    if (!(await esAdministrador(req))) {
      const dir = await pool.query(
        "SELECT LOWER(TRIM(correo_jefatura)) AS correo FROM directorio_jefaturas WHERE UPPER(TRIM(cod_dep)) = $1",
        [String(codigoDep || "").trim().toUpperCase().replace(/^DEP_/, "DEP-")]
      );
      const registrados = new Set(dir.rows.map((x) => x.correo).filter(Boolean));
      if (!registrados.has(String(correoJefeTarget || "").trim().toLowerCase())) {
        return res.status(403).json({ exito: false, mensaje: "Solo puede enviar el reporte al correo registrado de su jefatura." });
      }
    }
    const medicos = await obtenerMedicosDeServicio(codigoDep);

    if (medicos.length === 0) {
      return res.json({ exito: false, mensaje: `No hay médicos registrados en el padrón para ${nombreServicio}.` });
    }

    const correoDestino = String(correoJefeTarget || "").trim();
    if (!correoDestino || !correoDestino.includes("@")) {
      return res.json({ exito: false, mensaje: "El correo electrónico destino no es válido." });
    }

    const fechaFormat = obtenerFechaDDMMYYYYLocal();
    const asunto = `📋 Padrón Oficial y Claves de Refrendo Bianual | ${nombreServicio} (${fechaFormat})`;

    let html = `<div style="font-family: Arial, sans-serif; color: #333; max-width: 850px; margin: auto;">
      <h2 style="color:#0d6efd; border-bottom: 2px solid #0d6efd; padding-bottom: 5px;">Subdirección de Asistencia Hospitalaria</h2>
      <h4>Reporte Oficial de Privilegios Médicos y Claves Token de Refrendo</h4>
      <p><strong>Servicio / Departamento:</strong> ${escaparHtml(nombreServicio)}<br>
      <strong>Fecha de Emisión:</strong> ${fechaFormat}</p>`;

    if (mensajePersonalizado && mensajePersonalizado.trim() !== "") {
      html += `<div style="background-color:#e7f1ff; border-left:4px solid #0d6efd; padding:12px; margin-bottom:20px; font-size:13px;">
        <strong>Aviso del Departamento de Calidad:</strong><br>${escaparHtml(mensajePersonalizado).replace(/\n/g, "<br>")}</div>`;
    }

    html += `<p style="font-size:13px;">Estimado(a) Jefe(a) de Servicio:</p>
      <p style="font-size:13px;">Se adjunta el listado oficial de médicos especialistas de su área, indicando su estatus operativo y la <strong>Clave Token</strong> requerida para el refrendo bianual de su expediente en la plataforma:</p>
      <table style="border-collapse:collapse; width:100%; border:1px solid #ccc; font-size: 12px; margin-top:15px;">
      <tr style="background-color:#0d6efd; color:#ffffff;">
        <th style="padding:8px; border:1px solid #ccc;">Folio</th>
        <th style="padding:8px; border:1px solid #ccc;">Especialista</th>
        <th style="padding:8px; border:1px solid #ccc;">Contratación</th>
        <th style="padding:8px; border:1px solid #ccc;">Estatus Operativo</th>
        <th style="padding:8px; border:1px solid #ccc; text-align:center;">Token de Refrendo</th>
      </tr>`;

    medicos.forEach((m) => {
      let colorBadge = "#198754";
      if (m.estatusOperativo.includes("RIESGO") || m.estatusOperativo.includes("POR_VENCER")) colorBadge = "#ffc107";
      if (m.estatusOperativo.includes("SUSPENDIDO") || m.estatusOperativo.includes("NO_VIGENTE")) colorBadge = "#dc3545";

      const txtToken =
        m.tokenAcceso !== "SIN_TOKEN"
          ? `<span style="font-family:monospace; font-weight:bold; color:#0d6efd; font-size:14px;">${escaparHtml(m.tokenAcceso)}</span>`
          : `<span style="color:#999; font-style:italic;">Sin Token Activo</span>`;

      html += `<tr>
        <td style="padding:8px; border:1px solid #ccc; text-align:center;"><strong>${escaparHtml(m.folio)}</strong></td>
        <td style="padding:8px; border:1px solid #ccc;">${escaparHtml(m.nombreCompleto)}</td>
        <td style="padding:8px; border:1px solid #ccc; text-align:center;">${escaparHtml(m.relacion)}</td>
        <td style="padding:8px; border:1px solid #ccc; text-align:center; font-weight:bold; color:${colorBadge};">${escaparHtml(m.estatusOperativo)}</td>
        <td style="padding:8px; border:1px solid #ccc; text-align:center;">${txtToken}</td>
      </tr>`;
    });

    html += `</table><br><div style="font-size:12px; color:#555; background-color:#f8f9fa; padding:10px; border-radius:5px;">
      <strong>Instrucciones para la Jefatura:</strong><br>
      1. Entregue a cada médico su Folio y Clave Token (Uso Personal).<br>
      2. El médico debe ingresar al Portal Institucional para ratificar o actualizar sus datos de contacto.<br>
      3. La clave es de uso único y vencerá automáticamente al guardar la información.</div>
      <hr style="border:0; border-top:1px solid #eee; margin-top:25px;">
      <p style="font-size:11px; color:#999; text-align:center;">Sistema de Control de Privilegios Médicos | Hospital Universitario</p></div>`;

    await enviarCorreoInstitucional(correoDestino, asunto, html, { envolverPlantilla: false });
    res.json({ exito: true, mensaje: "Informe oficial enviado correctamente." });
  } catch (err) {
    console.error("[portal] POST /enviar-reporte-jefatura:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

module.exports = router;
