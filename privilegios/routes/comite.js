const express = require("express");
const router = express.Router();
const {
  pool,
  obtenerFechaDDMMYYYYLocal,
  registrarEventoAuditoria,
  registrarCambioExpediente,
  registrarHistorialVigencia,
} = require("../db");
const { operadorDe } = require("../lib/autorizacion");
const { escaparHtml } = require("../lib/html");
const { validarCuerpo, LIMITES } = require("../lib/validacion");

const R_FECHA = (etiqueta, requerido = false) => ({ tipo: "fechaFlexible", etiqueta, requerido });
const R_FOLIO = { etiqueta: "Folio", max: 50 };

// ============================================================================
// UTILIDADES DE FECHAS (Soporta DD/MM/YYYY y YYYY-MM-DD indistintamente)
// ============================================================================
function parsearFecha(val) {
  if (!val) return null;
  if (val instanceof Date) return isNaN(val.getTime()) ? null : val;
  const str = String(val).trim();
  const mLat = str.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})$/);
  if (mLat) return new Date(Number(mLat[3]), Number(mLat[2]) - 1, Number(mLat[1]));
  const mIso = str.match(/^(\d{4})[\/\-](\d{1,2})[\/\-](\d{1,2})/);
  if (mIso) return new Date(Number(mIso[1]), Number(mIso[2]) - 1, Number(mIso[3]));
  return null;
}

function aDDMMYYYY(val) {
  const f = parsearFecha(val);
  if (!f) return String(val || "").trim();
  return `${String(f.getDate()).padStart(2, "0")}/${String(f.getMonth() + 1).padStart(2, "0")}/${f.getFullYear()}`;
}

function aYYYYMMDD(val) {
  const f = parsearFecha(val);
  if (!f) return null;
  return `${f.getFullYear()}-${String(f.getMonth() + 1).padStart(2, "0")}-${String(f.getDate()).padStart(2, "0")}`;
}

function esFechaAnteriorAHoy(val) {
  const f = parsearFecha(val);
  if (!f) return false;
  f.setHours(0, 0, 0, 0);
  const hoy = new Date();
  hoy.setHours(0, 0, 0, 0);
  return f < hoy;
}

// ============================================================================
// 1. SESIONES DE COMITÉ (Listar, Crear, Reprogramar, Cancelar)
// ============================================================================
router.get("/sesiones", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id_sesion, fecha_programada, estatus_sesion, notas_acuerdos FROM sesiones_comite WHERE UPPER(TRIM(estatus_sesion)) <> 'CANCELADA' ORDER BY id_sesion DESC"
    );
    const sesiones = result.rows.map((r) => ({
      id: r.id_sesion,
      fecha: aDDMMYYYY(r.fecha_programada),
      estatus: r.estatus_sesion,
    }));
    res.json({ exito: true, sesiones });
  } catch (err) {
    console.error("[comite] GET /sesiones:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", sesiones: [] });
  }
});

router.post("/sesiones", validarCuerpo({ fecha: R_FECHA("Fecha de la sesión", true) }), async (req, res) => {
  try {
    const { fecha } = req.body;
    const usuarioOperador = operadorDe(req);
    const fechaISO = aYYYYMMDD(fecha);
    const fechaDDMM = aDDMMYYYY(fecha);
    if (!fechaISO) return res.json({ exito: false, mensaje: "Fecha inválida." });

    if (esFechaAnteriorAHoy(fechaISO)) {
      return res.json({ exito: false, mensaje: "No puede aperturar sesiones con fecha anterior al día de hoy." });
    }

    const existe = await pool.query(
      "SELECT 1 FROM sesiones_comite WHERE fecha_programada IN ($1, $2) AND UPPER(TRIM(estatus_sesion)) <> 'CANCELADA'",
      [fechaDDMM, fechaISO]
    );
    if (existe.rows.length > 0) {
      return res.json({ exito: false, mensaje: "Ya existe una agenda activa y aperturada para esta fecha." });
    }

    const idGenerado = `SES-${fechaISO}`;
    await pool.query(
      `INSERT INTO sesiones_comite (id_sesion, fecha_programada, estatus_sesion, notas_acuerdos, folio_direccion)
       VALUES ($1, $2, 'PROGRAMADA', 'Sesión aperturada desde la plataforma', '')`,
      [idGenerado, fechaDDMM]
    );

    await registrarEventoAuditoria(
      "CREAR_SESION_COMITE",
      usuarioOperador || "COMITE",
      `Sesión aperturada: ${idGenerado} (${fechaDDMM})`,
      req
    );

    res.json({ exito: true, idSesion: idGenerado, fecha: fechaDDMM, mensaje: "La agenda para la sesión fue creada exitosamente." });
  } catch (err) {
    console.error("[comite] POST /sesiones:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/reprogramar", validarCuerpo({
  fechaOriginal: R_FECHA("Fecha original", true),
  fechaNueva: R_FECHA("Fecha nueva", true),
}), async (req, res) => {
  const client = await pool.connect();
  try {
    const { fechaOriginal, fechaNueva } = req.body;
    const usuarioOperador = operadorDe(req);
    const origDDMM = aDDMMYYYY(fechaOriginal);
    const origISO = aYYYYMMDD(fechaOriginal);
    const nuevaDDMM = aDDMMYYYY(fechaNueva);
    const nuevaISO = aYYYYMMDD(fechaNueva);

    if (!origDDMM || !nuevaISO) return res.json({ exito: false, mensaje: "Fechas inválidas." });

    await client.query("BEGIN");
    await client.query("UPDATE medicos SET f_sesion_com = $1 WHERE f_sesion_com IN ($2, $3)", [nuevaDDMM, origDDMM, origISO]);
    await client.query(
      "UPDATE sesiones_comite SET fecha_programada = $1, id_sesion = $2 WHERE fecha_programada IN ($3, $4)",
      [nuevaDDMM, `SES-${nuevaISO}`, origDDMM, origISO]
    );
    await client.query("COMMIT");

    await registrarEventoAuditoria(
      "REPROGRAMAR_COMITE",
      usuarioOperador || "COMITE",
      `Sesión reprogramada de ${origDDMM} a ${nuevaDDMM}`,
      req
    );

    res.json({ exito: true, mensaje: "Sesión reprogramada correctamente." });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[comite] POST /reprogramar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

router.post("/cancelar", validarCuerpo({ fechaSesion: R_FECHA("Fecha de la sesión", true) }), async (req, res) => {
  const client = await pool.connect();
  try {
    const { fechaSesion } = req.body;
    const usuarioOperador = operadorDe(req);
    const fDDMM = aDDMMYYYY(fechaSesion);
    const fISO = aYYYYMMDD(fechaSesion);

    await client.query("BEGIN");
    await client.query(
      "UPDATE sesiones_comite SET estatus_sesion = 'CANCELADA' WHERE fecha_programada IN ($1, $2)",
      [fDDMM, fISO]
    );
    await client.query(
      "UPDATE medicos SET f_sesion_com = NULL, estatus_proceso = 'INTEGRACION_EXPEDIENTE' WHERE f_sesion_com IN ($1, $2)",
      [fDDMM, fISO]
    );
    await client.query("COMMIT");

    await registrarEventoAuditoria("CANCELAR_COMITE", usuarioOperador || "COMITE", `Sesión cancelada: ${fDDMM}`, req);
    res.json({ exito: true, mensaje: "Sesión cancelada y expedientes liberados." });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[comite] POST /cancelar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

// ============================================================================
// 2. AGENDA DE MÉDICOS PROGRAMADOS EN SESIÓN
// ============================================================================
async function construirAgendaSesion(fechaSesion) {
  const fDDMM = aDDMMYYYY(fechaSesion);
  const fISO = aYYYYMMDD(fechaSesion);

  const medRes = await pool.query("SELECT * FROM medicos WHERE TRIM(f_sesion_com) IN ($1, $2)", [fDDMM, fISO]);

  const dirRes = await pool.query("SELECT cod_dep, servicio_departamento FROM directorio_jefaturas");
  const dicDep = {};
  dirRes.rows.forEach((r) => {
    const c = String(r.cod_dep || "").trim().toUpperCase();
    const t = String(r.servicio_departamento || "").trim().toUpperCase();
    if (c && t) {
      dicDep[c] = t;
      dicDep[c.replace("-", "")] = t;
    }
  });

  const dpmRes = await pool.query("SELECT codigo_dpm, titulo_dpm, cod_dep FROM listado_dpm");
  const dicDpm = {};
  dpmRes.rows.forEach((r) => {
    const c = String(r.codigo_dpm || "").trim().toUpperCase();
    const t = String(r.titulo_dpm || "").trim().toUpperCase();
    if (c) dicDpm[c] = t;
  });

  const intNuevos = [];
  const extNuevos = [];
  const casosEspeciales = [];
  const yaSesionados = [];

  medRes.rows.forEach((row) => {
    const fol = String(row.folio || "").trim();
    if (!fol || fol.startsWith("ERR-") || fol.startsWith("INFO-")) return;

    const nombreComp = `${row.a_paterno || ""} ${row.a_materno || ""} ${row.nombre || ""}`.replace(/\s+/g, " ").trim() || "SIN NOMBRE";
    const relRaw = String(row.rel_hosp || "HU").toUpperCase().trim();
    const esExterno = relRaw.includes("EXT") || relRaw.includes("SMUANL") || relRaw.includes("PRIV") || relRaw.includes("INVITADO");

    const privPrevios = String(row.priv_en_carta || "").trim();
    const estPriv = String(row.vig_priv || row.estatus_medico || "").toUpperCase().trim();
    const estProc = String(row.estatus_proceso || "").toUpperCase().trim();
    const obs = String(row.observaciones || "").trim();
    const esEspecialEtiqueta = obs.includes("CASO ESPECIAL:");

    const folioCarta = String(row.folio_carta_priv || "").trim();
    const inicPriv = String(row.inic_vig_priv || "").trim();
    const finPriv = String(row.fin_vig_priv || "").trim();

    const tienePrivilegiosPrevios =
      (privPrevios !== "" && privPrevios.toUpperCase() !== "N/A") ||
      ["VIGENTE", "AUTORIZADO", "POR_VENCER", "SUSPENDIDO", "NO_VIGENTE"].includes(estPriv) ||
      (folioCarta !== "" && folioCarta.toUpperCase() !== "N/A") ||
      (inicPriv !== "" && inicPriv.toUpperCase() !== "N/A") ||
      (finPriv !== "" && finPriv.toUpperCase() !== "N/A");

    const esYaSesionado = ["PROCESO_FIRMA", "PRIVILEGIOS_DENEGADOS", "VIGENTE"].includes(estProc);

    const areaRaw = String(row.area_priv || row.dpm_esp || "").trim();
    const dpmTextArr = [];
    const depTextArr = [];

    if (areaRaw) {
      areaRaw.split(",").forEach((cRaw) => {
        const c = cRaw.trim().toUpperCase();
        const codDpm = c.startsWith("DEP") ? c.replace("DEP-", "DPM").replace("DEP", "DPM") : c;
        const titDpm = dicDpm[codDpm] || "";
        dpmTextArr.push(titDpm ? `${titDpm} (${codDpm})` : codDpm);

        let codDep = c.startsWith("DPM") ? c.replace("DPM", "DEP-") : c;
        if (!codDep.includes("-") && codDep.startsWith("DEP")) codDep = codDep.replace("DEP", "DEP-");
        const titDep = dicDep[codDep] || dicDep[codDep.replace("-", "")] || "";
        depTextArr.push(titDep ? `${titDep} (${codDep})` : codDep);
      });
    }

    let depListText = depTextArr.join(", ");
    if (esExterno) {
      depListText = relRaw.includes("SMUANL") || areaRaw.toUpperCase().includes("SMUANL") ? "SMUANL" : "";
    }

    let especialidadSolicitada = String(row.carta_dir || row.priv_sol || "").trim();
    if (!especialidadSolicitada || especialidadSolicitada.toUpperCase() === "N/A") {
      especialidadSolicitada = "No especificada en expediente";
    }

    const medObj = {
      folio: fol,
      nombreCompleto: nombreComp,
      relacion: relRaw,
      dpm: String(row.dpm_esp || row.area_priv || "DPM").trim(),
      areaPrivilegios: areaRaw,
      dpmListText: dpmTextArr.join(", "),
      depListText,
      especialidadSolicitada,
      observaciones: obs,
      finRC: aDDMMYYYY(row.f_ter_rc),
      privilegiosSolicitados: String(row.priv_sol || "").trim(),
      privilegiosPrevios: privPrevios,
      vigenciaCertificados: String(row.fin_vig_cer || "").trim(),
      estatusPrivilegios: estPriv,
      estatusProceso: estProc,
    };

    if (esYaSesionado) yaSesionados.push(medObj);
    else if (esEspecialEtiqueta || tienePrivilegiosPrevios) casosEspeciales.push(medObj);
    else if (!esExterno) intNuevos.push(medObj);
    else extNuevos.push(medObj);
  });

  const ordenar = (a, b) =>
    String(a.areaPrivilegios || "").localeCompare(String(b.areaPrivilegios || ""), undefined, { numeric: true });
  intNuevos.sort(ordenar);
  extNuevos.sort(ordenar);
  casosEspeciales.sort(ordenar);
  yaSesionados.sort(ordenar);

  return {
    exito: true,
    fechaSesion: fDDMM,
    listas: {
      intNuevos,
      extNuevos,
      casosEspeciales,
      yaSesionados,
      intPrimeraVez: intNuevos,
      extPrimeraVez: extNuevos,
      intRenovacion: casosEspeciales.filter((m) => !String(m.relacion).includes("EXT")),
      extRenovacion: casosEspeciales.filter((m) => String(m.relacion).includes("EXT")),
    },
  };
}

router.get("/agenda", async (req, res) => {
  try {
    const fechaSesion = String(req.query.fecha || "").trim();
    if (!fechaSesion) return res.json({ exito: false, mensaje: "Fecha de sesión requerida." });
    const data = await construirAgendaSesion(fechaSesion);
    res.json(data);
  } catch (err) {
    console.error("[comite] GET /agenda:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 3. PROGRAMAR / RETIRAR MÉDICOS Y CASOS ESPECIALES
// ============================================================================
router.post("/programar", validarCuerpo({
  folio: { ...R_FOLIO, requerido: true },
  fechaSesion: R_FECHA("Fecha de la sesión", true),
}), async (req, res) => {
  try {
    const { folio, fechaSesion } = req.body;
    const folClean = String(folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const fDDMM = aDDMMYYYY(fechaSesion);
    const operador = operadorDe(req);

    if (!folClean || !fDDMM) return res.json({ exito: false, mensaje: "Folio y fecha obligatorios." });

    await pool.query(
      "UPDATE medicos SET f_sesion_com = $1, estatus_proceso = 'PROGRAMADO_SESION' WHERE UPPER(TRIM(folio)) = $2",
      [fDDMM, folClean]
    );

    await registrarEventoAuditoria("PROGRAMAR_COMITE", operador, `Folio #${folClean} programado para sesión ${fDDMM}`, req);
    res.json({ exito: true, fechaSesion: fDDMM, mensaje: "Médico programado exitosamente." });
  } catch (err) {
    console.error("[comite] POST /programar:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/quitar-medico", validarCuerpo({ folio: { ...R_FOLIO, requerido: true } }), async (req, res) => {
  try {
    const folClean = String(req.body.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    await pool.query(
      "UPDATE medicos SET f_sesion_com = NULL, estatus_proceso = 'INTEGRACION_EXPEDIENTE' WHERE UPPER(TRIM(folio)) = $1",
      [folClean]
    );
    res.json({ exito: true, mensaje: "Médico retirado de la sesión." });
  } catch (err) {
    console.error("[comite] POST /quitar-medico:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/quitar-multiples", validarCuerpo({
  folios: { tipo: "lista", etiqueta: "Folios", maxElementos: 500, maxElemento: 50 },
}), async (req, res) => {
  try {
    const folios = Array.isArray(req.body.folios) ? req.body.folios : [];
    if (folios.length === 0) return res.json({ exito: false, mensaje: "No se seleccionó ningún médico." });

    const limpios = folios.map((f) => String(f).replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase());
    await pool.query(
      "UPDATE medicos SET f_sesion_com = NULL, estatus_proceso = 'INTEGRACION_EXPEDIENTE' WHERE UPPER(TRIM(folio)) = ANY($1)",
      [limpios]
    );
    res.json({ exito: true, mensaje: `${limpios.length} médicos retirados de la sesión.` });
  } catch (err) {
    console.error("[comite] POST /quitar-multiples:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/caso-especial", validarCuerpo({
  folio: { ...R_FOLIO, requerido: true },
  notaEspecial: { etiqueta: "Nota del caso especial", max: LIMITES.motivo },
}), async (req, res) => {
  try {
    const { folio, notaEspecial, marcar } = req.body;
    const folClean = String(folio || "").trim().toUpperCase();

    const medRes = await pool.query("SELECT observaciones FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folClean]);
    if (medRes.rows.length === 0) return res.json({ exito: false, mensaje: "Folio no encontrado." });

    const obsActual = String(medRes.rows[0].observaciones || "");
    let obsLimpia = obsActual.replace(/\[⭐\s*CASO ESPECIAL:.*?\]\s*/g, "").trim();
    if (marcar) {
      obsLimpia = `[⭐ CASO ESPECIAL: ${notaEspecial}]\n${obsLimpia}`.trim();
    }

    await pool.query("UPDATE medicos SET observaciones = $1 WHERE UPPER(TRIM(folio)) = $2", [obsLimpia, folClean]);
    res.json({ exito: true, mensaje: marcar ? "Expediente marcado como Caso Especial." : "Etiqueta especial removida." });
  } catch (err) {
    console.error("[comite] POST /caso-especial:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 4. PROCEDIMIENTOS PARA DICTAMEN Y ASENTAMIENTO GRANULAR
// ============================================================================
router.get("/procedimientos/:folio", async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").trim().toUpperCase();
    const result = await pool.query(
      "SELECT * FROM registro_privilegios WHERE UPPER(TRIM(folio)) = $1 ORDER BY codigo_priv ASC",
      [folClean]
    );

    const procedimientos = result.rows.map((row, idx) => ({
      filaIndex: idx + 1,
      codigo: row.codigo_priv || "",
      procedimiento: row.privilegio || "",
      subcategoria: row.subcategoria || "",
      tituloDpm: row.dpm || "",
      estatusActual: row.vig_priv || "SOLICITADO",
      motivoDenegacion: row.motivo_denegacion || "",
    }));

    res.json({ exito: true, procedimientos });
  } catch (err) {
    console.error("[comite] GET /procedimientos/:folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", procedimientos: [] });
  }
});

// Cada dictamen es { codigo, estatus, motivo }: el motivo de denegación queda acotado por el tamaño
// serializado del elemento (LIMITES.motivo + margen para código y estatus).
router.post("/dictamen", validarCuerpo({
  folio: R_FOLIO,
  folioMedico: R_FOLIO,
  fechaSesion: R_FECHA("Fecha de la sesión"),
  fechaInicio: R_FECHA("Inicio de vigencia"),
  fechaFin: R_FECHA("Fin de vigencia"),
  dictamenes: { tipo: "lista", etiqueta: "Dictámenes", maxElementos: 2000, maxElemento: LIMITES.motivo + 300, objetos: true },
}, { maxTextoLibre: LIMITES.comentario }), async (req, res) => {
  const client = await pool.connect();
  try {
    const p = req.body;
    const folTarget = String(p.folio || p.folioMedico || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const dictamenes = Array.isArray(p.dictamenes) ? p.dictamenes : [];
    const operador = operadorDe(req);
    const fechaSesion = p.fechaSesion ? aDDMMYYYY(p.fechaSesion) : null;
    const fechaSesionISO = p.fechaSesion ? aYYYYMMDD(p.fechaSesion) : null;
    const fechaIniISO = aYYYYMMDD(p.fechaInicio);
    const fechaFinISO = aYYYYMMDD(p.fechaFin);

    if (!folTarget) return res.json({ exito: false, mensaje: "Folio obligatorio." });

    await client.query("BEGIN");

    let totalAut = 0;
    let totalDen = 0;

    for (const item of dictamenes) {
      const cod = String(item.codigo || item.codigo_priv || "").trim().toUpperCase();
      const estRaw = String(item.estatus || "AUTORIZADO").trim().toUpperCase();
      const esDenegado = estRaw.includes("DEN") || estRaw.includes("RECHAZ");

      const estatusDB = esDenegado ? "DENEGADO" : "PRE_AUTORIZADO";
      const motivoDB = esDenegado ? item.motivo || "Dictamen del Comité" : null;

      if (esDenegado) totalDen++;
      else totalAut++;

      if (cod) {
        await client.query(
          `UPDATE registro_privilegios
           SET vig_priv = $1,
               motivo_denegacion = $2,
               f_sesion_com = COALESCE($3, f_sesion_com),
               inic_vig_priv = COALESCE($4, inic_vig_priv),
               fin_vig_priv = COALESCE($5, fin_vig_priv)
           WHERE UPPER(TRIM(folio)) = $6 AND UPPER(TRIM(codigo_priv)) = $7`,
          [estatusDB, motivoDB, fechaSesionISO, fechaIniISO, fechaFinISO, folTarget, cod]
        );
      }
    }

    const nuevoEstatus = totalDen > 0 && totalAut === 0 ? "PRIVILEGIOS_DENEGADOS" : "PROCESO_FIRMA";
    await client.query(
      `UPDATE medicos
       SET estatus_proceso = $1,
           f_sesion_com = COALESCE($2, f_sesion_com),
           inic_vig_priv = COALESCE($3, inic_vig_priv),
           fin_vig_priv = COALESCE($4, fin_vig_priv)
       WHERE UPPER(TRIM(folio)) = $5`,
      [nuevoEstatus, fechaSesion, fechaIniISO, fechaFinISO, folTarget]
    );

    await client.query("COMMIT");

    await registrarCambioExpediente(
      folTarget,
      "DICTAMEN COMITÉ",
      `PRE-AUTORIZADOS: ${totalAut} | DENEGADOS: ${totalDen} | ESTATUS: ${nuevoEstatus}`,
      operador
    );

    if (p.fechaFin) {
      await registrarHistorialVigencia(folTarget, "PRIVILEGIOS", aDDMMYYYY(p.fechaFin), "");
    }

    res.json({
      exito: true,
      mensaje: `Dictamen asentado. Pre-Autorizados: ${totalAut}, Denegados: ${totalDen}.`,
    });
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("[comite] POST /dictamen:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    client.release();
  }
});

// ============================================================================
// 5. ORDEN DEL DÍA IMPRIMIBLE EN HTML (Sustituye PDF de Google Drive)
// ============================================================================
router.get("/orden-dia", async (req, res) => {
  try {
    const fechaSesion = String(req.query.fecha || "").trim();
    if (!fechaSesion) return res.status(400).send("Falta parámetro ?fecha=DD/MM/YYYY");

    const data = await construirAgendaSesion(fechaSesion);
    const L = data.listas;

    const generarTabla = (titulo, lista) => {
      if (!lista || lista.length === 0) return "";
      const e = escaparHtml;
      let t = `<div class="sec-title">${e(titulo)} (${lista.length} especialistas)</div>`;
      t += `<table><thead><tr>
        <th style="width:7%; text-align:center;">FOLIO</th>
        <th style="width:23%">NOMBRE DE ESPECIALISTA</th>
        <th style="width:25%">TÍTULO Y CLAVE DE DPM ASIGNADO</th>
        <th style="width:20%">DEPARTAMENTO O SERVICIO</th>
        <th style="width:25%">TÍTULO DE PRIVILEGIOS SOLICITADOS</th>
      </tr></thead><tbody>`;
      lista.forEach((m) => {
        const esEsp = m.observaciones.includes("CASO ESPECIAL");
        const nota = esEsp ? (m.observaciones.match(/\[⭐\s*CASO ESPECIAL:(.*?)\]/) || [])[1] || "" : "";
        const tag = esEsp ? `<br><span class="badge-es">★ ${e(nota)}</span>` : "";
        t += `<tr>
          <td style="text-align:center;"><strong>${e(m.folio)}</strong></td>
          <td><strong>${e(m.nombreCompleto)}</strong>${tag}</td>
          <td>${e(m.dpmListText || "N/A")}</td>
          <td>${e(m.depListText || "")}</td>
          <td>${e(m.especialidadSolicitada || "N/A")}</td>
        </tr>`;
      });
      t += "</tbody></table>";
      return t;
    };

    const html = `<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
      <title>Orden del Día - Sesión ${escaparHtml(data.fechaSesion)}</title>
      <style>
        body { font-family: Helvetica, Arial, sans-serif; font-size: 11px; color: #000; margin: 20px; }
        h2 { color: #0d6efd; margin: 0 0 4px 0; }
        h3 { color: #333; margin: 0 0 10px 0; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 10px; }
        th, td { border: 1px solid #888; padding: 6px; text-align: left; vertical-align: middle; }
        th { background-color: #e0e0e0; font-weight: bold; text-transform: uppercase; }
        .sec-title { background-color: #000; color: #fff; padding: 6px; font-weight: bold; font-size: 12px; margin-top: 15px; margin-bottom: 5px; }
        .badge-es { color: #d9534f; font-weight: bold; font-size: 9px; }
        @media print { .no-print { display: none; } }
      </style></head><body>
      <div class="no-print" style="margin-bottom: 15px; text-align: right;">
        <button onclick="window.print()" style="padding: 8px 16px; background: #0d6efd; color: #fff; border: none; border-radius: 4px; cursor: pointer; font-weight: bold;">🖨️ Imprimir / Guardar PDF</button>
      </div>
      <h2>Comité de Credenciales y Privilegios</h2>
      <h3>Orden del Día — Sesión Programada: ${escaparHtml(data.fechaSesion)}</h3>
      <div style="border-bottom: 2px solid #000; margin-bottom: 15px;"></div>
      ${generarTabla("1. Cuerpo Médico (Internos) — Nuevo Ingreso", L.intNuevos)}
      ${generarTabla("2. Especialistas Externos — Nuevo Ingreso", L.extNuevos)}
      ${generarTabla("3. Casos Especiales y Revisiones Extraordinarias", L.casosEspeciales)}
      <div style="margin-top: 25px; text-align: center; font-size: 10px; color: #555;">
        Documento generado por el Sistema de Privilegios Médicos — Fecha de emisión: ${obtenerFechaDDMMYYYYLocal()}
      </div></body></html>`;

    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.send(html);
  } catch (err) {
    console.error("[comite] GET /orden-dia:", err);
    res.status(500).send("Error generando Orden del Día.");
  }
});

module.exports = router;
