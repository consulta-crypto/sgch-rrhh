const cron = require("node-cron");
const {
  pool,
  obtenerFechaDDMMYYYYLocal,
  registrarCambioExpediente,
  registrarHistorialCorreo,
} = require("./db");
const { enviarCorreoInstitucional } = require("./mailer");
const { escaparHtml } = require("./lib/html");

const CORREO_CALIDAD = "calidad.rh.hu@gmail.com";

function evaluarCertificado(textoAF, hoy) {
  if (!textoAF || String(textoAF).trim() === "" || String(textoAF).trim() === "N/A") return "SIN_FECHA";
  const regex = /(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{2,4})/g;
  let match;
  const fechas = [];
  while ((match = regex.exec(String(textoAF))) !== null) {
    const d = parseInt(match[1], 10);
    const m = parseInt(match[2], 10) - 1;
    let y = parseInt(match[3], 10);
    if (y < 100) y += 2000;
    const f = new Date(y, m, d);
    if (!isNaN(f.getTime())) fechas.push(f);
  }
  if (fechas.length === 0) return "SIN_FECHA";

  const minFecha = fechas.reduce((pre, cur) => (pre.getTime() < cur.getTime() ? pre : cur));
  minFecha.setHours(0, 0, 0, 0);
  const difDias = Math.ceil((minFecha.getTime() - hoy.getTime()) / (1000 * 60 * 60 * 24));
  if (difDias < 0) return "VENCIDO";
  if (difDias <= 60) return "POR_VENCER";
  return "VIGENTE";
}

function evaluarRC(fechaStr, hoy) {
  if (!fechaStr || fechaStr === "N/A" || String(fechaStr).trim() === "") return "SIN_FECHA";
  const strClean = String(fechaStr).trim();
  let f = null;
  const match = strClean.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{2,4})$/);
  if (match) {
    let y = parseInt(match[3], 10);
    if (y < 100) y += 2000;
    f = new Date(y, parseInt(match[2], 10) - 1, parseInt(match[1], 10));
  } else {
    const matchISO = strClean.match(/^(\d{4})[\/\-](\d{1,2})[\/\-](\d{1,2})/);
    if (matchISO) f = new Date(parseInt(matchISO[1], 10), parseInt(matchISO[2], 10) - 1, parseInt(matchISO[3], 10));
  }
  if (!f || isNaN(f.getTime())) return "SIN_FECHA";
  f.setHours(0, 0, 0, 0);
  const dif = Math.ceil((f.getTime() - hoy.getTime()) / (1000 * 60 * 60 * 24));
  if (dif < 0) return "VENCIDO";
  if (dif <= 60) return "POR_VENCER";
  return "VIGENTE";
}

async function ejecutarRobotVigilanciaDiaria(enviarCorreo = true) {
  const inicio = Date.now();
  const medRes = await pool.query(
    "SELECT * FROM medicos WHERE UPPER(TRIM(estatus_medico)) = $1 AND COALESCE(UPPER(TRIM(estatus_proceso)), $2) NOT IN ($3, $4)",
    ["ACTIVO", "", "NUEVO_INGRESO", "INTEGRACION_EXPEDIENTE"]
  );

  const hoy = new Date();
  hoy.setHours(0, 0, 0, 0);

  const suspendidos = [];
  const enRiesgo = [];

  for (const row of medRes.rows) {
    const folio = String(row.folio || "").trim();
    if (!folio || folio.startsWith("ERR-") || folio.startsWith("ESP-")) continue;

    const rel = String(row.rel_hosp || "").toUpperCase();
    const textoAF = String(row.fin_vig_cer || "").trim();
    const textoAQ = String(row.priv_en_carta || "").trim();
    const folioCarta = String(row.folio_carta_priv || "").trim();
    const finRC = String(row.f_ter_rc || "").trim();
    const estProcActual = String(row.estatus_proceso || "").toUpperCase().trim();

    const esNuevo = (textoAQ === "" || textoAQ === "N/A") && (folioCarta === "" || folioCarta === "N/A");
    if (esNuevo) continue;

    const yaSuspendido = estProcActual === "SUSPENDIDO_POR_VIGENCIA" || estProcActual === "SUSPENDIDO";
    const estCert = evaluarCertificado(textoAF, hoy);
    const estRC = evaluarRC(finRC, hoy);

    let debeSuspenderse = false;
    let estaEnRiesgo = false;
    let motivo = "";

    if (estCert === "VENCIDO" || estCert === "SIN_FECHA") {
      debeSuspenderse = true;
      motivo = "Certificado de Especialidad Vencido/No Registrado";
    } else if ((rel.includes("EXT") || rel.includes("SMUANL") || rel.includes("PRIV")) && (estRC === "VENCIDO" || estRC === "SIN_FECHA")) {
      debeSuspenderse = true;
      motivo = "Poliza RC Vencida/No Registrada";
    }

    if (!debeSuspenderse) {
      if (estCert === "POR_VENCER") {
        estaEnRiesgo = true;
        motivo = "Certificado proximo a vencer (<60 dias)";
      } else if ((rel.includes("EXT") || rel.includes("SMUANL") || rel.includes("PRIV")) && estRC === "POR_VENCER") {
        estaEnRiesgo = true;
        motivo = "Poliza RC proxima a vencer (<60 dias)";
      }
    }

    const nombreComp = `${row.a_paterno || ""} ${row.a_materno || ""} ${row.nombre || ""}`.replace(/\s+/g, " ").trim();

    if (debeSuspenderse) {
      suspendidos.push({ folio, nombre: nombreComp, relacion: rel, motivo, nuevoHoy: !yaSuspendido });
      if (!yaSuspendido) {
        await pool.query(
          "UPDATE medicos SET estatus_proceso = $1, vig_priv = $2 WHERE folio = $3",
          ["SUSPENDIDO_POR_VIGENCIA", "NO_VIGENTE", folio]
        );
        await registrarCambioExpediente(folio, "SUSPENSION AUTOMATICA", motivo, "ROBOT_VIGILANCIA");
      }
    } else if (estaEnRiesgo) {
      enRiesgo.push({ folio, nombre: nombreComp, relacion: rel, motivo });
    }
  }

  if (enviarCorreo && (suspendidos.length > 0 || enRiesgo.length > 0)) {
    const fechaFormat = obtenerFechaDDMMYYYYLocal();
    const asunto = `Reporte de Vigilancia Continua de Privilegios | ${fechaFormat}`;

    let html = `<div style="font-family: Arial, sans-serif; color: #333; max-width: 800px; margin: auto;">
      <h2 style="color:#0d6efd; border-bottom: 2px solid #0d6efd; padding-bottom: 5px;">Reporte Diario de Calidad y Vigencias</h2>
      <p>Evaluacion automatica del padron de medicos especialistas (${fechaFormat}):</p>`;

    if (enRiesgo.length > 0) {
      html += `<h3 style="color:#b8860b; margin-top: 25px;">Especialistas EN RIESGO (< 60 dias para vencer)</h3>
        <table style="border-collapse:collapse; width:100%; border:1px solid #ccc; font-size: 12px;">
        <tr style="background-color:#fff3cd; color:#856404;"><th>Folio</th><th>Nombre</th><th>Tipo</th><th>Documento Critico</th></tr>`;
      enRiesgo.forEach((m) => {
        html += `<tr><td style="padding:6px; border:1px solid #ccc; text-align:center;"><strong>${escaparHtml(m.folio)}</strong></td><td style="padding:6px; border:1px solid #ccc;">${escaparHtml(m.nombre)}</td><td style="padding:6px; border:1px solid #ccc; text-align:center;">${escaparHtml(m.relacion)}</td><td style="padding:6px; border:1px solid #ccc;">${escaparHtml(m.motivo)}</td></tr>`;
      });
      html += "</table>";
    }

    if (suspendidos.length > 0) {
      html += `<h3 style="color:#dc3545; margin-top: 25px;">Especialistas SUSPENDIDOS (Vencidos)</h3>
        <table style="border-collapse:collapse; width:100%; border:1px solid #ccc; font-size: 12px;">
        <tr style="background-color:#f8d7da; color:#721c24;"><th>Folio</th><th>Nombre</th><th>Tipo</th><th>Motivo</th></tr>`;
      suspendidos.forEach((m) => {
        const tagHoy = m.nuevoHoy ? " <span style='color:red; font-size:10px;'>(NUEVO)</span>" : "";
        html += `<tr><td style="padding:6px; border:1px solid #ccc; text-align:center;"><strong>${escaparHtml(m.folio)}</strong></td><td style="padding:6px; border:1px solid #ccc;">${escaparHtml(m.nombre)}${tagHoy}</td><td style="padding:6px; border:1px solid #ccc; text-align:center;">${escaparHtml(m.relacion)}</td><td style="padding:6px; border:1px solid #ccc; color:#dc3545;">${escaparHtml(m.motivo)}</td></tr>`;
      });
      html += "</table>";
    }

    html += "</div>";
    await enviarCorreoInstitucional(CORREO_CALIDAD, asunto, html, { envolverPlantilla: false });
  }

  return {
    exito: true,
    suspendidos: suspendidos.length,
    enRiesgo: enRiesgo.length,
    tiempoSegundos: ((Date.now() - inicio) / 1000).toFixed(2),
  };
}

async function ejecutarRecordatoriosSemanales() {
  const hoy = new Date();
  hoy.setHours(0, 0, 0, 0);

  const medRes = await pool.query("SELECT * FROM medicos WHERE UPPER(TRIM(estatus_medico)) = $1", ["ACTIVO"]);
  let enviados = 0;

  for (const m of medRes.rows) {
    const estatusCert = evaluarCertificado(m.fin_vig_cer, hoy);
    const correo = String(m.correo || "").trim().toLowerCase();

    if ((estatusCert === "VENCIDO" || estatusCert === "POR_VENCER") && correo.includes("@")) {
      const nombreComp = `${m.nombre || ""} ${m.a_paterno || ""} ${m.a_materno || ""}`.replace(/\s+/g, " ").trim();
      const esPreventivo = estatusCert === "POR_VENCER";
      const tipoAviso = esPreventivo ? "RECORDATORIO PREVENTIVO AUTOMATICO" : "AVISO DE VENCIMIENTO AUTOMATICO";
      const asunto = esPreventivo
        ? "AVISO PREVENTIVO: Proximo Vencimiento de Certificado - Hospital Universitario"
        : "AVISO URGENTE: Renovacion de Certificado de Especialidad Vencido - Hospital Universitario";

      const htmlBody = `
        <p>Estimado(a) Dr(a). <strong>${escaparHtml(nombreComp)}</strong>,</p>
        <p>${
          esPreventivo
            ? "Le informamos que su <strong>Certificado de Especialidad esta PROXIMO A VENCER</strong>."
            : "Le informamos que su <strong>Certificado de Especialidad se encuentra VENCIDO</strong>."
        }</p>
        <p>Por normatividad, le solicitamos enviar su certificacion actualizada en formato <strong>PDF legible</strong> al correo <strong>calidad.rh.hu@gmail.com</strong>.</p>
      `;

      try {
        await enviarCorreoInstitucional(correo, asunto, htmlBody);
        await registrarCambioExpediente(m.folio, "RECORDATORIO AUTOMATICO", `ENVIADO ${tipoAviso} A: ${correo}`, "ROBOT_SISTEMA");
        await registrarHistorialCorreo(m.folio, correo, tipoAviso, "ROBOT_SISTEMA");
        enviados++;
      } catch (e) {
        console.warn(`Error recordatorio folio ${m.folio}:`, e.message);
      }
    }
  }
  return { exito: true, correosEnviados: enviados };
}

function iniciarCronJobs() {
  cron.schedule(
    "0 2 * * *",
    () => {
      console.log("[CRON] Iniciando Robot de Vigilancia Diaria...");
      ejecutarRobotVigilanciaDiaria(true).catch((e) => console.error("[CRON ERROR]", e.message));
    },
    { timezone: "America/Monterrey" }
  );

console.log("Tareas programadas (Robot Vigilancia 02:00 AM activa | Recordatorios Lunes ELIMINADOS).");
}

module.exports = {
  iniciarCronJobs,
  ejecutarRobotVigilanciaDiaria,
  ejecutarRecordatoriosSemanales,
};
