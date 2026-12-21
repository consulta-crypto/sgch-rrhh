const fs = require("fs");
const path = require("path");
const { enviarCorreoInstitucional } = require("../mailer");
const { escaparHtml } = require("../lib/html");
const express = require("express");
const router = express.Router();
const { pool, registrarCambioExpediente, registrarEventoAuditoria: registrarEventoAcceso } = require("../db");
const { validarCuerpo, LIMITES } = require("../lib/validacion");
const {
  ErrorSubida,
  validarFolio,
  validarSubcarpeta,
  sanitizarNombreBase,
  rutaDentroDeExpedientes,
  decodificarArchivo,
  responderErrorSubida,
} = require("../lib/subidas");

const crypto = require("crypto");
const { exigirPermiso, operadorDe, rolDeSesion, denegar } = require("../lib/autorizacion");

// Permisos por grupo de rutas (ver lib/autorizacion.js). Las lecturas generales del padrón solo exigen
// sesión y se filtran por área para roles DEP-*; las escrituras exigen módulo y rechazan solo lectura.
const permEscrituraExpedientes = exigirPermiso("expedientes", { escritura: true });
const permAuditoria = exigirPermiso("auditoria");
const permAuditoriaEscritura = exigirPermiso("auditoria", { escritura: true });
const permLecturaExpedientes = exigirPermiso("expedientesLectura");

// Roles departamentales (DEP-xxx / DEP_xxx) solo ven médicos de su área; el resto, todo el padrón.
const esRolDepartamental = (rol) => /^DEP[-_]/.test(String(rol || "").toUpperCase());
function filaEnAreaDeRol(row, rol) {
  const area = String(rol || "").toUpperCase();
  const areaNorm = area.replace("_", "-");
  const codDepRaw = String(row.area_priv || row.dpm_esp || "").toUpperCase().trim();
  const rowText = Object.values(row).join(" ").toUpperCase();
  return codDepRaw.includes(area) || codDepRaw.includes(areaNorm) || rowText.includes(areaNorm);
}
async function folioVisibleParaSesion(req, folio) {
  const rol = rolDeSesion(req);
  if (!esRolDepartamental(rol)) return true;
  const r = await pool.query("SELECT * FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [String(folio || "").trim().toUpperCase()]);
  return r.rows.length > 0 && filaEnAreaDeRol(r.rows[0], rol);
}
function responderFueraDeArea(res, req) {
  return denegar(req, res, "Expediente fuera del área del rol", "Acceso denegado: el expediente no pertenece a su área.");
}

// Subidas de archivos al expediente: cada una (y cada rechazo 400/413) queda en bitacora_accesos con
// el operador de la sesión y req.ip. Las descargas/listados se registran en index.js.
function registrarSubida(req, folio, documentos, destino) {
  return registrarEventoAcceso(
    "SUBIDA_ARCHIVO",
    operadorDe(req),
    `Folio: ${folio} | Documento(s): ${[].concat(documentos).join(", ")}${destino ? ` | Destino: ${destino}` : ""}`,
    req
  );
}
function responderErrorSubidaRegistrada(req, res, err, contexto) {
  if (!(err instanceof ErrorSubida)) return false;
  registrarEventoAcceso("SUBIDA_RECHAZADA", operadorDe(req), `${contexto} | HTTP ${err.status}: ${err.message}`, req);
  return responderErrorSubida(res, err);
}

// Respuesta 500 genérica: el detalle real solo queda en el log del servidor.
function responderError500(res, contexto, err, extra = {}) {
  console.error(`[medicos] ${contexto}:`, err);
  return res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", ...extra });
}

async function registrarEventoAuditoria(tipoEvento, usuario, detalle) {
  try {
    await pool.query(
      "INSERT INTO bitacora_auditoria (fecha_hora, tipo_evento, usuario, detalle) VALUES (NOW(), $1, $2, $3)",
      [String(tipoEvento || "EVENTO"), String(usuario || "SISTEMA"), String(detalle || "")]
    );
  } catch (e) {
    // Fallback silencioso para no interrumpir la operación principal
  }
}

// ============================================================================
// 1. OBTENER INVENTARIO GENERAL DE EXPEDIENTES (Para tabla de Auditoría)
// ============================================================================

function construirMapaDocsLocales(folioStr) {
  const docs = {};
  try {
    const expRoot = path.join(__dirname, "..", "expedientes");
    if (!fs.existsSync(expRoot)) return docs;
    const folU = String(folioStr || "").trim().toUpperCase();
    const carpeta = fs.readdirSync(expRoot, { withFileTypes: true }).find(d => d.isDirectory() && (d.name.toUpperCase().startsWith(folU + " -") || d.name.toUpperCase().startsWith(folU + "_")));
    if (!carpeta) return docs;

    const encCarpeta = encodeURIComponent(carpeta.name);
    docs.carpetaLocal = "/expedientes/" + encCarpeta;

    const listar = (dir, rel = "") => {
      let out = [];
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, e.name);
        const r = rel ? rel + "/" + e.name : e.name;
        if (e.isDirectory()) out = out.concat(listar(full, r));
        else if (/\.pdf$/i.test(e.name)) out.push(r);
      }
      return out;
    };
    const pdfs = listar(path.join(expRoot, carpeta.name));
    const toUrl = (rel) => docs.carpetaLocal + "/" + rel.split("/").map(encodeURIComponent).join("/");
    const findBy = (rx) => {
      const f = pdfs.find(p => rx.test(path.basename(p)));
      return f ? toUrl(f) : null;
    };

    docs.certificado = findBy(/CERTIFICADO|VFO/i);
    docs.especialidad = findBy(/TITULOS|CEDULAS/i);
    docs.privilegios = findBy(/FORMATO DE PRIVILEGIOS|PRIVILEGIOS/i);
    docs.cartasRec = findBy(/CARTAS DE RECOMENDACION|RECOMENDACION/i);
    docs.cartaDir = findBy(/CARTA AL DIRECTOR|DIRECTOR/i);
    docs.solicitud = findBy(/FORMATO DE SOLICITUD|SOLICITUD/i);
    docs.cv = findBy(/\bCV\b|CURRICULUM/i);
    docs.polizaRC = findBy(/POLIZA|RC/i);
    docs.curp = findBy(/CURP/i);
    docs.identificacion = findBy(/IDENTIFICACION/i);
  } catch (e) {}
  return docs;
}

router.get("/inventario/auditoria", permAuditoria, async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM medicos");
    const expedientes = [];

    result.rows.forEach((row) => {
      const folio = String(row.folio || "").trim();
      if (!folio || folio === "N/A") return;

      const nombreArmado = `${row.nombre || ""} ${row.a_paterno || ""} ${row.a_materno || ""}`
        .replace(/\s+/g, " ")
        .trim();

      const relRaw = String(row.rel_hosp || "")
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .toUpperCase()
        .trim();
      let relacionHospital = "HU";
      if (relRaw.includes("PROF") || relRaw.includes("INVITADO")) relacionHospital = "PROFESOR INVITADO";
      else if (relRaw.includes("SMUANL")) relacionHospital = "SMUANL";
      else if (relRaw.includes("EXT") || relRaw.includes("PRIVAD")) relacionHospital = "EXTERNO";
      else if (relRaw.includes("FAC")) relacionHospital = "FAC";
      const categoriaRelacion = (relacionHospital === "EXTERNO" || relacionHospital === "SMUANL" || relacionHospital === "PROFESOR INVITADO") ? "EXTERNO" : "INTERNO";

      const areaPrivilegiosRaw = String(row.area_priv || row.dpm_esp || "POR ASIGNAR").toUpperCase().trim();
      const fechaAud = String(row.fecha_auditoria || "").trim();

      expedientes.push({
        folio,
        nombreCompleto: nombreArmado || "MÉDICO SIN NOMBRE",
        relacionHospital,
        areaPrivilegiosRaw,
        fechaAuditoria: fechaAud !== "" ? fechaAud : "NUNCA",
      });
    });

    expedientes.sort((a, b) => {
      const numA = parseInt(a.folio, 10);
      const numB = parseInt(b.folio, 10);
      if (!isNaN(numA) && !isNaN(numB)) return numA - numB;
      return a.folio.localeCompare(b.folio);
    });

    res.json({ exito: true, expedientes });
  } catch (error) {
    console.error("Error en Inventario SQL:", error.message);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.post("/directorio", async (req, res) => {
  try {
    let areaPermitida = "RESTRINGIDO";
    if (req.usuarioSesion && req.usuarioSesion.correo) {
      areaPermitida = String(req.usuarioSesion.rol || req.usuarioSesion.area || "RESTRINGIDO")
        .trim()
        .toUpperCase();
    } else {
      return 
    // === HOMOLOGACION_SERVICIOS_V2 ===
    const normSrvTxt = (txt) =>
      String(txt || "")
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .toUpperCase()
        .replace(/^SERVIVIO\b/, "SERVICIO")
        .replace(/\s+/g, " ")
        .trim();

    const coreSrvTxt = (txt) =>
      normSrvTxt(txt)
        .replace(/^(SERVICIO|DEPARTAMENTO|DEPTO\.?|AREA|PRIVILEGIOS)\s+(DE\s+)?/, "")
        .replace(/^PRIVILEGIOS\s+/, "")
        .trim();

    const canonPorDep = {};
    const mapaCanonSrv = {};

    const jefQ = await pool.query("SELECT cod_dep, servicio_departamento FROM directorio_jefaturas");
    jefQ.rows.forEach((j) => {
      const cDep = normSrvTxt(j.cod_dep);
      const tDep = normSrvTxt(j.servicio_departamento);
      if (cDep && tDep) {
        canonPorDep[cDep] = tDep;
        canonPorDep[cDep.replace(/[^A-Z0-9]/g, "")] = tDep;
        mapaCanonSrv[cDep] = tDep;
        mapaCanonSrv[cDep.replace(/[^A-Z0-9]/g, "")] = tDep;
        mapaCanonSrv[tDep] = tDep;
        const cCore = coreSrvTxt(tDep);
        if (cCore) mapaCanonSrv[cCore] = tDep;
      }
    });

    const catQ = await pool.query(
      "SELECT DISTINCT codigo_dpm, cod_dep, dep_serv FROM catalogo_privilegios WHERE codigo_dpm IS NOT NULL AND TRIM(codigo_dpm) <> ''"
    );
    catQ.rows.forEach((c) => {
      const cDpm = normSrvTxt(c.codigo_dpm);
      const cDep = normSrvTxt(c.cod_dep);
      const rawDepServ = normSrvTxt(c.dep_serv);
      const canon =
        (cDep && (canonPorDep[cDep] || canonPorDep[cDep.replace(/[^A-Z0-9]/g, "")])) ||
        (rawDepServ === "EMERGENCIAS" ? "DEPARTAMENTO DE EMERGENCIAS" : rawDepServ);
      if (!canon) return;
      if (cDpm) {
        mapaCanonSrv[cDpm] = canon;
        mapaCanonSrv[cDpm.replace(/[^A-Z0-9]/g, "")] = canon;
      }
      if (cDep && !mapaCanonSrv[cDep]) {
        mapaCanonSrv[cDep] = canon;
        mapaCanonSrv[cDep.replace(/[^A-Z0-9]/g, "")] = canon;
      }
      if (rawDepServ && !mapaCanonSrv[rawDepServ]) {
        mapaCanonSrv[rawDepServ] = canon;
      }
      const cCore = coreSrvTxt(rawDepServ);
      if (cCore && !mapaCanonSrv[cCore]) {
        mapaCanonSrv[cCore] = canon;
      }
    });

    if (mapaCanonSrv["TRAUMATOLOGIA"]) {
      mapaCanonSrv["ORTOPEDIA"] = mapaCanonSrv["TRAUMATOLOGIA"];
      mapaCanonSrv["TRAUMATOLOGIA Y ORTOPEDIA"] = mapaCanonSrv["TRAUMATOLOGIA"];
    }
    if (mapaCanonSrv["RADIODIAGNOSTICO"]) {
      mapaCanonSrv["RADIOLOGIA"] = mapaCanonSrv["RADIODIAGNOSTICO"];
      mapaCanonSrv["RADIOLOGIA E IMAGEN"] = mapaCanonSrv["RADIODIAGNOSTICO"];
    }

    const ignorarSrv = new Set(["", "POR ASIGNAR", "SIN ASIGNAR", "N/A", "NA", "NINGUNO", "PENDIENTE"]);
    (medicosValidos || []).forEach((m) => {
      const fuente = String(m.areaPrivilegios || m.servicio || "");
      const unicos = new Set();
      fuente.split(/[,;/|]+/).forEach((parte) => {
        const k = normSrvTxt(parte);
        if (ignorarSrv.has(k)) return;
        const resuelto =
          mapaCanonSrv[k] ||
          mapaCanonSrv[k.replace(/[^A-Z0-9]/g, "")] ||
          mapaCanonSrv[coreSrvTxt(k)] ||
          k;
        if (resuelto && !ignorarSrv.has(resuelto)) {
          unicos.add(resuelto);
        }
      });
      const listaLimpia = Array.from(unicos);
      m.serviciosNormalizados = listaLimpia;
      m.areaPrivilegios = listaLimpia.length > 0 ? listaLimpia.join(", ") : "POR ASIGNAR";
    });
res.json([{ folio: "ERR-03", nombreCompleto: "Sesión no válida o expirada." }]);
    }

    const normKeySrv = (txt) =>
      String(txt || "")
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .toUpperCase()
        .replace(/^SERVIVIO\b/, "SERVICIO")
        .replace(/\s+/g, " ")
        .trim();

    const stripCoreSrv = (txt) =>
      normKeySrv(txt)
        .replace(/^(SERVICIO|DEPARTAMENTO|DEPTO\.?|AREA|PRIVILEGIOS)\s+(DE\s+)?/, "")
        .replace(/^PRIVILEGIOS\s+/, "")
        .trim();

    const dirRes = await pool.query("SELECT cod_dep, servicio_departamento FROM directorio_jefaturas");
    const dicDep = {};
    const canonPorCodDep = {};

    dirRes.rows.forEach((row) => {
      const cDep = normKeySrv(row.cod_dep);
      const tDep = normKeySrv(row.servicio_departamento);
      if (cDep && tDep) {
        canonPorCodDep[cDep] = tDep;
        canonPorCodDep[cDep.replace(/[^A-Z0-9]/g, "")] = tDep;
        dicDep[cDep] = tDep;
        dicDep[cDep.replace(/[^A-Z0-9]/g, "")] = tDep;
        dicDep[tDep] = tDep;
        const core = stripCoreSrv(tDep);
        if (core) dicDep[core] = tDep;
      }
    });

    try {
      const catSrvRes = await pool.query(
        "SELECT DISTINCT codigo_dpm, cod_dep, dep_serv FROM catalogo_privilegios WHERE dep_serv IS NOT NULL AND TRIM(dep_serv) <> ''"
      );
      catSrvRes.rows.forEach((r) => {
        const cDpm = normKeySrv(r.codigo_dpm);
        const cDep = normKeySrv(r.cod_dep);
        const rawCat = normKeySrv(r.dep_serv);
        const canon =
          (cDep && (canonPorCodDep[cDep] || canonPorCodDep[cDep.replace(/[^A-Z0-9]/g, "")])) ||
          (rawCat === "EMERGENCIAS" ? "DEPARTAMENTO DE EMERGENCIAS" : rawCat);
        if (!canon) return;
        if (cDpm) {
          dicDep[cDpm] = canon;
          dicDep[cDpm.replace(/[^A-Z0-9]/g, "")] = canon;
        }
        if (cDep && !dicDep[cDep]) {
          dicDep[cDep] = canon;
          dicDep[cDep.replace(/[^A-Z0-9]/g, "")] = canon;
        }
        if (rawCat) {
          dicDep[rawCat] = canon;
          const coreCat = stripCoreSrv(rawCat);
          if (coreCat && !dicDep[coreCat]) dicDep[coreCat] = canon;
        }
      });
    } catch (e) {}

    if (dicDep["TRAUMATOLOGIA"]) {
      dicDep["ORTOPEDIA"] = dicDep["TRAUMATOLOGIA"];
      dicDep["TRAUMATOLOGIA Y ORTOPEDIA"] = dicDep["TRAUMATOLOGIA"];
      dicDep["SERVICIO DE ORTOPEDIA Y TRAUMATOLOGIA"] = dicDep["TRAUMATOLOGIA"];
    }
    if (dicDep["RADIODIAGNOSTICO"]) {
      dicDep["RADIOLOGIA"] = dicDep["RADIODIAGNOSTICO"];
      dicDep["RADIOLOGIA E IMAGEN"] = dicDep["RADIODIAGNOSTICO"];
    }
    const ignorarSrvSet = new Set(["", "POR ASIGNAR", "SIN ASIGNAR", "N/A", "NA", "NINGUNO", "PENDIENTE"]);

    const medRes = await pool.query("SELECT * FROM medicos");
    const hoy = new Date();
    hoy.setHours(0, 0, 0, 0);

    // Solo los roles departamentales (DEP-xxx) se limitan a su área; los roles del catálogo
    // (SUPER_ADMIN, ADMINISTRADOR, ANALISTA, CONSULTA, ...) ven el padrón completo.
    const aplicarFiltroArea = esRolDepartamental(areaPermitida);

    const dicDpmTitulos = {};
    try {
      const dpmCatRes = await pool.query("SELECT codigo_dpm, titulo_dpm FROM listado_dpm");
      dpmCatRes.rows.forEach((d) => {
        const k = String(d.codigo_dpm || "").toUpperCase().trim();
        const v = String(d.titulo_dpm || "").toUpperCase().trim();
        if (k && v) {
          dicDpmTitulos[k] = v;
          dicDpmTitulos[k.replace(/[^A-Z0-9]/g, "")] = v;
        }
      });
    } catch (e) {}

    const medicosValidos = [];

    medRes.rows.forEach((row) => {
      const folio = String(row.folio || "").trim();
      if (!folio || folio === "N/A") return;

      const estMed = String(row.estatus_medico || "").toUpperCase().trim();
      const estReg = String(row.est_reg || "").toUpperCase().trim();
      if (!estMed.includes("ACTIVO") || !estReg.includes("REGISTRADO")) return;

      const codDepRaw = String(row.area_priv || row.dpm_esp || "").toUpperCase().trim();

      if (aplicarFiltroArea && !filaEnAreaDeRol(row, areaPermitida)) return;

      const nombreCompleto = `${row.nombre || ""} ${row.a_paterno || ""} ${row.a_materno || ""}`
        .replace(/\s+/g, " ")
        .trim() || "Sin Nombre";

      const relRaw = String(row.rel_hosp || "")
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .toUpperCase()
        .trim();
      let relacionHospital = "HU";
      if (relRaw.includes("PROF") || relRaw.includes("INVITADO")) relacionHospital = "PROFESOR INVITADO";
      else if (relRaw.includes("SMUANL")) relacionHospital = "SMUANL";
      else if (relRaw.includes("EXT") || relRaw.includes("PRIVAD")) relacionHospital = "EXTERNO";
      else if (relRaw.includes("FAC")) relacionHospital = "FAC";
      const categoriaRelacion = (relacionHospital === "EXTERNO" || relacionHospital === "SMUANL" || relacionHospital === "PROFESOR INVITADO") ? "EXTERNO" : "INTERNO";

      const depSetFormatted = new Set();
      if (codDepRaw !== "") {
        codDepRaw.split(/[,;/|]+/).forEach((c) => {
          const cNorm = normKeySrv(c);
          if (!cNorm || ignorarSrvSet.has(cNorm)) return;
          const tituloDep =
            dicDep[cNorm] ||
            dicDep[cNorm.replace(/[^A-Z0-9]/g, "")] ||
            dicDep[stripCoreSrv(cNorm)] ||
            cNorm;
          if (tituloDep && !ignorarSrvSet.has(tituloDep)) {
            depSetFormatted.add(tituloDep);
          }
        });
      }

      const depListFormatted = Array.from(depSetFormatted);
      const areaPrivTexto = depListFormatted.length > 0
        ? depListFormatted.join(", ")
        : (ignorarSrvSet.has(normKeySrv(codDepRaw)) ? "POR ASIGNAR" : normKeySrv(codDepRaw));
      const dpmRawStr = String(row.dpm_esp || "").toUpperCase().trim();
      const dpmListFormatted = [];
      if (dpmRawStr !== "") {
        dpmRawStr.split(",").forEach((c) => {
          const cUpper = c.trim();
          const tituloDpm = dicDpmTitulos[cUpper] || dicDpmTitulos[cUpper.replace(/[^A-Z0-9]/g, "")] || cUpper;
          dpmListFormatted.push(tituloDpm);
        });
      }
      const dpmPrivTexto = dpmListFormatted.length > 0 ? dpmListFormatted.join(", ") : areaPrivTexto;
      const textoAF = String(row.fin_vig_cer || "").trim();
      const textoAQ = String(row.priv_en_carta || "").trim();
      const folioCarta = String(row.folio_carta_priv || "").trim();
      const finRC = row.f_ter_rc;

      const estCert = evaluarVigenciaCertificadosTexto(textoAF, hoy);
      const estRC = calcularVigenciaRC(finRC, hoy);
      let estatusOperativo = "VIGENTE";

      const esNuevo = (textoAQ === "" || textoAQ.toUpperCase() === "N/A") && (folioCarta === "" || folioCarta.toUpperCase() === "N/A");
      if (esNuevo) estatusOperativo = "NUEVO";
      else if (estCert === "VENCIDO" || estCert === "SIN_FECHA") estatusOperativo = "SUSPENDIDO";
      else if (estCert === "POR_VENCER") estatusOperativo = "EN_RIESGO";

      if ((relacionHospital === "EXTERNO" || relacionHospital === "SMUANL" || relacionHospital === "PROFESOR INVITADO") && estatusOperativo !== "NUEVO") {
        if (estRC === "VENCIDO" || estRC === "SIN_FECHA") estatusOperativo = "SUSPENDIDO";
        else if (estRC === "POR_VENCER" && estatusOperativo === "VIGENTE") estatusOperativo = "EN_RIESGO";
      }

      const inicioPriv = formatearFechaDDMMYYYY(row.inic_vig_priv) || formatearFechaDDMMYYYY(row.f_sesion_com);

      medicosValidos.push({
        folio,
        serviciosNormalizados: depListFormatted,
        nombreCompleto,
        relacionHospital,
        categoriaRelacion,
        estatusMedico: estMed,
        estatusRegistro: estReg,
        correo: row.correo,
        cedula: row.ced_mcp,
        curp: row.curp,
        edad: calcularEdad(row.fecha_nac, hoy),
        fechaPrimeraSolicitud: formatearFechaDDMMYYYY(row.f_solic_priv),
        cedulaEsp: row.ced_esp,
        dpmEsp: row.dpm_esp,
        foTitEsp: row.fo_tit_esp,
        titEsp: row.titulo_esp,
        codDep: codDepRaw,
        areaPrivilegios: areaPrivTexto,
        areaPrivilegiosRaw: codDepRaw,
        dpmListText: dpmPrivTexto,
        depListText: areaPrivTexto,
        textoAF,
        estatusOperativo,
        estatusCertificadoReal: estCert,
        estatusRC: estRC,
        finRC: formatearFechaDDMMYYYY(finRC),
        titCons: row.tit_cons,
        titCert: row.tit_cert,
        folioCertificado: row.folio_cert,
        inicioCertificado: formatearFechaDDMMYYYY(row.inic_vig_cer),
        finCertificado: formatearFechaDDMMYYYY(row.fin_vig_cer),
        folioRC: row.num_cont,
        expRC: row.exp_rc,
        inicioRC: formatearFechaDDMMYYYY(row.f_inic_rc),
        fechaInicioPrivilegios: inicioPriv,
        fechaFinPrivilegios: formatearFechaDDMMYYYY(row.fin_vig_priv),
        estatusPrivilegios: row.vig_priv || row.estatus_proceso,
        folioCartaPrivilegios: folioCarta,
        fechaEntregaPriv: formatearFechaDDMMYYYY(row.fecha_entrega_priv),
        entregadoAPriv: row.entregado_a_priv || "",
        fechaComite: formatearFechaDDMMYYYY(row.f_sesion_com),
        privilegiosEnCarta: textoAQ,
        cartasRec: row.carta_rec_1 || "",
        cartaDir: row.carta_dir || row.priv_sol,
        comentarios: row.observaciones,
        ubicacionFisica: row.ub || "CALIDAD",
        enlaceExp: row.enlace_exp || construirMapaDocsLocales(folio).carpetaLocal || null,
        docsUrls: (function() {
          const loc = construirMapaDocsLocales(folio);
          return {
            certificado: loc.certificado || row.url_cert_esp || null,
            especialidad: loc.especialidad || row.url_tit_ced_esp || null,
            privilegios: loc.privilegios || row.url_formato_priv || null,
            cartasRec: loc.cartasRec || row.url_cartas_rec || null,
            cartaDir: loc.cartaDir || row.url_carta_dir || null,
            solicitud: loc.solicitud || row.url_solicitud || null,
            cv: loc.cv || row.url_cv || null,
            polizaRC: loc.polizaRC || row.url_poliza_rc || null,
            curp: loc.curp || null,
            identificacion: loc.identificacion || null,
          };
        })(),
      });
    });

    if (medicosValidos.length === 0) {
      return res.json([{ folio: "INFO-06", nombreCompleto: "No se encontraron registros." }]);
    }

    medicosValidos.sort((a, b) => {
      const numA = parseInt(a.folio, 10);
      const numB = parseInt(b.folio, 10);
      if (!isNaN(numA) && !isNaN(numB)) return numA - numB;
      return a.folio.localeCompare(b.folio);
    });

    
    // === CONTROL_RECORDATORIOS_EXPEDIENTE ===
    const mapaRecordatorios = {};
    const normFolioRec = (f) => {
      const s = String(f || "").toUpperCase().trim();
      return s ? (s.replace(/^0+/, "") || "0") : "";
    };
    try {
      const recQ = await pool.query(`
        SELECT
          UPPER(TRIM(folio)) AS folio_key,
          COUNT(*)::int AS total_envios,
          TO_CHAR(MAX(fecha_envio), 'DD/MM/YYYY HH24:MI') AS ultimo_envio_fmt,
          BOOL_OR(fecha_envio >= NOW() - INTERVAL '30 days') AS enviado_ultimo_mes,
          (ARRAY_AGG(tipo_aviso ORDER BY fecha_envio DESC, id DESC))[1] AS ultimo_tipo,
          (ARRAY_AGG(enviado_por ORDER BY fecha_envio DESC, id DESC))[1] AS ultimo_por
        FROM historial_correos
        WHERE UPPER(TRIM(tipo_aviso)) LIKE '%RECORDATORIO%'
           OR UPPER(TRIM(tipo_aviso)) LIKE '%VENCIMIENTO%'
           OR UPPER(TRIM(tipo_aviso)) LIKE '%PREVENTIVO%'
        GROUP BY UPPER(TRIM(folio))
      `);
      recQ.rows.forEach((r) => {
        const kRaw = String(r.folio_key || "").trim();
        const kNorm = normFolioRec(kRaw);
        if (kRaw) mapaRecordatorios[kRaw] = r;
        if (kNorm && !mapaRecordatorios[kNorm]) mapaRecordatorios[kNorm] = r;
      });
    } catch (e) {
      console.error("Error consultando historial_correos:", e.message);
    }

    (medicosValidos || []).forEach((m) => {
      const fRaw = String(m.folio || "").toUpperCase().trim();
      const recInfo = mapaRecordatorios[fRaw] || mapaRecordatorios[normFolioRec(fRaw)] || null;
      m.recordatorioEnviado = Boolean(recInfo && recInfo.total_envios > 0);
      m.recordatorioUltimoMes = Boolean(recInfo && recInfo.enviado_ultimo_mes);
      m.totalRecordatorios = recInfo ? Number(recInfo.total_envios || 0) : 0;
      m.ultimoRecordatorioFecha = recInfo ? (recInfo.ultimo_envio_fmt || "") : "";
      m.ultimoRecordatorioTipo = recInfo ? (recInfo.ultimo_tipo || "") : "";
      m.ultimoRecordatorioPor = recInfo ? (recInfo.ultimo_por || "") : "";
    });

    res.json(medicosValidos);
  } catch (error) {
    console.error("[medicos] POST /directorio:", error);
    res.status(500).json([{ folio: "ERR-CODIGO", nombreCompleto: "Fallo interno del servidor." }]);
  }
});

// ============================================================================
// 2. PRIVILEGIOS GRANULARES DEL MÉDICO Y CATÁLOGO COMPLETO
// ============================================================================
router.get("/:folio/privilegios", async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    if (!(await folioVisibleParaSesion(req, folClean))) return responderFueraDeArea(res, req);
    const result = await pool.query("SELECT * FROM registro_privilegios WHERE UPPER(TRIM(folio)) = $1", [folClean]);

    const privilegios = result.rows.map((row) => ({
      dpm: row.dpm || "",
      categoria: row.subcategoria || "PROCEDIMIENTOS GENERALES",
      codigo: row.codigo_priv || "",
      nombre: row.privilegio || "",
      estatus: row.vig_priv || "PENDIENTE",
      motivo: row.motivo_denegacion || "",
    }));

    res.json({ exito: true, datos: privilegios, privilegios });
  } catch (err) {
    console.error("[medicos] GET /:folio/privilegios:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", datos: [], privilegios: [] });
  }
});

router.get("/catalogo/completo", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM catalogo_privilegios ORDER BY codigo_dpm ASC, CASE WHEN REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_p, '-', 2), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, CASE WHEN REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_p, '-', 3), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, codigo_p ASC");
    const procedimientos = [];
    const vistos = new Set();

    result.rows.forEach((row) => {
      const c = String(row.codigo_p || "").trim();
      const n = String(row.privilegio || "").trim();
      const cat = String(row.subcategoria || "PROCEDIMIENTOS GENERALES").trim().toUpperCase();
      const dpm = String(row.codigo_dpm || "").trim();
      const key = `${c}_${n}`.toUpperCase();
      if ((c || n) && !vistos.has(key)) {
        vistos.add(key);
        procedimientos.push({ codigo: c || n, nombre: n || c, categoria: cat, dpm });
      }
    });

    res.json({ exito: true, procedimientos });
  } catch (err) {
    console.error("[medicos] GET /catalogo/completo:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", procedimientos: [] });
  }
});

// ============================================================================
// 3. AGREGAR COMENTARIO / NOTA INTERNA AL EXPEDIENTE
// ============================================================================
router.post("/:folio/comentarios", permEscrituraExpedientes, validarCuerpo({
  comentario: { etiqueta: "Comentario", max: LIMITES.comentario },
}), async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const nuevoComentario = String(req.body.comentario || "").trim();
    const usuarioOperador = operadorDe(req);

    if (!nuevoComentario) return res.json({ exito: false, mensaje: "El comentario no puede estar vacío." });

    const medRes = await pool.query("SELECT observaciones FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folClean]);
    if (medRes.rows.length === 0) return res.json({ exito: false, mensaje: "Folio no encontrado." });

    const fecha = obtenerFechaDDMMYYYYLocal();
    const userCorto = usuarioOperador.split("@")[0].toUpperCase();
    const lineaNueva = `[${fecha} - ${userCorto}]: ${nuevoComentario}`;
    const obsActual = String(medRes.rows[0].observaciones || "").trim();
    const obsFinal = obsActual ? `${obsActual}\n\n${lineaNueva}` : lineaNueva;

    await pool.query("UPDATE medicos SET observaciones = $1 WHERE UPPER(TRIM(folio)) = $2", [obsFinal, folClean]);
    await registrarCambioExpediente(folClean, "COMENTARIO", nuevoComentario, usuarioOperador);

    res.json({ exito: true, comentariosActuales: obsFinal });
  } catch (err) {
    console.error("[medicos] POST /:folio/comentarios:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 4. ACTUALIZAR UBICACIÓN FÍSICA / PRÉSTAMO DE EXPEDIENTE
// ============================================================================
router.post("/:folio/ubicacion", permEscrituraExpedientes, validarCuerpo({
  ubicacion: { etiqueta: "Ubicación", max: LIMITES.corto },
  notas: { etiqueta: "Notas", max: LIMITES.motivo },
}), async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const nuevaUbicacion = String(req.body.ubicacion || "ARCHIVO DE RH").trim().toUpperCase();
    const notas = String(req.body.notas || "").trim();
    const usuarioOperador = operadorDe(req);

    await pool.query("UPDATE medicos SET ub = $1 WHERE UPPER(TRIM(folio)) = $2", [nuevaUbicacion, folClean]);
    const detalle = notas ? `UBICACIÓN: ${nuevaUbicacion} | NOTA: ${notas}` : `EXPEDIENTE MOVIDO A: ${nuevaUbicacion}`;
    await registrarCambioExpediente(folClean, "UBICACIÓN EXPEDIENTE", detalle, usuarioOperador);

    res.json({ exito: true, mensaje: `Ubicación actualizada a ${nuevaUbicacion}` });
  } catch (err) {
    console.error("[medicos] POST /:folio/ubicacion:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// ============================================================================
// 5. RENOVACIÓN EXPRESS DE CERTIFICADO DE ESPECIALIDAD + CORREO AUTOMÁTICO
// ============================================================================
router.post("/:folio/renovar-certificado", permEscrituraExpedientes, validarCuerpo({
  titCons: { etiqueta: "Consejo certificador", max: LIMITES.texto },
  titCert: { etiqueta: "Título del certificado", max: LIMITES.texto },
  folioCert: { etiqueta: "Folio del certificado", max: LIMITES.texto },
  inicio: { etiqueta: "Inicio de vigencia", max: LIMITES.texto },
  fin: { etiqueta: "Fin de vigencia", max: LIMITES.texto },
}), async (req, res) => {
  try {
    const folClean = validarFolio(req.params.folio);
    const { titCons, titCert, folioCert, inicio, fin, archivoB64 } = req.body;
    const operador = operadorDe(req);

    const medRes = await pool.query("SELECT * FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folClean]);
    if (medRes.rows.length === 0) return res.json({ exito: false, mensaje: "Folio no encontrado en BD." });

    const med = medRes.rows[0];
    const nombreMed = `${med.nombre || ""} ${med.a_paterno || ""} ${med.a_materno || ""}`.replace(/\s+/g, " ").trim();

    let urlCertGuardado = med.url_cert_esp;
    let urlFolder = med.enlace_exp;

    if (archivoB64 && (archivoB64.base64 || archivoB64.data)) {
      const guardado = guardarArchivoLocal(folClean, nombreMed, "01_ENTRADA", "RENOVACION CERTIFICADO VFO", archivoB64);
      if (guardado) {
        await registrarSubida(req, folClean, "RENOVACION CERTIFICADO VFO", guardado.fileUrl);
        urlCertGuardado = guardado.fileUrl;
        if (!urlFolder) urlFolder = guardado.folderUrl;
      }
    }

    const limpiarListas = (str) =>
      str ? String(str).split(/[,;|]/).map((f) => f.trim()).filter(Boolean).join(", ") : null;

    const titConsClean = limpiarListas(titCons);
    const titCertClean = limpiarListas(titCert);
    const folioCertClean = limpiarListas(folioCert);
    const inicioClean = limpiarListas(inicio);
    const finClean = limpiarListas(fin);

    await pool.query(
      `UPDATE medicos
       SET tit_cons = $1, tit_cert = $2, folio_cert = $3, inic_vig_cer = $4, fin_vig_cer = $5,
           url_cert_esp = $6, enlace_exp = $7,
           estatus_proceso = CASE WHEN estatus_proceso = 'SUSPENDIDO_POR_VIGENCIA' THEN 'VIGENTE' ELSE estatus_proceso END
       WHERE UPPER(TRIM(folio)) = $8`,
      [titConsClean, titCertClean, folioCertClean, inicioClean, finClean, urlCertGuardado, urlFolder, folClean]
    );

    await registrarCambioExpediente(
      folClean,
      "RENOVACIÓN DE CERTIFICADO",
      "ACTUALIZACIÓN EXPRESS DE VIGENCIAS DE ESPECIALIDAD.",
      operador
    );
    await registrarHistorialVigencia(folClean, "CERTIFICADO ESPECIALIDAD", finClean || "", folioCertClean || "");

    if (med.correo && String(med.correo).includes("@")) {
      try {
        const correoDestino = String(med.correo).trim().toLowerCase();
        const asuntoConfirmacion = "Confirmación de Actualización de Certificado - Hospital Universitario";
        const htmlConfirmacion = `
          <h3 style="color: #198754; margin-top: 0;">Actualización Exitosa</h3>
          <p>Estimado(a) Dr(a). <strong>${escaparHtml(nombreMed)}</strong>,</p>
          <p>Le informamos que su Certificado de Especialidad ha sido actualizado correctamente en nuestro sistema institucional.</p>
          <div style="background-color: #f8f9fa; border-left: 4px solid #198754; padding: 15px; margin: 20px 0;">
            <strong style="color: #198754;">Nuevas fechas de vigencia registradas:</strong><br>
            Inicio: <strong>${escaparHtml(inicioClean || "N/A")}</strong><br>
            Vencimiento: <strong>${escaparHtml(finClean || "N/A")}</strong>
          </div>
          <div style="background-color: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin: 20px 0; color: #664d03;">
            <strong>Recordatorio Importante:</strong><br>
            Es indispensable entregar o enviar una copia de sus nuevos certificados cada vez que renueve su vigencia para mantener activo su perfil y evitar la suspensión preventiva de sus privilegios médicos.
          </div>
        `;
        await enviarCorreoInstitucional(correoDestino, asuntoConfirmacion, htmlConfirmacion);
        await registrarHistorialCorreo(folClean, correoDestino, "CONFIRMACIÓN DE RENOVACIÓN", operador);
      } catch (errMail) {
        console.warn("Advertencia enviando correo de confirmación:", errMail.message);
      }
    }

    res.json({ exito: true, mensaje: "Vigencias de especialidad actualizadas correctamente." });
  } catch (err) {
    if (responderErrorSubidaRegistrada(req, res, err, "renovar-certificado")) return;
    responderError500(res, "renovar-certificado", err);
  }
});

// ============================================================================
// 6. ENVIAR RECORDATORIO INDIVIDUAL DE VENCIMIENTO DE CERTIFICADO
// ============================================================================
router.post("/:folio/recordatorio-certificado", permEscrituraExpedientes, validarCuerpo({
  correo: { tipo: "correo", etiqueta: "Correo del médico" },
  nombre: { etiqueta: "Nombre", max: 150 },
}), async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").toUpperCase().trim();
    const { correo, nombre } = req.body;
    const operador = operadorDe(req);

    if (!correo || !String(correo).includes("@")) {
      return res.json({ exito: false, mensaje: "El médico no tiene un correo válido registrado." });
    }

    const medRes = await pool.query("SELECT fin_vig_cer FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folClean]);
    let estatusCert = "VENCIDO";
    if (medRes.rows.length > 0) {
      const hoy = new Date();
      hoy.setHours(0, 0, 0, 0);
      estatusCert = evaluarVigenciaCertificadosTexto(medRes.rows[0].fin_vig_cer, hoy);
    }

    const esPreventivo = estatusCert === "POR_VENCER";
    const tipoAviso = esPreventivo ? "RECORDATORIO PREVENTIVO" : "AVISO DE VENCIMIENTO";
    const asunto = esPreventivo
      ? "Recordatorio: Próxima vigencia de Certificado de Especialidad - Hospital Universitario"
      : "Recordatorio de Actualización de Certificado de Especialidad - Hospital Universitario";
    const colorAlerta = esPreventivo ? "#ffc107" : "#dc3545";

    const mensajePrincipal = esPreventivo
      ? "Le informamos que su <strong>Certificado de Especialidad está PRÓXIMO A VENCER</strong>."
      : "Le saludamos cordialmente y le informamos que, de acuerdo con nuestros registros institucionales, la vigencia de su <strong>Certificado de Especialidad ha concluido</strong>.";

    const mensajeAtencion = esPreventivo
      ? "Le invitamos a enviar su certificación actualizada a la brevedad para <strong>evitar la suspensión preventiva</strong> de sus privilegios médicos."
      : "Le invitamos cordialmente a remitir su documento actualizado a la brevedad posible, con el fin de mantener vigente el estatus activo de sus privilegios médicos ante el Comité de Credenciales.";

    const htmlBody = `
      <div style="border-top: 5px solid ${colorAlerta}; padding-top: 10px;">
        <p>Estimado(a) Dr(a). <strong>${escaparHtml(nombre)}</strong>,</p>
        <p>${mensajePrincipal}</p>
        <p>Con el propósito de mantener actualizado su expediente médico y dar cumplimiento a la normatividad institucional, le agradecemos enviar su certificación renovada en formato <strong>PDF legible</strong> al correo <strong>calidad.rh.hu@gmail.com</strong>.</p>
        <div style="background-color: #f8f9fa; border-left: 4px solid ${colorAlerta}; padding: 15px; margin: 20px 0;">
          <strong>Nota importante:</strong><br>${mensajeAtencion}
        </div>
      </div>
    `;

    await enviarCorreoInstitucional(correo, asunto, htmlBody);
    await registrarCambioExpediente(folClean, "NOTIFICACIÓN ENVIADA", `SE ENVIÓ ${tipoAviso} AL CORREO: ${correo}`, operador);
    await registrarHistorialCorreo(folClean, correo, tipoAviso, operador);

    const ahoraFmt = new Date().toLocaleString("es-MX", { timeZone: "America/Monterrey", day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false }).replace(",", "");
    res.json({ exito: true, mensaje: "Correo enviado exitosamente a " + correo , fechaEnvio: ahoraFmt, tipoAviso });
  } catch (err) {
    console.error("[medicos] POST /:folio/recordatorio-certificado:", err);
    res.json({ exito: false, mensaje: "No se pudo enviar el correo. Intente de nuevo más tarde." });
  }
});

// ============================================================================
// 7. DETALLE DE AUDITORÍA, ACTUALIZACIÓN INTEGRAL / ALTA DIRECTA Y PDFs LOCALES
// ============================================================================
router.get("/:folio/auditoria", permAuditoria, async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").replace(/^FOLIO[\s\:\-]*/i, "").trim().toUpperCase();
    const usuarioOp = operadorDe(req);

    const result = await pool.query("SELECT * FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folClean]);
    if (result.rows.length === 0) {
      return res.json({ exito: false, mensaje: "No se encontraron datos para el Folio " + folClean });
    }

    const row = result.rows[0];
    const nombreCompleto = `${row.nombre || ""} ${row.a_paterno || ""} ${row.a_materno || ""}`.replace(/\s+/g, " ").trim();

    await registrarEventoAuditoria(
      "CONSULTA_EXPEDIENTE",
      usuarioOp,
      `Lectura y extracción de datos del folio ${row.folio} en Módulo de Actualización.`
    );

    res.json({
      exito: true,
      data: {
        folio: row.folio,
        nombreCompleto,
        curp: row.curp,
        dpmEsp: row.dpm_esp,
        areaPrivilegiosRaw: row.area_priv || row.dpm_esp,
        relacionHospital: row.rel_hosp,
        correo: row.correo,
        telefono: row.t_celular,
        ubicacionFisica: row.ub,
        cedulaMcp: row.ced_mcp,
        titEsp: row.titulo_esp,
        foTitEsp: row.fo_tit_esp,
        cedulaEsp: row.ced_esp,
        titCons: row.tit_cons,
        titCert: row.tit_cert,
        folioCertificado: row.folio_cert,
        inicioCertificado: row.inic_vig_cer,
        finCertificado: row.fin_vig_cer,
        expRC: row.exp_rc,
        numContRC: row.num_cont,
        inicioRC: row.f_inic_rc,
        finRC: row.f_ter_rc,
        fechaSolicitud: row.f_solic_priv,
        fechaComite: row.f_sesion_com,
        fechaInicioPrivilegios: row.inic_vig_priv,
        fechaFinPrivilegios: row.fin_vig_priv,
        cartasRec: row.carta_rec_1,
        folioCarta: row.folio_carta_priv,
        privilegiosSolicitados: row.priv_sol,
        privilegiosAutorizados: row.priv_en_carta,
        enlaceExp: row.enlace_exp,
      },
    });
  } catch (err) {
    console.error("[medicos] GET /:folio/auditoria:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

// Campos libres del expediente (nombres, cédulas, folios, fechas en varios formatos, listas de
// privilegios): reglas para los que tienen formato y tope genérico para el resto.
const validarDatosExpediente = validarCuerpo({
  folio: { etiqueta: "Folio", requerido: true, max: 50 },
  nombre: { etiqueta: "Nombre", max: 150 },
  curp: { tipo: "curp", etiqueta: "CURP" },
  correo: { tipo: "correo", etiqueta: "Correo" },
  telefono: { tipo: "telefono", etiqueta: "Teléfono" },
  privilegiosSol: { etiqueta: "Privilegios solicitados", max: 20000 },
  privilegiosAuth: { etiqueta: "Privilegios autorizados", max: 20000 },
  procedimientos: { tipo: "lista", etiqueta: "Procedimientos", maxElementos: 2000, maxElemento: 2000, objetos: true },
}, { raiz: "datos", maxTextoLibre: LIMITES.textoLargo });

router.post("/auditoria/guardar", permAuditoriaEscritura, validarDatosExpediente, async (req, res) => {
  const client = await pool.connect();
  try {
    const datos = req.body.datos || req.body;
    const archivosB64 = req.body.archivosB64 || {};
    const usuarioOperador = operadorDe(req);
    if (!String(datos.folio || "").trim()) return res.json({ exito: false, mensaje: "Folio obligatorio." });
    const folioClean = validarFolio(datos.folio);

    const prevRes = await client.query("SELECT * FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folioClean]);
    const existeEnBD = prevRes.rows.length > 0;

    if (datos.isAltaDirecta && existeEnBD) {
      return res.json({ exito: false, mensaje: `El folio ${folioClean} ya existe en la base de datos.` });
    }
    if (!datos.isAltaDirecta && !existeEnBD) {
      return res.json({ exito: false, mensaje: `El folio ${folioClean} NO existe en la base de datos.` });
    }

    const nombreMed = String(datos.nombre || (existeEnBD ? prevRes.rows[0].nombre : "MEDICO")).toUpperCase().trim();
    let urlExpediente = existeEnBD ? prevRes.rows[0].enlace_exp || "" : "";
    const urlsDocs = {};
    const archivosSubidosLog = [];

    const mapaDocs = [
      { key: "identificacion", folder: "01_ENTRADA", titulo: "IDENTIFICACION OFICIAL", col: null },
      { key: "curpDoc", folder: "01_ENTRADA", titulo: "CURP", col: null },
      { key: "academico", folder: "01_ENTRADA", titulo: "TITULOS Y CEDULAS VFO", col: "url_tit_ced_esp" },
      { key: "certificado", folder: "01_ENTRADA", titulo: "CERTIFICADO Y VFO", col: "url_cert_esp" },
      { key: "cartas", folder: "01_ENTRADA", titulo: "CARTAS DE RECOMENDACION", col: "url_cartas_rec" },
      { key: "cartaDir", folder: "01_ENTRADA", titulo: "CARTA AL DIRECTOR", col: "url_carta_dir" },
      { key: "cv", folder: "01_ENTRADA", titulo: "CURRICULUM VITAE", col: "url_cv" },
      { key: "solicitud", folder: "01_ENTRADA", titulo: "FORMATO DE SOLICITUD", col: "url_solicitud" },
      { key: "polizaRc", folder: "01_ENTRADA", titulo: "POLIZA RC", col: "url_poliza_rc" },
      { key: "formatoPriv", folder: "03_DICTAMEN", titulo: "FORMATO DE PRIVILEGIOS", col: "url_formato_priv" },
      { key: "cartaAuthPriv", folder: "03_DICTAMEN", titulo: "CARTA DE AUTORIZACION DE PRIVILEGIOS", col: null },
      { key: "dictamenComite", folder: "03_DICTAMEN", titulo: "DICTAMEN DE COMITE DE CREDENCIALES", col: null },
      { key: "cartaAuthDocs", folder: "01_ENTRADA", titulo: "CARTA DE AUTORIZACION DE DOCUMENTOS", col: null },
    ];

    // Fase 1: validar TODOS los archivos (folio, subcarpeta, tamaño, magic bytes) antes de escribir
    // ninguno; si uno es inválido se responde 400/413 sin dejar archivos a medias en disco.
    const tieneContenido = (o) => Boolean(o && (o.base64 || o.data));
    const planes = [];
    for (const item of mapaDocs) {
      if (tieneContenido(archivosB64[item.key])) {
        planes.push({ titulo: item.titulo, col: item.col, plan: prepararArchivoLocal(folioClean, nombreMed, item.folder, item.titulo, archivosB64[item.key]) });
      }
    }
    const keysMapeadas = new Set(mapaDocs.map((m) => m.key));
    for (const [extraKey, extraObj] of Object.entries(archivosB64 || {})) {
      if (!keysMapeadas.has(extraKey) && tieneContenido(extraObj)) {
        const tituloExtra = extraObj.titulo || extraKey.toUpperCase();
        planes.push({ titulo: tituloExtra, col: null, plan: prepararArchivoLocal(folioClean, nombreMed, extraObj.folder, tituloExtra, extraObj) });
      }
    }
    // Fase 2: escribir.
    for (const p of planes) {
      const resFile = escribirArchivoPreparado(p.plan);
      urlExpediente = resFile.folderUrl;
      if (p.col) urlsDocs[p.col] = resFile.fileUrl;
      archivosSubidosLog.push(p.titulo);
    }
    if (archivosSubidosLog.length > 0) await registrarSubida(req, folioClean, archivosSubidosLog, urlExpediente);

    await client.query("BEGIN");

    const fechaHoy = obtenerFechaHoyLocal();

    if (datos.isAltaDirecta) {
      await client.query(
        `INSERT INTO medicos (
          folio, nombre, curp, rel_hosp, dpm_esp, area_priv, correo, t_celular, ub,
          ced_mcp, titulo_esp, fo_tit_esp, ced_esp, tit_cons, tit_cert, folio_cert,
          inic_vig_cer, fin_vig_cer, f_solic_priv, f_sesion_com, inic_vig_priv, fin_vig_priv,
          carta_rec_1, folio_carta_priv, priv_sol, priv_en_carta, enlace_exp,
          exp_rc, num_cont, f_inic_rc, f_ter_rc,
          url_cert_esp, url_tit_ced_esp, url_cartas_rec, url_carta_dir, url_cv, url_solicitud, url_formato_priv,
          estatus_medico, est_reg, estatus_proceso, estatus_auditoria, fecha_auditoria, fecha_entrega_priv, entregado_a_priv,
          url_poliza_rc
        ) VALUES (
          $1,$2,$3,$4,$5::text,$5::text,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,
          $22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,
          'ACTIVO', 'REGISTRADO', 'VIGENTE', 'ACTUALIZADO', $38, $39, $40,
          $41
        )`,
        [
          folioClean,
          nombreMed,
          String(datos.curp || "").toUpperCase(),
          datos.relacion || "HU",
          String(datos.dpm || "").toUpperCase(),
          String(datos.correo || "").toLowerCase(),
          datos.telefono || "",
          String(datos.ubicacion || "CALIDAD").toUpperCase(),
          datos.cedMcp || null,
          datos.titEsp || null,
          datos.foTitEsp || null,
          datos.cedEsp || null,
          datos.titCons || null,
          datos.titCert || null,
          datos.folioCert || null,
          datos.inicCert || null,
          datos.finCert || null,
          normalizarFechaISO(datos.fechaSolicitud),
          datos.fechaSesion || null,
          normalizarFechaISO(datos.inicioVigencia),
          normalizarFechaISO(datos.finVigencia),
          datos.profesores || null,
          datos.folioCarta || null,
          datos.privilegiosSol || null,
          datos.privilegiosAuth || null,
          urlExpediente,
          datos.expRc || null,
          datos.numContRc || null,
          datos.inicioRc || null,
          datos.finRc || null,
          urlsDocs.url_cert_esp || null,
          urlsDocs.url_tit_ced_esp || null,
          urlsDocs.url_cartas_rec || null,
          urlsDocs.url_carta_dir || null,
          urlsDocs.url_cv || null,
          urlsDocs.url_solicitud || null,
          urlsDocs.url_formato_priv || null,
          fechaHoy,
          normalizarFechaISO(datos.fechaEntregaPriv),
          datos.entregadoAPriv || null,
          urlsDocs.url_poliza_rc || null,
        ]
      );
    } else {
      await client.query(
        `UPDATE medicos SET
          correo = COALESCE(NULLIF($1, ''), correo),
          t_celular = COALESCE(NULLIF($2, ''), t_celular),
          ub = COALESCE(NULLIF($3, ''), ub),
          ced_mcp = COALESCE(NULLIF($4, ''), ced_mcp),
          titulo_esp = COALESCE(NULLIF($5, ''), titulo_esp),
          fo_tit_esp = COALESCE(NULLIF($6, ''), fo_tit_esp),
          ced_esp = COALESCE(NULLIF($7, ''), ced_esp),
          tit_cons = COALESCE(NULLIF($8, ''), tit_cons),
          tit_cert = COALESCE(NULLIF($9, ''), tit_cert),
          folio_cert = COALESCE(NULLIF($10, ''), folio_cert),
          inic_vig_cer = COALESCE(NULLIF($11, ''), inic_vig_cer),
          fin_vig_cer = COALESCE(NULLIF($12, ''), fin_vig_cer),
          f_solic_priv = COALESCE($13, f_solic_priv),
          f_sesion_com = COALESCE(NULLIF($14, ''), f_sesion_com),
          fecha_ses_com = COALESCE(NULLIF($14, ''), fecha_ses_com),
          inic_vig_priv = COALESCE($15, inic_vig_priv),
          fin_vig_priv = COALESCE($16, fin_vig_priv),
          carta_rec_1 = COALESCE(NULLIF($17, ''), carta_rec_1),
          folio_carta_priv = COALESCE(NULLIF($18, ''), folio_carta_priv),
          priv_sol = COALESCE(NULLIF($19, ''), priv_sol),
          priv_en_carta = COALESCE(NULLIF($20, ''), priv_en_carta),
          enlace_exp = COALESCE(NULLIF($21, ''), enlace_exp),
          exp_rc = COALESCE(NULLIF($22, ''), exp_rc),
          num_cont = COALESCE(NULLIF($23, ''), num_cont),
          f_inic_rc = COALESCE(NULLIF($24, ''), f_inic_rc),
          f_ter_rc = COALESCE(NULLIF($25, ''), f_ter_rc),
          url_cert_esp = COALESCE($26, url_cert_esp),
          url_tit_ced_esp = COALESCE($27, url_tit_ced_esp),
          url_cartas_rec = COALESCE($28, url_cartas_rec),
          url_carta_dir = COALESCE($29, url_carta_dir),
          url_cv = COALESCE($30, url_cv),
          url_solicitud = COALESCE($31, url_solicitud),
          url_formato_priv = COALESCE($32, url_formato_priv),
          url_poliza_rc = COALESCE($37, url_poliza_rc),
          estatus_auditoria = 'ACTUALIZADO',
          fecha_auditoria = $33,
          fecha_entrega_priv = COALESCE($35, fecha_entrega_priv),
          entregado_a_priv = COALESCE(NULLIF($36, ''), entregado_a_priv)
        WHERE UPPER(TRIM(folio)) = $34`,
        [
          String(datos.correo || "").toLowerCase(),
          datos.telefono || "",
          String(datos.ubicacion || "").toUpperCase(),
          datos.cedMcp || "",
          datos.titEsp || "",
          datos.foTitEsp || "",
          datos.cedEsp || "",
          datos.titCons || "",
          datos.titCert || "",
          datos.folioCert || "",
          datos.inicCert || "",
          datos.finCert || "",
          normalizarFechaISO(datos.fechaSolicitud),
          datos.fechaSesion || "",
          normalizarFechaISO(datos.inicioVigencia),
          normalizarFechaISO(datos.finVigencia),
          datos.profesores || "",
          datos.folioCarta || "",
          datos.privilegiosSol || "",
          datos.privilegiosAuth || "",
          urlExpediente,
          datos.expRc || "",
          datos.numContRc || "",
          datos.inicioRc || "",
          datos.finRc || "",
          urlsDocs.url_cert_esp || null,
          urlsDocs.url_tit_ced_esp || null,
          urlsDocs.url_cartas_rec || null,
          urlsDocs.url_carta_dir || null,
          urlsDocs.url_cv || null,
          urlsDocs.url_solicitud || null,
          urlsDocs.url_formato_priv || null,
          fechaHoy,
          folioClean,
                  normalizarFechaISO(datos.fechaEntregaPriv),
          datos.entregadoAPriv || "",
          urlsDocs.url_poliza_rc || null,
        ]
      );
    }

    if (Array.isArray(datos.procedimientos) && datos.procedimientos.length > 0) {
      await client.query("DELETE FROM registro_privilegios WHERE UPPER(TRIM(folio)) = $1", [folioClean]);
      for (const proc of datos.procedimientos) {
        await client.query(
          `INSERT INTO registro_privilegios (
            folio, dpm, subcategoria, codigo_priv, privilegio, folio_carta_priv,
            inic_vig_priv, fin_vig_priv, vig_priv, priv_carta
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'AUTORIZADO', $9)`,
          [
            folioClean,
            proc.dpm || datos.dpm || null,
            proc.categoria || "GENERAL",
            proc.codigo || "",
            proc.nombre || "",
            datos.folioCarta || null,
            normalizarFechaISO(datos.inicioVigencia),
            normalizarFechaISO(datos.finVigencia),
            datos.privilegiosAuth || null,
          ]
        );
      }
    }

    await client.query("COMMIT");

    await registrarCambioExpediente(
      folioClean,
      datos.isAltaDirecta ? "ALTA DE EXPEDIENTE" : "ACTUALIZACIÓN DE REGISTRO",
      datos.isAltaDirecta ? "ALTA HISTÓRICA DE EXPEDIENTE DIRECTO." : "ACTUALIZACIÓN DE METADATOS Y VIGENCIAS DEL EXPEDIENTE.",
      usuarioOperador
    );

    if (archivosSubidosLog.length > 0) {
      await registrarCambioExpediente(
        folioClean,
        "CARGA DE DOCUMENTOS",
        `SE CARGARON AL SERVIDOR LOCAL: ${archivosSubidosLog.join(", ")}`,
        usuarioOperador
      );
    }

    if (datos.finVigencia) {
      await registrarHistorialVigencia(folioClean, "PRIVILEGIOS", datos.finVigencia, datos.folioCarta || "");
    }

    res.json({
      exito: true,
      mensaje: `Expediente de ${nombreMed} procesado correctamente.`,
      urlExpediente,
    });
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    if (responderErrorSubidaRegistrada(req, res, err, "auditoria/guardar")) return;
    responderError500(res, "auditoria/guardar", err);
  } finally {
    client.release();
  }
});

// ============================================================================
// 8. INVENTARIO DE AUDITORÍA E HISTORIALES (CAMBIOS Y CORREOS)
// ============================================================================

router.get("/historial/cambios", permAuditoria, async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM cambios ORDER BY fecha DESC LIMIT 500");
    res.json(
      result.rows.map((row) => ({
        fechaHora: row.fecha,
        folio: row.folio,
        tipoCambio: row.tipo_cambio,
        detalle: row.desc_cambio || "Sin detalle",
        usuario: row.responsable || "SISTEMA",
      }))
    );
  } catch (err) {
    console.error("[medicos] GET /historial/cambios:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

router.get("/historial/correos", permAuditoria, async (req, res) => {
  try {
    const folioFiltro = String(req.query.folio || "").trim();
    const result = folioFiltro
      ? await pool.query("SELECT * FROM historial_correos WHERE folio = $1 ORDER BY fecha_envio DESC LIMIT 500", [folioFiltro])
      : await pool.query("SELECT * FROM historial_correos ORDER BY fecha_envio DESC LIMIT 500");
    res.json({ exito: true, datos: result.rows });
  } catch (err) {
    console.error("[medicos] GET /historial/correos:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});


// ============================================================================

// ============================================================================
// 9. GENERACIÓN DE FICHAS IMPRIMIBLES (INDIVIDUAL Y LISTADO DE DIRECTORIO)
// ============================================================================
const cacheFichasPDF = new Map();

// Escape completo (incluye comilla simple) compartido con el resto del servidor (lib/html.js).
const escaparHtmlPDF = escaparHtml;

router.post("/pdf/ficha-individual", async (req, res) => {
  try {
    const m = req.body.medico || {};
    const folio = String(m.folio || "").trim();
    if (!folio) return res.json({ exito: false, url: "ERROR: Folio no especificado." });
    if (!(await folioVisibleParaSesion(req, folio))) return responderFueraDeArea(res, req);

    const privRes = await pool.query(
      "SELECT * FROM registro_privilegios WHERE UPPER(TRIM(folio)) = $1 ORDER BY CASE WHEN REPLACE(UPPER(TRIM(dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_priv, '-', 2), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, CASE WHEN REPLACE(UPPER(TRIM(dpm)), '-', '') = 'DPM30' THEN NULLIF(regexp_replace(split_part(codigo_priv, '-', 3), '[^0-9]', '', 'g'), '')::int END ASC NULLS LAST, subcategoria, codigo_priv",
      [folio.toUpperCase()]
    );

    const filasPriv = privRes.rows.length
      ? privRes.rows.map(p => `
          <tr>
            <td style="font-family:monospace;font-weight:bold;">${escaparHtmlPDF(p.codigo_priv)}</td>
            <td>${escaparHtmlPDF(p.subcategoria || "GENERAL")}</td>
            <td>${escaparHtmlPDF(p.privilegio)}</td>
            <td style="text-align:center;font-weight:bold;">${escaparHtmlPDF(p.vig_priv || "AUTORIZADO")}</td>
          </tr>`).join("")
      : `<tr><td colspan="4" style="text-align:center;color:#666;padding:10px;">Sin procedimientos granulares registrados (ver resumen en carta).</td></tr>`;

    const fechaEmision = new Date().toLocaleString("es-MX", { timeZone: "America/Monterrey" });

    const html = `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Ficha Médica - Folio ${escaparHtmlPDF(folio)}</title>
  <style>
    @page { size: letter; margin: 14mm; }
    body { font-family: Arial, Helvetica, sans-serif; color: #1f2937; font-size: 11px; margin: 0; padding: 20px; background: #f3f4f6; }
    .hoja { max-width: 820px; margin: auto; background: #fff; padding: 28px 34px; box-shadow: 0 2px 10px rgba(0,0,0,.1); }
    .no-print { text-align: right; margin-bottom: 15px; }
    .btn-print { background: #0d6efd; color: #fff; border: none; padding: 9px 18px; border-radius: 5px; font-weight: bold; cursor: pointer; font-size: 13px; }
    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 3px solid #0b3d91; padding-bottom: 10px; margin-bottom: 16px; }
    .header h1 { font-size: 16px; margin: 0; color: #0b3d91; text-transform: uppercase; }
    .header p { margin: 2px 0 0; font-size: 11px; color: #4b5563; }
    .badge-folio { background: #0b3d91; color: #fff; padding: 6px 12px; border-radius: 4px; font-family: monospace; font-size: 14px; font-weight: bold; }
    .seccion { margin-bottom: 14px; }
    .seccion-titulo { background: #eef2ff; color: #0b3d91; font-weight: bold; padding: 5px 10px; border-left: 4px solid #0b3d91; font-size: 11px; text-transform: uppercase; margin-bottom: 8px; }
    table.grid { width: 100%; border-collapse: collapse; margin-bottom: 6px; }
    table.grid td { padding: 5px 8px; border: 1px solid #d1d5db; vertical-align: top; }
    .lbl { font-size: 9px; text-transform: uppercase; color: #6b7280; font-weight: bold; display: block; margin-bottom: 2px; }
    .val { font-size: 11px; font-weight: bold; color: #111827; }
    table.privs { width: 100%; border-collapse: collapse; font-size: 10px; }
    table.privs th { background: #1f2937; color: #fff; padding: 6px; text-align: left; }
    table.privs td { border: 1px solid #d1d5db; padding: 5px 6px; }
    .footer { margin-top: 22px; border-top: 1px solid #d1d5db; padding-top: 8px; display: flex; justify-content: space-between; font-size: 9px; color: #6b7280; }
    @media print {
      body { background: #fff; padding: 0; }
      .hoja { box-shadow: none; padding: 0; max-width: 100%; }
      .no-print { display: none !important; }
    }
  </style>
</head>
<body>
  <div class="hoja">
    <div class="no-print">
      <button class="btn-print" onclick="window.print()">🖨️ Imprimir / Guardar como PDF</button>
    </div>
    <div class="header">
      <div>
        <h1>Hospital Universitario "Dr. José Eleuterio González" - UANL</h1>
        <p>Jefatura de Recursos Humanos · Comité de Credenciales y Privilegios Médicos</p>
        <p style="font-weight:bold;color:#111827;margin-top:4px;">FICHA INDIVIDUAL DE EXPEDIENTE MÉDICO</p>
      </div>
      <div class="badge-folio">FOLIO: ${escaparHtmlPDF(folio)}</div>
    </div>

    <div class="seccion">
      <div class="seccion-titulo">1. Datos de Identificación y Estatus Operativo</div>
      <table class="grid">
        <tr>
          <td colspan="2" style="width:65%;"><span class="lbl">Nombre Completo del Especialista</span><span class="val">${escaparHtmlPDF(m.nombreCompleto)}</span></td>
          <td style="width:35%;"><span class="lbl">Estatus Operativo / Relación</span><span class="val">${escaparHtmlPDF(m.estatusOperativo || "VIGENTE")} · ${escaparHtmlPDF(m.relacionHospital || "HU")}</span></td>
        </tr>
        <tr>
          <td style="width:35%;"><span class="lbl">CURP</span><span class="val" style="font-family:monospace;">${escaparHtmlPDF(m.curp || "N/A")}</span></td>
          <td style="width:30%;"><span class="lbl">Edad / Cédula MCyP</span><span class="val">${escaparHtmlPDF(m.edad ? m.edad + " años" : "N/A")} · ${escaparHtmlPDF(m.cedula || "N/A")}</span></td>
          <td style="width:35%;"><span class="lbl">Correo Electrónico</span><span class="val">${escaparHtmlPDF(m.correo || "N/A")}</span></td>
        </tr>
        <tr>
          <td colspan="2"><span class="lbl">Departamento / Área de Privilegios (DPM)</span><span class="val">${escaparHtmlPDF(m.areaPrivilegios || m.dpmEsp || "N/A")}</span></td>
          <td><span class="lbl">Ubicación Física del Expediente</span><span class="val">${escaparHtmlPDF(m.ubicacionFisica || "CALIDAD")}</span></td>
        </tr>
      </table>
    </div>

    <div class="seccion">
      <div class="seccion-titulo">2. Formación de Especialidad y Certificación de Consejo</div>
      <table class="grid">
        <tr>
          <td style="width:45%;"><span class="lbl">Especialidad(es)</span><span class="val">${escaparHtmlPDF(m.titEsp || "N/A")}</span></td>
          <td style="width:30%;"><span class="lbl">Institución Emisora</span><span class="val">${escaparHtmlPDF(m.foTitEsp || "N/A")}</span></td>
          <td style="width:25%;"><span class="lbl">Cédula(s) Especialidad</span><span class="val" style="font-family:monospace;">${escaparHtmlPDF(m.cedulaEsp || "N/A")}</span></td>
        </tr>
        <tr>
          <td><span class="lbl">Consejo / Certificado</span><span class="val">${escaparHtmlPDF((m.titCons || "") + (m.titCert ? " - " + m.titCert : "") || "N/A")}</span></td>
          <td><span class="lbl">Folio(s) de Certificado</span><span class="val" style="font-family:monospace;">${escaparHtmlPDF(m.folioCertificado || "N/A")}</span></td>
          <td><span class="lbl">Vigencia Certificado</span><span class="val">${escaparHtmlPDF(m.inicioCertificado || "?")} al ${escaparHtmlPDF(m.finCertificado || "N/A")}</span></td>
        </tr>
        <tr>
          <td><span class="lbl">Póliza Resp. Civil (Aseguradora)</span><span class="val">${escaparHtmlPDF(m.expRC || "No aplica / N/A")}</span></td>
          <td><span class="lbl">Contrato / Póliza RC</span><span class="val" style="font-family:monospace;">${escaparHtmlPDF(m.folioRC || "N/A")}</span></td>
          <td><span class="lbl">Vigencia Póliza RC</span><span class="val">${escaparHtmlPDF(m.finRC || "N/A")}</span></td>
        </tr>
      </table>
    </div>

    <div class="seccion">
      <div class="seccion-titulo">3. Dictamen de Comité y Vigencia de Privilegios</div>
      <table class="grid">
        <tr>
          <td style="width:25%;"><span class="lbl">Fecha Comité</span><span class="val">${escaparHtmlPDF(m.fechaComite || "N/A")}</span></td>
          <td style="width:25%;"><span class="lbl">Folio Carta Privilegios</span><span class="val" style="font-family:monospace;">${escaparHtmlPDF(m.folioCartaPrivilegios || "N/A")}</span></td>
          <td style="width:25%;"><span class="lbl">Inicio Vigencia</span><span class="val">${escaparHtmlPDF(m.fechaInicioPrivilegios || "N/A")}</span></td>
          <td style="width:25%;"><span class="lbl">Fin Vigencia</span><span class="val">${escaparHtmlPDF(m.fechaFinPrivilegios || "N/A")}</span></td>
        </tr>
        <tr>
          <td colspan="4"><span class="lbl">Resumen de Privilegios Autorizados en Carta</span><span class="val" style="font-weight:normal;">${escaparHtmlPDF(m.privilegiosEnCarta || "Sin resumen registrado.")}</span></td>
        </tr>
      </table>
    </div>

    <div class="seccion">
      <div class="seccion-titulo">4. Catálogo de Procedimientos Autorizados (${privRes.rows.length})</div>
      <table class="privs">
        <thead>
          <tr>
            <th style="width:15%;">CÓDIGO</th>
            <th style="width:28%;">CATEGORÍA</th>
            <th style="width:42%;">PROCEDIMIENTO</th>
            <th style="width:15%;text-align:center;">ESTATUS</th>
          </tr>
        </thead>
        <tbody>${filasPriv}</tbody>
      </table>
    </div>

    <div class="footer">
      <span>Sistema de Privilegios Médicos · HU-UANL</span>
      <span>Generado el: ${escaparHtmlPDF(fechaEmision)}</span>
    </div>
  </div>
  <script>window.onload = function() { setTimeout(function() { window.print(); }, 350); };</script>
</body>
</html>`;

    const id = "ficha_" + crypto.randomBytes(16).toString("hex");
    cacheFichasPDF.set(id, { html, correo: operadorDe(req, "") });
    setTimeout(() => cacheFichasPDF.delete(id), 10 * 60 * 1000);

    res.json({ exito: true, url: `/api/medicos/pdf/ver/${id}` });
  } catch (err) {
    console.error("[medicos] POST /pdf/ficha-individual:", err);
    res.status(500).json({ exito: false, url: "ERROR: Error interno del servidor." });
  }
});

router.post("/pdf/listado", (req, res) => {
  try {
    const listado = Array.isArray(req.body.listado) ? req.body.listado : [];
    const fechaEmision = new Date().toLocaleString("es-MX", { timeZone: "America/Monterrey" });
    const filas = listado.map((m, idx) => `
      <tr>
        <td style="text-align:center;">${idx + 1}</td>
        <td style="font-family:monospace;font-weight:bold;">${escaparHtmlPDF(m.folio)}</td>
        <td>${escaparHtmlPDF(m.nombreCompleto)}</td>
        <td style="text-align:center;">${escaparHtmlPDF(m.relacionHospital)}</td>
        <td>${escaparHtmlPDF(m.areaPrivilegios)}</td>
        <td style="text-align:center;">${escaparHtmlPDF(m.textoAF || "N/A")}</td>
        <td style="text-align:center;font-weight:bold;">${escaparHtmlPDF(m.estatusOperativo)}</td>
      </tr>`).join("");

    const html = `<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Padrón de Médicos Especialistas - HU UANL</title>
  <style>
    @page { size: letter landscape; margin: 12mm; }
    body { font-family: Arial, sans-serif; font-size: 10px; color: #111; margin: 0; padding: 16px; }
    .no-print { text-align: right; margin-bottom: 10px; }
    .btn { background: #0d6efd; color: #fff; border: none; padding: 8px 14px; border-radius: 4px; font-weight: bold; cursor: pointer; }
    h2 { margin: 0; color: #0b3d91; font-size: 15px; }
    p { margin: 2px 0 12px; color: #555; }
    table { width: 100%; border-collapse: collapse; }
    th { background: #0b3d91; color: #fff; padding: 6px; text-align: left; font-size: 9px; }
    td { border: 1px solid #d1d5db; padding: 5px 6px; }
    tr:nth-child(even) { background: #f9fafb; }
    @media print { .no-print { display: none; } body { padding: 0; } }
  </style>
</head>
<body>
  <div class="no-print"><button class="btn" onclick="window.print()">🖨️ Imprimir / Guardar PDF</button></div>
  <h2>HOSPITAL UNIVERSITARIO "DR. JOSÉ ELEUTERIO GONZÁLEZ" - UANL</h2>
  <p>Padrón de Médicos Especialistas · Total: <strong>${listado.length}</strong> · Emisión: ${escaparHtmlPDF(fechaEmision)}</p>
  <table>
    <thead>
      <tr>
        <th style="width:4%;text-align:center;">#</th>
        <th style="width:8%;">FOLIO</th>
        <th style="width:28%;">MÉDICO ESPECIALISTA</th>
        <th style="width:10%;text-align:center;">RELACIÓN</th>
        <th style="width:26%;">ÁREA / DPM</th>
        <th style="width:12%;text-align:center;">VIG. CERT.</th>
        <th style="width:12%;text-align:center;">ESTATUS</th>
      </tr>
    </thead>
    <tbody>${filas}</tbody>
  </table>
  <script>window.onload = function() { setTimeout(function() { window.print(); }, 350); };</script>
</body>
</html>`;

    const id = "listado_" + crypto.randomBytes(16).toString("hex");
    cacheFichasPDF.set(id, { html, correo: operadorDe(req, "") });
    setTimeout(() => cacheFichasPDF.delete(id), 10 * 60 * 1000);
    res.json({ exito: true, url: `/api/medicos/pdf/ver/${id}` });
  } catch (err) {
    console.error("[medicos] POST /pdf/listado:", err);
    res.status(500).json({ exito: false, url: "ERROR: Error interno del servidor." });
  }
});

router.get("/pdf/ver/:id", (req, res) => {
  // La ficha temporal solo la puede abrir quien la generó (id aleatorio de 128 bits, ligado al correo).
  const entrada = cacheFichasPDF.get(req.params.id);
  const html = entrada && entrada.correo && entrada.correo === operadorDe(req, "") ? entrada.html : null;
  if (!html) return res.status(404).send("<h3>La ficha temporal expiró. Vuelve a generar el PDF desde el expediente.</h3>");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
});

// FUNCIONES AUXILIARES (VIGENCIAS, FECHAS, ARCHIVOS E HISTORIALES)
// ============================================================================
function parsearFechaFlexible(valor) {
  if (!valor) return null;
  if (valor instanceof Date && !isNaN(valor.getTime())) {
    return new Date(valor.getUTCFullYear(), valor.getUTCMonth(), valor.getUTCDate());
  }
  const str = String(valor).trim();
  if (!str || str.toUpperCase() === "N/A") return null;

  const isoMatch = str.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (isoMatch) {
    const d = new Date(Number(isoMatch[1]), Number(isoMatch[2]) - 1, Number(isoMatch[3]));
    return isNaN(d.getTime()) ? null : d;
  }

  const latMatch = str.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/);
  if (latMatch) {
    const d = new Date(Number(latMatch[3]), Number(latMatch[2]) - 1, Number(latMatch[1]));
    return isNaN(d.getTime()) ? null : d;
  }
  return null;
}

function formatearFechaDDMMYYYY(valor) {
  if (!valor) return "";
  if (valor instanceof Date && !isNaN(valor.getTime())) {
    const dd = String(valor.getUTCDate()).padStart(2, "0");
    const mm = String(valor.getUTCMonth() + 1).padStart(2, "0");
    const yyyy = valor.getUTCFullYear();
    return `${dd}/${mm}/${yyyy}`;
  }
  const str = String(valor).trim();
  if (!str || str.toUpperCase() === "N/A") return "";
  if (str.includes(",")) {
    return str.split(",").map((s) => formatearFechaDDMMYYYY(s)).filter(Boolean).join(", ");
  }
  const d = parsearFechaFlexible(str);
  if (!d) return str;
  const dd = String(d.getDate()).padStart(2, "0");
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const yyyy = d.getFullYear();
  return `${dd}/${mm}/${yyyy}`;
}

function normalizarFechaISO(valor) {
  const d = parsearFechaFlexible(valor);
  if (!d) return null;
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

function obtenerFechaDDMMYYYYLocal() {
  const d = new Date();
  return `${String(d.getDate()).padStart(2, "0")}/${String(d.getMonth() + 1).padStart(2, "0")}/${d.getFullYear()}`;
}

function obtenerFechaHoyLocal() {
  return normalizarFechaISO(new Date());
}

function calcularEdad(fechaNac, hoy = new Date()) {
  const d = parsearFechaFlexible(fechaNac);
  if (!d) return "";
  let edad = hoy.getFullYear() - d.getFullYear();
  const m = hoy.getMonth() - d.getMonth();
  if (m < 0 || (m === 0 && hoy.getDate() < d.getDate())) edad--;
  return edad >= 0 ? edad : "";
}

function evaluarVigenciaCertificadosTexto(textoFechas, hoy = new Date()) {
  const raw = String(textoFechas || "").trim();
  if (!raw || raw.toUpperCase() === "N/A") return "SIN_FECHA";

  const partes = raw.split(/[,;|]/).map((s) => s.trim()).filter(Boolean);
  if (partes.length === 0) return "SIN_FECHA";

  const limiteRiesgo = new Date(hoy);
  limiteRiesgo.setDate(limiteRiesgo.getDate() + 60);

  let hayVigente = false;
  let hayPorVencer = false;
  let hayVencido = false;

  for (const p of partes) {
    const f = parsearFechaFlexible(p);
    if (!f) continue;
    f.setHours(0, 0, 0, 0);
    if (f < hoy) hayVencido = true;
    else if (f <= limiteRiesgo) hayPorVencer = true;
    else hayVigente = true;
  }

  if (hayVigente) return "VIGENTE";
  if (hayPorVencer) return "POR_VENCER";
  if (hayVencido) return "VENCIDO";
  return "SIN_FECHA";
}

function calcularVigenciaRC(finRC, hoy = new Date()) {
  const f = parsearFechaFlexible(finRC);
  if (!f) return "SIN_FECHA";
  f.setHours(0, 0, 0, 0);
  const limiteRiesgo = new Date(hoy);
  limiteRiesgo.setDate(limiteRiesgo.getDate() + 30);

  if (f < hoy) return "VENCIDO";
  if (f <= limiteRiesgo) return "POR_VENCER";
  return "VIGENTE";
}

// Fase 1: valida todo SIN tocar disco. Lanza ErrorSubida (400/413) si el folio, la subcarpeta,
// el tamaño o el tipo real (magic bytes) no son válidos, o si la ruta escaparía de expedientes/.
function prepararArchivoLocal(folio, nombreMed, subcarpeta, tituloDoc, archivoObj) {
  const folioSeguro = validarFolio(folio);
  const subSegura = validarSubcarpeta(subcarpeta);
  const { buffer, ext } = decodificarArchivo(archivoObj);

  const nombreLimpio = sanitizarNombreBase(nombreMed, "MEDICO", 40);
  const carpetaNombre = `${folioSeguro}_${nombreLimpio}`;
  const tituloSeguro = sanitizarNombreBase(tituloDoc, "DOCUMENTO", 80);
  // La extensión sale del tipo detectado, nunca de archivoObj.fileName.
  const fileName = `${folioSeguro}_${tituloSeguro}_${Date.now()}${ext}`;

  const baseDir = rutaDentroDeExpedientes(carpetaNombre, subSegura);
  const fullPath = rutaDentroDeExpedientes(carpetaNombre, subSegura, fileName);
  if (!fullPath.startsWith(baseDir + path.sep)) {
    throw new ErrorSubida(400, "Ruta de archivo fuera del directorio de expedientes.");
  }

  return {
    buffer,
    baseDir,
    fullPath,
    folderUrl: `/expedientes/${encodeURIComponent(carpetaNombre)}`,
    fileUrl: `/expedientes/${encodeURIComponent(carpetaNombre)}/${encodeURIComponent(subSegura)}/${encodeURIComponent(fileName)}`,
  };
}

// Fase 2: escribe un archivo ya validado. Un fallo de disco lanza un Error normal (500 genérico).
function escribirArchivoPreparado(plan) {
  fs.mkdirSync(plan.baseDir, { recursive: true });
  fs.writeFileSync(plan.fullPath, plan.buffer);
  return { folderUrl: plan.folderUrl, fileUrl: plan.fileUrl };
}

function guardarArchivoLocal(folio, nombreMed, subcarpeta, tituloDoc, archivoObj) {
  return escribirArchivoPreparado(prepararArchivoLocal(folio, nombreMed, subcarpeta, tituloDoc, archivoObj));
}

async function registrarHistorialVigencia(folio, tipoDoc, fechaFin, folioDoc) {
  try {
    await pool.query(
      "INSERT INTO historial_vigencias (folio, tipo_documento, fecha_vencimiento, folio_documento, fecha_registro) VALUES ($1, $2, $3, $4, NOW())",
      [folio, tipoDoc, fechaFin, folioDoc]
    );
  } catch (e) {}
}

async function registrarHistorialCorreo(folio, correo, tipoAviso, operador) {
  try {
    await pool.query(
      "INSERT INTO historial_correos (folio, correo_destino, tipo_aviso, enviado_por, fecha_envio) VALUES ($1, $2, $3, $4, NOW())",
      [folio, correo, tipoAviso, operador]
    );
  } catch (e) {}
}


router.get("/expediente-archivos/:folio", permLecturaExpedientes, async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").toUpperCase().trim();
    if (!folClean) return res.json({ exito: false, archivos: [] });
    const expRoot = path.join(__dirname, "..", "expedientes");
    if (!fs.existsSync(expRoot)) return res.json({ exito: true, archivos: [] });

    const dirs = fs.readdirSync(expRoot).filter((d) =>
      d.toUpperCase().startsWith(folClean + "_") && fs.statSync(path.join(expRoot, d)).isDirectory()
    );
    const archivos = [];
    for (const dirName of dirs) {
      const dirPath = path.join(expRoot, dirName);
      const recorrer = (currPath, relSub) => {
        for (const entry of fs.readdirSync(currPath, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            recorrer(path.join(currPath, entry.name), relSub ? `${relSub}/${entry.name}` : entry.name);
          } else if (/\.pdf$/i.test(entry.name)) {
            const url = `/expedientes/${encodeURIComponent(dirName)}/${relSub ? relSub.split("/").map(encodeURIComponent).join("/") + "/" : ""}${encodeURIComponent(entry.name)}`;
            const tituloLimpio = entry.name
              .replace(/\.pdf$/i, "")
              .replace(new RegExp(`^${folClean}_`, "i"), "")
              .replace(/_\d{10,13}$/, "")
              .replace(/_/g, " ")
              .trim();
            archivos.push({
              nombreArchivo: entry.name,
              titulo: tituloLimpio || entry.name,
              carpeta: relSub || "RAIZ",
              url,
            });
          }
        }
      };
      recorrer(dirPath, "");
    }
    res.json({ exito: true, archivos });
  } catch (err) {
    console.error("[medicos] GET /expediente-archivos/:folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", archivos: [] });
  }
});


router.post("/auditoria/guardar-documento", permAuditoriaEscritura, validarCuerpo({
  folio: { etiqueta: "Folio", requerido: true, max: 50 },
  nombre: { etiqueta: "Nombre", max: 150 },
  key: { etiqueta: "Tipo de documento", max: 60 },
}), async (req, res) => {
  try {
    const { folio, nombre, key, archivoObj, altaDirecta } = req.body || {};
    if (!String(folio || "").trim() || !archivoObj) {
      return res.status(400).json({ exito: false, mensaje: "Folio o archivo faltante." });
    }
    const folioClean = validarFolio(folio);

    // Se verifica en BD ANTES de escribir en disco. En un alta directa (View_Auditoria) los documentos
    // se suben antes de crear el registro, así que el folio NO debe existir todavía; en cualquier otro
    // caso el médico debe existir.
    const prevRes = await pool.query("SELECT nombre FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1", [folioClean]);
    const existeEnBD = prevRes.rows.length > 0;
    if (altaDirecta === true && existeEnBD) {
      return res.status(409).json({ exito: false, mensaje: `El folio ${folioClean} ya existe en la base de datos.` });
    }
    if (altaDirecta !== true && !existeEnBD) {
      return res.status(404).json({ exito: false, mensaje: `El folio ${folioClean} NO existe en la base de datos.` });
    }
    const nombreMed = String(nombre || (prevRes.rows[0] && prevRes.rows[0].nombre) || "MEDICO").toUpperCase().trim();

    const mapaConfig = {
      identificacion: { folder: "01_ENTRADA", titulo: "IDENTIFICACION OFICIAL", col: null },
      curpDoc: { folder: "01_ENTRADA", titulo: "CURP", col: null },
      academico: { folder: "01_ENTRADA", titulo: "TITULOS Y CEDULAS VFO", col: "url_tit_ced_esp" },
      certificado: { folder: "01_ENTRADA", titulo: "CERTIFICADO Y VFO", col: "url_cert_esp" },
      cartas: { folder: "01_ENTRADA", titulo: "CARTAS DE RECOMENDACION", col: "url_cartas_rec" },
      cartaDir: { folder: "01_ENTRADA", titulo: "CARTA AL DIRECTOR", col: "url_carta_dir" },
      cv: { folder: "01_ENTRADA", titulo: "CURRICULUM VITAE", col: "url_cv" },
      solicitud: { folder: "01_ENTRADA", titulo: "FORMATO DE SOLICITUD", col: "url_solicitud" },
      polizaRc: { folder: "01_ENTRADA", titulo: "POLIZA RC", col: "url_poliza_rc" },
      formatoPriv: { folder: "03_DICTAMEN", titulo: "FORMATO DE PRIVILEGIOS", col: "url_formato_priv" },
      cartaAuthPriv: { folder: "03_DICTAMEN", titulo: "CARTA DE AUTORIZACION DE PRIVILEGIOS", col: null },
      dictamenComite: { folder: "03_DICTAMEN", titulo: "DICTAMEN DE COMITE DE CREDENCIALES", col: null },
      cartaAuthDocs: { folder: "01_ENTRADA", titulo: "CARTA DE AUTORIZACION DE DOCUMENTOS", col: null },
    };

    const cfg = mapaConfig[key] || {
      folder: archivoObj.folder || "01_ENTRADA",
      titulo: archivoObj.titulo || String(key || "DOCUMENTO").toUpperCase(),
      col: null,
    };

    const resFile = guardarArchivoLocal(folioClean, nombreMed, cfg.folder, cfg.titulo, archivoObj);
    await registrarSubida(req, folioClean, cfg.titulo, resFile.fileUrl);

    if (existeEnBD) {
      if (cfg.col) {
        await pool.query(
          `UPDATE medicos SET enlace_exp = $1, ${cfg.col} = $2 WHERE UPPER(TRIM(folio)) = $3`,
          [resFile.folderUrl, resFile.fileUrl, folioClean]
        );
      } else {
        await pool.query(
          "UPDATE medicos SET enlace_exp = $1 WHERE UPPER(TRIM(folio)) = $2",
          [resFile.folderUrl, folioClean]
        );
      }
    }

    res.json({ exito: true, titulo: cfg.titulo, folderUrl: resFile.folderUrl, fileUrl: resFile.fileUrl });
  } catch (err) {
    if (responderErrorSubidaRegistrada(req, res, err, "auditoria/guardar-documento")) return;
    responderError500(res, "auditoria/guardar-documento", err);
  }
});

router.get("/expediente-archivos/:folio", permLecturaExpedientes, async (req, res) => {
  try {
    const folClean = String(req.params.folio || "").toUpperCase().trim();
    if (!folClean) return res.json({ exito: false, archivos: [] });
    const expRoot = path.join(__dirname, "..", "expedientes");
    if (!fs.existsSync(expRoot)) return res.json({ exito: true, archivos: [] });

    const dirs = fs.readdirSync(expRoot).filter((d) =>
      (d.toUpperCase().startsWith(folClean + " - ") || d.toUpperCase().startsWith(folClean + "_")) &&
      fs.statSync(path.join(expRoot, d)).isDirectory()
    );
    const archivos = [];
    for (const dirName of dirs) {
      const dirPath = path.join(expRoot, dirName);
      const recorrer = (currPath, relSub) => {
        for (const entry of fs.readdirSync(currPath, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            recorrer(path.join(currPath, entry.name), relSub ? `${relSub}/${entry.name}` : entry.name);
          } else if (/\.pdf$/i.test(entry.name)) {
            const url = `/expedientes/${encodeURIComponent(dirName)}/${relSub ? relSub.split("/").map(encodeURIComponent).join("/") + "/" : ""}${encodeURIComponent(entry.name)}`;
            const tituloLimpio = entry.name
              .replace(/\.pdf$/i, "")
              .replace(new RegExp(`^${folClean}[_ -]+`, "i"), "")
              .replace(/_\d{10,13}$/, "")
              .replace(/_/g, " ")
              .trim();
            archivos.push({
              nombreArchivo: entry.name,
              titulo: tituloLimpio || entry.name,
              carpeta: relSub || "RAIZ",
              url,
            });
          }
        }
      };
      recorrer(dirPath, "");
    }
    res.json({ exito: true, archivos });
  } catch (err) {
    console.error("[medicos] GET /expediente-archivos/:folio:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor.", archivos: [] });
  }
});


router.post("/actualizar-ubicacion", permEscrituraExpedientes, validarCuerpo({
  folio: { etiqueta: "Folio", max: 50 },
  ubicacion: { etiqueta: "Ubicación", max: LIMITES.corto },
}), async (req, res) => {
  try {
    const folio = String(req.body.folio || "").trim().toUpperCase();
    const ubicacion = String(req.body.ubicacion || "").trim().toUpperCase();
    if (!folio || !ubicacion) {
      return res.status(400).json({ exito: false, mensaje: "Folio y ubicación son obligatorios." });
    }
    const upd = await pool.query(
      "UPDATE medicos SET ub = $1 WHERE UPPER(TRIM(folio)) = $2 RETURNING folio, ub",
      [ubicacion, folio]
    );
    if (upd.rowCount === 0) {
      return res.status(404).json({ exito: false, mensaje: "Expediente no encontrado." });
    }
    res.json({ exito: true, folio: upd.rows[0].folio, ubicacion: upd.rows[0].ub });
  } catch (error) {
    console.error("Error actualizando ubicación:", error.message);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  }
});

module.exports = router;
