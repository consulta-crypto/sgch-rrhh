const express = require("express");
const fs = require("fs");
const path = require("path");
const os = require("os");
const { execFileSync } = require("child_process");
const { pool } = require("../db");

const router = express.Router();
const OLLAMA_URL = process.env.OLLAMA_URL || "http://big-bear-ollama-cpu:11434";
const OLLAMA_MODEL = process.env.OLLAMA_MODEL || "qwen2.5:3b";

function extraerTextoConTesseract(rutaArchivo, esPdf, dirTrabajo, maxPags = 12, escala = "1200") {
  const workDir = fs.mkdtempSync(path.join(dirTrabajo, "tess_"));
  try {
    let imagenes = [];
    if (esPdf) {
      const prefijo = path.join(workDir, "pg");
      execFileSync(
        "pdftoppm",
        ["-png", "-r", "140", "-scale-to", String(escala), "-f", "1", "-l", String(maxPags), rutaArchivo, prefijo],
        { timeout: 25000 }
      );
      imagenes = fs.readdirSync(workDir)
        .filter((f) => /^pg-\d+\.png$/i.test(f))
        .sort((a, b) => parseInt(a.match(/(\d+)/)[1], 10) - parseInt(b.match(/(\d+)/)[1], 10))
        .map((f) => path.join(workDir, f));
    } else {
      imagenes = [rutaArchivo];
    }

    if (imagenes.length === 0) return { texto: "", paginas: 0 };

    const textos = [];
    for (let i = 0; i < imagenes.length; i++) {
      const out = execFileSync(
        "tesseract",
        [imagenes[i], "stdout", "-l", "spa", "--psm", "6", "--oem", "1", "quiet"],
        { timeout: 20000, maxBuffer: 5 * 1024 * 1024 }
      ).toString("utf8").trim();
      if (out) textos.push(`--- PÁGINA ${i + 1} ---\n${out}`);
    }
    return { texto: textos.join("\n\n"), paginas: imagenes.length };
  } catch (e) {
    console.error("[TESS-ERR]", e.message);
    return { texto: "", paginas: 0 };
  } finally {
    try { fs.rmSync(workDir, { recursive: true, force: true }); } catch (e) { if (e && e.stdout) textoNativo = e.stdout.toString("utf8").trim(); }
  }
}

const CAMPOS_AUDITORIA = {
  titularDocumento: { type: "string" },
  curpDocumento: { type: "string" },
  tipoDocumentoReal: { type: "string" },
};

const SCHEMAS_POR_DOCUMENTO = {
  CURP: {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      curp: { type: "string" },
      nombreCompleto: { type: "string" },
      fechaNacimiento: { type: "string" },
      nacionalidad: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "curp", "nombreCompleto", "fechaNacimiento", "nacionalidad"],
  },
  IDENTIFICACION: {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      nombreCompleto: { type: "string" },
      curp: { type: "string" },
      fechaNacimiento: { type: "string" },
      nacionalidad: { type: "string" },
      idEmpleadoUanl: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "nombreCompleto", "curp", "fechaNacimiento", "nacionalidad", "idEmpleadoUanl"],
  },
  CV: {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      idEmpleadoUanl: { type: "string" },
      nacionalidad: { type: "string" },
      cedulaMcp: { type: "string" },
      institucionMcp: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "idEmpleadoUanl", "nacionalidad", "cedulaMcp", "institucionMcp"],
  },
  "TITULOS CEDULAS Y VFO": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      cedulaMcp: { type: "string" },
      institucionMcp: { type: "string" },
      especialidades: {
        type: "array",
        items: {
          type: "object",
          properties: {
            titulo: { type: "string" },
            institucion: { type: "string" },
            cedula: { type: "string" },
          },
          required: ["titulo", "institucion", "cedula"],
        },
      },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "cedulaMcp", "institucionMcp", "especialidades"],
  },
  "CERTIFICADO Y VFO": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      certificados: {
        type: "array",
        items: {
          type: "object",
          properties: {
            tituloCertificado: { type: "string" },
            consejoEmisor: { type: "string" },
            inicioVigencia: { type: "string" },
            finVigencia: { type: "string" },
            folioCertificado: { type: "string" },
          },
          required: ["tituloCertificado", "consejoEmisor", "inicioVigencia", "finVigencia", "folioCertificado"],
        },
      },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "certificados"],
  },
  "POLIZA RC": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      aseguradora: { type: "string" },
      numeroPoliza: { type: "string" },
      inicioVigencia: { type: "string" },
      finVigencia: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "aseguradora", "numeroPoliza", "inicioVigencia", "finVigencia"],
  },
  "FORMATO DE SOLICITUD": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      fechaSolicitud: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "fechaSolicitud"],
  },
  "CARTA DE AUTORIZACION DE PRIVILEGIOS": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      folioCarta: { type: "string" },
      fechaSesion: { type: "string" },
      inicioVigencia: { type: "string" },
      finVigencia: { type: "string" },
      resumenCarta: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "folioCarta", "fechaSesion", "inicioVigencia", "finVigencia", "resumenCarta"],
  },
  "FORMATO DE PRIVILEGIOS": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      privilegiosDetallados: {
        type: "array",
        items: {
          type: "object",
          properties: {
            subcategoria: { type: "string" },
            procedimiento: { type: "string" },
          },
          required: ["subcategoria", "procedimiento"],
        },
      },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "privilegiosDetallados"],
  },
  "CARTA AL DIRECTOR": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      fechaSolicitud: { type: "string" },
      privilegiosSolicitados: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "fechaSolicitud", "privilegiosSolicitados"],
  },
  "CARTA DE AUTORIZACION DE DOCUMENTOS": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      fechaAutorizacion: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "fechaAutorizacion"],
  },
  "DICTAMEN DE COMITE DE CREDENCIALES": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      folioCarta: { type: "string" },
      fechaSesion: { type: "string" },
      inicioVigencia: { type: "string" },
      finVigencia: { type: "string" },
      resumenCarta: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "fechaSesion", "resumenCarta"],
  },
  "CARTAS DE RECOMENDACION": {
    type: "object",
    properties: {
      ...CAMPOS_AUDITORIA,
      profesor1: { type: "string" },
      profesor2: { type: "string" },
      profesor3: { type: "string" },
    },
    required: ["titularDocumento", "curpDocumento", "tipoDocumentoReal", "profesor1", "profesor2"],
  },
};

const PROMPTS_POR_DOCUMENTO = {
  CURP: "Extrae la clave CURP de 18 caracteres en 'curp' y 'curpDocumento'. En 'nombreCompleto' y 'titularDocumento' pon ÚNICAMENTE el nombre y apellidos de la persona (nunca pongas la clave CURP ni números aquí). Extrae fecha de nacimiento (YYYY-MM-DD) y nacionalidad.",
  IDENTIFICACION: "Extrae el nombre y apellidos de la persona en 'nombreCompleto' y 'titularDocumento' (nunca pongas 'INE', 'IFE' ni 'CREDENCIAL' como nombre). Extrae CURP ('curp' y 'curpDocumento'), fecha de nacimiento (YYYY-MM-DD), nacionalidad y número de empleado si aparece.",
  CV: "Extrae el nombre completo del médico dueño del CV en 'titularDocumento', cualquier CURP visible en 'curpDocumento', número de empleado UANL/HU, nacionalidad, cédula profesional de Médico Cirujano y Partero (licenciatura) e institución universitaria de licenciatura.",
  "TITULOS CEDULAS Y VFO": "Analiza TODAS las páginas del PDF. Extrae en 'titularDocumento' el nombre del profesionista y su CURP en 'curpDocumento'. REGLAS: 1) 'cedulaMcp' es la cédula SEP de Licenciatura. 2) En 'especialidades' extrae el título LITERAL de la especialidad (ej. 'RADIOLOGÍA E IMAGEN') ignorando frases como 'Diploma Certificado que lo acredita'. Extrae TODAS las especialidades distintas que aparezcan, con su respectiva cédula SEP (ej. 'AE-007163' o números).",
  "CERTIFICADO Y VFO": "Analiza TODAS las páginas (anverso y reverso) de los certificados de Consejo Médico y constancias VFO de CONACEM. Pon el nombre del médico en 'titularDocumento' y su CURP en 'curpDocumento'. Extrae cada certificación en 'certificados' con: tituloCertificado (ej. 'ESPECIALISTA EN RADIOLOGÍA E IMAGEN'), consejoEmisor (ej. 'CONSEJO MEXICANO DE RADIOLOGIA E IMAGEN A.C.'), inicioVigencia (YYYY-MM-DD), finVigencia (YYYY-MM-DD) y folioCertificado. REGLA CRÍTICA PARA folioCertificado: Revisa el reverso o sellos del certificado buscando 'No. de Certificado' (ej. '2406') o folio CONACEM. NUNCA pongas el rango de años de vigencia (como '2021 - 2025') en folioCertificado.",
  "POLIZA RC": "Extrae de esta Póliza de Responsabilidad Civil Médica: nombre del médico asegurado en 'titularDocumento' (si es póliza institucional/colectiva pon el nombre de la institución contratante), CURP si aparece en 'curpDocumento', aseguradora, número de póliza/contrato, inicioVigencia (YYYY-MM-DD) y finVigencia (YYYY-MM-DD).",
  "FORMATO DE SOLICITUD": "Extrae el nombre del médico solicitante en 'titularDocumento', su CURP si aparece en 'curpDocumento' y la fecha de solicitud o firma en formato YYYY-MM-DD.",
  "CARTA DE AUTORIZACION DE PRIVILEGIOS": "Analiza este oficio o carta emitida por la Dirección / Comité de Credenciales autorizando o renovando privilegios médicos. Pon el nombre del médico en 'titularDocumento', el número de oficio en 'folioCarta' (ej. 'FMHU-531/05.2024'), la fecha en que sesionó el Comité en 'fechaSesion' (YYYY-MM-DD), la fecha de emisión de la carta en 'inicioVigencia' (YYYY-MM-DD), la fecha hasta la cual se otorgan los privilegios en 'finVigencia' (YYYY-MM-DD) y la especialidad o privilegios autorizados en 'resumenCarta'.",
  "FORMATO DE PRIVILEGIOS": "Analiza esta tabla de Privilegios Médicos Procedimentales. Pon el nombre del médico en 'titularDocumento'. Revisa cada fila bajo su encabezado de sección. Incluye en 'privilegiosDetallados' ÚNICAMENTE los procedimientos que tengan una marca de selección (✓, ☑, X) en 'ACEPTADO' (o en 'SOLICITADO' si 'ACEPTADO' está en blanco) y que NO estén marcados en 'NO ACEPTADO'. Omitir filas vacías.",
  "CARTA AL DIRECTOR": "Extrae el nombre del médico que firma solicitando privilegios en 'titularDocumento', su CURP si aparece en 'curpDocumento', la fecha de la carta en 'fechaSolicitud' (YYYY-MM-DD) y exactamente la especialidad o privilegios que solicita ejercer en 'privilegiosSolicitados' (por ejemplo 'Imagen Diagnóstica e Intervencionista').",
  "CARTA DE AUTORIZACION DE DOCUMENTOS": "Extrae el nombre del médico que autoriza la verificación de sus documentos en 'titularDocumento', su CURP si aparece en 'curpDocumento' y la fecha en formato YYYY-MM-DD en 'fechaAutorizacion'.",
  "DICTAMEN DE COMITE DE CREDENCIALES": "Analiza este Dictamen o Resolución del Comité de Credenciales. Extrae el nombre del médico evaluado en 'titularDocumento', número de oficio/dictamen en 'folioCarta', fecha de sesión del Comité en 'fechaSesion' (YYYY-MM-DD), inicio de vigencia en 'inicioVigencia' (YYYY-MM-DD), vencimiento en 'finVigencia' (YYYY-MM-DD) y los privilegios o especialidad dictaminada en 'resumenCarta'.",
  "CARTAS DE RECOMENDACION": "Analiza TODAS las cartas de recomendación del PDF. Pon en 'titularDocumento' el nombre del médico RECOMENDADO, y extrae en 'profesor1', 'profesor2' y 'profesor3' (si hay tercera carta) los nombres completos en mayúsculas de los médicos/profesores que firman recomendándolo (ej. 'DR. MATIAS SALINAS CHAPA', 'DR. MARIO A CAMPOS COY').",
};

function normalizarTexto(str) {
  return String(str || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toUpperCase()
    .replace(/[^A-Z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tokenizarNombre(nombre) {
  const stop = new Set(["DR", "DRA", "MED", "MEDICO", "CIRUJANO", "PARTERO", "LIC", "MTRO", "MTRA", "C", "DE", "DEL", "LA", "LAS", "LO", "LOS", "Y"]);
  return normalizarTexto(nombre)
    .split(" ")
    .filter((t) => t.length >= 2 && !stop.has(t));
}

function distanciaLevenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[a.length][b.length];
}

function evaluarCoincidenciaNombre(nombreCandidato, nombreDocumento) {
  const candTokens = tokenizarNombre(nombreCandidato);
  const docTokens = tokenizarNombre(nombreDocumento);
  if (candTokens.length === 0 || docTokens.length === 0) {
    return { estado: "sin_dato", ratio: 0 };
  }
  let coincidencias = 0;
  for (const ct of candTokens) {
    const exacto = docTokens.some((dt) => dt === ct || (ct.length >= 4 && dt.length >= 4 && distanciaLevenshtein(ct, dt) <= 1));
    if (exacto) coincidencias++;
  }
  const ratio = coincidencias / candTokens.length;
  if (candTokens.length >= 3 && coincidencias < 2) {
    return { estado: "distinto", ratio };
  }
  if (ratio < 0.5) {
    return { estado: "distinto", ratio };
  }
  if (ratio < 0.75) {
    return { estado: "parcial", ratio };
  }
  return { estado: "coincide", ratio };
}

function extraerCurpValida(texto) {
  const m = normalizarTexto(texto).replace(/\s+/g, "").match(/[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d/);
  return m ? m[0] : "";
}

function primeraVocalInterna(palabra) {
  const p = normalizarTexto(palabra).replace(/[^A-Z]/g, "");
  for (let i = 1; i < p.length; i++) {
    if ("AEIOU".includes(p[i])) return p[i];
  }
  return "X";
}

function limpiarParticulasApellido(str) {
  const part = new Set(["DA", "DAS", "DE", "DEL", "DER", "DI", "DIE", "DD", "EL", "LA", "LOS", "LAS", "LE", "LES", "MAC", "MC", "VAN", "VON", "Y"]);
  const tokens = normalizarTexto(str).split(" ").filter(Boolean);
  while (tokens.length > 1 && part.has(tokens[0])) tokens.shift();
  return tokens.join(" ");
}

function obtenerNombrePilaRenapo(nombres) {
  const tokens = normalizarTexto(nombres).split(" ").filter(Boolean);
  if (tokens.length > 1 && (tokens[0] === "JOSE" || tokens[0] === "MARIA" || tokens[0] === "MA" || tokens[0] === "J")) {
    return tokens[1];
  }
  return tokens[0] || "";
}

function formatearYYMMDD(fechaRaw) {
  if (!fechaRaw) return "";
  if (fechaRaw instanceof Date && !isNaN(fechaRaw.getTime())) {
    const yy = String(fechaRaw.getUTCFullYear()).slice(-2);
    const mm = String(fechaRaw.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(fechaRaw.getUTCDate()).padStart(2, "0");
    return yy + mm + dd;
  }
  const s = String(fechaRaw).trim();
  const iso = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (iso) return iso[1].slice(-2) + iso[2] + iso[3];
  const dmy = s.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (dmy) return dmy[3].slice(-2) + dmy[2] + dmy[1];
  return "";
}

function validarCurpContraCandidato(curpDoc, cand) {
  const problemas = [];
  if (!curpDoc || curpDoc.length !== 18 || !cand) return problemas;

  const yymmdd = formatearYYMMDD(cand.fecha_nac);
  if (yymmdd && curpDoc.slice(4, 10) !== yymmdd) {
    problemas.push(`La fecha de nacimiento codificada en la CURP (${curpDoc.slice(4, 10)}) no coincide con la fecha de nacimiento del candidato (${yymmdd}).`);
  }

  const ap1 = limpiarParticulasApellido(cand.a_paterno || "");
  const ap2 = limpiarParticulasApellido(cand.a_materno || "");
  const nom = obtenerNombrePilaRenapo(cand.nombres || "");

  if (ap1 && nom) {
    const l1 = ap1[0] === "Ñ" ? "X" : ap1[0];
    const l2 = primeraVocalInterna(ap1);
    const l3 = ap2 ? (ap2[0] === "Ñ" ? "X" : ap2[0]) : "X";
    const l4 = nom[0] === "Ñ" ? "X" : nom[0];
    const prefijoEsperado = l1 + l2 + l3 + l4;
    if (curpDoc.slice(0, 4) !== prefijoEsperado) {
      problemas.push(`Las iniciales de la CURP (${curpDoc.slice(0, 4)}) no corresponden con los apellidos y nombre del candidato (${prefijoEsperado}).`);
    }
  }
  return problemas;
}

function limpiarCedulaSep(val, permitirAlfanum = false) {
  const s = String(val || "").trim().toUpperCase();
  if (!s) return "";
  if (s === "PTE" || /TRAMITE/i.test(s)) return "PTE";
  if (extraerCurpValida(s)) return "";
  if (permitirAlfanum) {
    const cleanAlpha = s.replace(/^NO\.?\s*/i, "").replace(/[^A-Z0-9-]/g, "");
    if (/^[A-Z]{1,4}-?\d{4,10}$/.test(cleanAlpha)) return cleanAlpha;
  }
  const digits = s.replace(/[^0-9]/g, "");
  return (digits.length >= 5 && digits.length <= 12) ? digits : "";
}

function sanitizarDatosAcademicos(datos) {
  if (!datos || typeof datos !== "object") return datos;
  datos.cedulaMcp = limpiarCedulaSep(datos.cedulaMcp);

  if (Array.isArray(datos.especialidades)) {
    const espsLimpias = [];
    for (const esp of datos.especialidades) {
      if (!esp) continue;
      const titNorm = normalizarTexto(esp.titulo || "");
      const cedLimpia = limpiarCedulaSep(esp.cedula, true);
      const esLicenciatura = /LICENCIATURA|MEDICO CIRUJANO|PARTERO|MCYP/.test(titNorm) && !/ESPECIALIDAD|SUBESPECIALIDAD|MAESTRIA|DOCTORADO/.test(titNorm);

      if (esLicenciatura) {
        if (!datos.cedulaMcp && cedLimpia && cedLimpia !== "PTE") datos.cedulaMcp = cedLimpia;
        if (!datos.institucionMcp && esp.institucion) datos.institucionMcp = String(esp.institucion).trim();
        continue;
      }

      if (titNorm || cedLimpia) {
        espsLimpias.push({
          titulo: String(esp.titulo || "").trim(),
          institucion: String(esp.institucion || "").trim(),
          cedula: cedLimpia,
        });
      }
    }
    datos.especialidades = espsLimpias.map((e) => {
      if (datos.cedulaMcp && e.cedula === datos.cedulaMcp) {
        return { ...e, cedula: "" };
      }
      return e;
    });
  }
  return datos;
}

async function cruzarPrivilegiosConCatalogo(listaTexto, dpmRaw, listaDetallada = []) {
  const items = [];
  if (Array.isArray(listaDetallada)) {
    for (const d of listaDetallada) {
      if (d && d.procedimiento) {
        items.push({ sub: String(d.subcategoria || "").trim(), proc: String(d.procedimiento || "").trim() });
      }
    }
  }
  if (Array.isArray(listaTexto)) {
    for (const t of listaTexto) {
      if (t) items.push({ sub: "", proc: String(t).trim() });
    }
  }
  if (items.length === 0) return [];

  const dpms = String(dpmRaw || "")
    .toUpperCase()
    .replace(/DEP/g, "DPM")
    .replace(/-/g, "")
    .split(/[,;|\s]+/)
    .map((s) => s.trim())
    .filter((s) => /^DPM\d+$/i.test(s));

  const catRes = dpms.length > 0
    ? await pool.query("SELECT codigo_p, subcategoria, privilegio FROM catalogo_privilegios WHERE REPLACE(UPPER(TRIM(codigo_dpm)), '-', '') = ANY($1::text[])", [dpms])
    : await pool.query("SELECT codigo_p, subcategoria, privilegio FROM catalogo_privilegios");

  const catalogo = catRes.rows.map((r) => ({
    codigo: r.codigo_p,
    subcategoria: r.subcategoria,
    privilegio: r.privilegio,
    normSub: normalizarTexto(r.subcategoria),
    norm: normalizarTexto(r.privilegio),
    toks: tokenizarNombre(r.privilegio).filter((t) => t.length >= 3),
  }));

  const encontrados = new Map();
  for (const item of items) {
    const normProc = normalizarTexto(item.proc);
    const normSub = normalizarTexto(item.sub);
    if (!normProc || normProc.length < 3) continue;
    const toksProc = tokenizarNombre(item.proc).filter((t) => t.length >= 3);

    const candidatos = normSub
      ? catalogo.filter((c) => c.normSub && (c.normSub.includes(normSub) || normSub.includes(c.normSub)))
      : [];
    const poolBusqueda = candidatos.length > 0 ? candidatos : catalogo;

    for (const c of poolBusqueda) {
      if (!c.norm) continue;
      let match = false;
      if (c.norm === normProc) {
        match = true;
      } else if (c.norm.includes(normProc) || normProc.includes(c.norm)) {
        const sc = Math.min(c.norm.length, normProc.length) / Math.max(c.norm.length, normProc.length);
        if (sc >= 0.62) match = true;
      } else if (toksProc.length > 0 && c.toks.length > 0) {
        const hits = toksProc.filter((t) => c.toks.includes(t)).length;
        const sc = hits / Math.max(toksProc.length, c.toks.length);
        if (sc >= 0.62) match = true;
      }

      if (match && !encontrados.has(c.codigo)) {
        encontrados.set(c.codigo, {
          codigo: c.codigo,
          privilegio: c.privilegio,
          subcategoria: c.subcategoria,
        });
        // Si vino con subcategoría específica, tomamos el de esa subcategoría; si no, permitimos marcar coincidencia exacta
        if (normSub) break;
      }
    }
  }
  return Array.from(encontrados.values());
}

function auditarCongruenciaDocumento({ tipo, datos, textoNativo, cand, curpSesion }) {
  const alertas = [];
  let nivel = "ok"; // ok | advertencia | critico
  let bloquearAutorelleno = false;

  const escalarNivel = (nuevo, bloquear = false) => {
    if (nuevo === "critico") nivel = "critico";
    else if (nuevo === "advertencia" && nivel === "ok") nivel = "advertencia";
    if (bloquear) bloquearAutorelleno = true;
  };

  const nombreCand = cand
    ? `${cand.nombres || ""} ${cand.a_paterno || ""} ${cand.a_materno || ""}`.replace(/\s+/g, " ").trim()
    : "";

  const esNombrePersonaValido = (txt) => {
    const norm = normalizarTexto(txt);
    if (!norm || /\d/.test(norm)) return false;
    if (/^(INE|IFE|CURP|PASAPORTE|CREDENCIAL|IDENTIFICACION|CEDULA|TITULO|CERTIFICADO|POLIZA|CV|CURRICULUM|MEXICO|INSTITUTO NACIONAL ELECTORAL|CREDENCIAL PARA VOTAR|ESTADOS UNIDOS MEXICANOS)$/.test(norm)) {
      return false;
    }
    const toks = tokenizarNombre(norm).filter((t) => /^[A-Z]+$/.test(t));
    return toks.length >= 2;
  };

  const rawNom = String(datos.nombreCompleto || "").trim();
  const rawTit = String(datos.titularDocumento || "").trim();
  let titularDoc = esNombrePersonaValido(rawNom) ? rawNom : (esNombrePersonaValido(rawTit) ? rawTit : "");

  // Respaldo: si el PDF tiene texto nativo y la IA no extrajo bien el nombre, verificar directamente en el texto del PDF
  if (!titularDoc && nombreCand && textoNativo && textoNativo.length > 20) {
    const cmpTexto = evaluarCoincidenciaNombre(nombreCand, textoNativo);
    if (cmpTexto.estado === "coincide") {
      titularDoc = nombreCand;
    }
  }

  const curpEnCampos = extraerCurpValida(datos.curpDocumento || datos.curp || datos.titularDocumento || "");
  const curpEnTexto = extraerCurpValida(textoNativo || "");
  const curpDetectada = curpEnCampos || curpEnTexto;

  const curpBd = cand && cand.curp && !String(cand.curp).toUpperCase().startsWith("PENDIENTE")
    ? extraerCurpValida(cand.curp)
    : "";
  const curpRef = curpBd || extraerCurpValida(curpSesion || "");

  // 1. Verificación de titularidad por nombre (aplica a todos los documentos)
  let identidadConfirmada = false;
  if (nombreCand && titularDoc) {
    const esPolizaColectiva =
      tipo === "POLIZA RC" &&
      /UNIVERSIDAD|UANL|HOSPITAL|INSTITUTO|SECRETARIA|COLECTIV/i.test(normalizarTexto(titularDoc));

    if (esPolizaColectiva) {
      alertas.push({
        nivel: "advertencia",
        mensaje: `Póliza colectiva/institucional detectada ("${titularDoc}"). Verifique que el médico esté amparado en el padrón.`,
      });
      escalarNivel("advertencia", false);
    } else {
      const cmp = evaluarCoincidenciaNombre(nombreCand, titularDoc);
      if (cmp.estado === "distinto") {
        const esDocInterno = ["CARTA AL DIRECTOR", "FORMATO DE SOLICITUD", "CARTAS DE RECOMENDACION", "CARTA DE AUTORIZACION DE PRIVILEGIOS", "FORMATO DE PRIVILEGIOS"].includes(tipo);
        const apellidosCand = tokenizarNombre(nombreCand).slice(-2);
        const normTxtCompleto = normalizarTexto(`${titularDoc} ${textoNativo || ""}`);
        const apareceApellidoEnDoc = apellidosCand.some((ap) => ap.length >= 4 && normTxtCompleto.includes(ap));
        if (esDocInterno && apareceApellidoEnDoc) {
          identidadConfirmada = true;
        } else {
          alertas.push({
            nivel: "critico",
            mensaje: `Posible documento de otra persona: el archivo corresponde a "${titularDoc}", pero el candidato registrado es "${nombreCand}".`,
          });
          escalarNivel("critico", true);
        }
      } else if (cmp.estado === "parcial") {
        alertas.push({
          nivel: "advertencia",
          mensaje: `Coincidencia parcial de nombre: en el documento se lee "${titularDoc}" frente a "${nombreCand}". Verifique antes de guardar.`,
        });
        escalarNivel("advertencia", false);
        identidadConfirmada = true;
      } else if (cmp.estado === "coincide") {
        identidadConfirmada = true;
      }
    }
  } else if (nombreCand && !titularDoc && tipo !== "CARTAS DE RECOMENDACION") {
    if (tipo === "CURP" && curpDetectada && validarCurpContraCandidato(curpDetectada, cand).length === 0) {
      identidadConfirmada = true;
    } else {
      alertas.push({
        nivel: "advertencia",
        mensaje: "No se pudo leer con claridad el nombre del titular en el documento; verifique manualmente.",
      });
      escalarNivel("advertencia", false);
    }
  }

  // 2. Reglas específicas por documento del Paso 1
  if (tipo === "CURP") {
    if (!curpDetectada) {
      alertas.push({
        nivel: "advertencia",
        mensaje: "No se detectó una clave CURP válida de 18 caracteres en la constancia adjunta.",
      });
      escalarNivel("advertencia", false);
    }
  } else if (tipo === "IDENTIFICACION") {
    // INE / Pasaporte: verificar nombre (ya hecho arriba), CURP y fecha de nacimiento
    if (curpDetectada) {
      if (curpRef && curpDetectada !== curpRef) {
        alertas.push({
          nivel: "critico",
          mensaje: `Inconsistencia de CURP en identificación: se lee "${curpDetectada}", pero la CURP del candidato es "${curpRef}".`,
        });
        escalarNivel("critico", true);
      } else if (!curpRef) {
        const erroresRenapo = validarCurpContraCandidato(curpDetectada, cand);
        if (erroresRenapo.length > 0) {
          for (const errR of erroresRenapo) {
            alertas.push({ nivel: "critico", mensaje: `Inconsistencia de CURP en identificación: ${errR}` });
          }
          escalarNivel("critico", true);
        }
      }
    }

    const fnCand = formatearYYMMDD(cand && cand.fecha_nac);
    const fnDoc = formatearYYMMDD(datos.fechaNacimiento);
    if (fnCand && fnDoc && fnCand !== fnDoc) {
      alertas.push({
        nivel: "critico",
        mensaje: `Inconsistencia de fecha de nacimiento: en la identificación se lee "${datos.fechaNacimiento}", pero la registrada del candidato no coincide.`,
      });
      escalarNivel("critico", true);
    }
  } else if (tipo === "CV") {
    // CV: solo corrobora nombre (ya evaluado en el punto 1)
  } else {
    // Pasos 2 a 5: cruce de CURP si el documento contiene una
    if (curpDetectada) {
      if (curpRef && curpDetectada !== curpRef) {
        alertas.push({
          nivel: "critico",
          mensaje: `Inconsistencia de CURP: el documento contiene "${curpDetectada}", pero la CURP del candidato es "${curpRef}".`,
        });
        escalarNivel("critico", true);
      } else {
        const erroresRenapo = validarCurpContraCandidato(curpDetectada, cand);
        if (erroresRenapo.length > 0) {
          for (const errR of erroresRenapo) {
            alertas.push({ nivel: "critico", mensaje: `Inconsistencia de CURP: ${errR}` });
          }
          escalarNivel("critico", true);
        } else {
          identidadConfirmada = true;
        }
      }
    }
  }

  // 3. Verificación de vigencias (Certificados de Consejo y Póliza RC)
  const hoyISO = new Date().toISOString().slice(0, 10);
  if (tipo === "CERTIFICADO Y VFO" && Array.isArray(datos.certificados)) {
    for (const c of datos.certificados) {
      if (c && c.finVigencia && /^\d{4}-\d{2}-\d{2}$/.test(c.finVigencia) && c.finVigencia < hoyISO) {
        alertas.push({
          nivel: "advertencia",
          mensaje: `Certificado de Consejo vencido: vigencia finalizó el ${c.finVigencia} (${c.tituloCertificado || "Especialidad"}).`,
        });
        escalarNivel("advertencia", false);
      }
    }
  }

  if (tipo === "POLIZA RC" && datos.finVigencia && /^\d{4}-\d{2}-\d{2}$/.test(datos.finVigencia) && datos.finVigencia < hoyISO) {
    alertas.push({
      nivel: "critico",
      mensaje: `Póliza de Responsabilidad Civil vencida: la cobertura terminó el ${datos.finVigencia}.`,
    });
    escalarNivel("critico", false);
  }

  // 4. Verificación de tipo de documento vs. paso
  if (tipo === "TITULOS CEDULAS Y VFO" && !datos.cedulaMcp && (!Array.isArray(datos.especialidades) || datos.especialidades.length === 0)) {
    alertas.push({
      nivel: "advertencia",
      mensaje: `No se detectaron cédulas SEP ni títulos en el archivo (tipo detectado: ${datos.tipoDocumentoReal || "no identificado"}).`,
    });
    escalarNivel("advertencia", false);
  }

  return {
    nivel,
    bloquearAutorelleno,
    identidadConfirmada,
    titularDetectado: titularDoc,
    curpDetectada,
    tipoDocumentoReal: String(datos.tipoDocumentoReal || "").trim(),
    alertas,
  };
}

router.get("/estado", async (req, res) => {
  try {
    const r = await fetch(`${OLLAMA_URL}/api/tags`, { signal: AbortSignal.timeout(3000) });
    if (!r.ok) return res.json({ disponible: false, modelo: OLLAMA_MODEL });
    const data = await r.json();
    const modelos = (data.models || []).map((m) => m.name);
    const tieneModelo = modelos.some((m) => m === OLLAMA_MODEL || m.startsWith(OLLAMA_MODEL.split(":")[0]));
    res.json({ disponible: true, modelo: OLLAMA_MODEL, tieneModelo, modelos });
  } catch (e) {
    console.error("[ia] GET /estado:", e);
    res.json({ disponible: false, modelo: OLLAMA_MODEL, error: "Servicio de IA no disponible." });
  }
});

router.post("/extraer-documento", async (req, res) => {
  const { tipoDocumento, fileName, mimeType, dataBase64, folioTemporal, folioOficial, curpSesion } = req.body || {};
  const tipo = String(tipoDocumento || "").trim().toUpperCase();

  if (!dataBase64 || !SCHEMAS_POR_DOCUMENTO[tipo]) {
    return res.status(400).json({ exito: false, mensaje: `Documento no soportado: ${tipo}` });
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ia_ocr_"));
  try {
    let cand = null;
    if (folioTemporal) {
      const candRes = await pool.query(
        "SELECT folio_candidato, a_paterno, a_materno, nombres, curp, fecha_nac, dpm_solicitados FROM candidatos WHERE UPPER(TRIM(folio_candidato)) = $1 LIMIT 1",
        [String(folioTemporal).trim().toUpperCase()]
      );
      if (candRes.rows.length > 0) cand = candRes.rows[0];
    }
    if (!cand && folioOficial) {
      const medRes = await pool.query(
        "SELECT folio, a_paterno, a_materno, nombre AS nombres, curp, fecha_nac, dpm_esp AS dpm_solicitados, area_priv FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1",
        [String(folioOficial).trim().toUpperCase()]
      );
      if (medRes.rows.length > 0) cand = medRes.rows[0];
    }

    const buffer = Buffer.from(dataBase64, "base64");
    const esPdf = /pdf/i.test(String(mimeType || "")) || /\.pdf$/i.test(String(fileName || ""));
    let textoNativo = "";
    let paginasAnalizadas = 1;

    if (esPdf) {
      const pdfPath = path.join(tmpDir, "entrada.pdf");
      fs.writeFileSync(pdfPath, buffer);
      try {
        textoNativo = execFileSync("pdftotext", ["-layout", pdfPath, "-"], {
          timeout: 8000,
          maxBuffer: 5 * 1024 * 1024,
        }).toString("utf8").trim();
      } catch (e) {}

      if (textoNativo.length < 150) {
        const escala = tipo === "FORMATO DE PRIVILEGIOS" ? "1450" : "1150";
        const ocr = extraerTextoConTesseract(pdfPath, true, tmpDir, 16, escala);
        if (ocr.texto.length > textoNativo.length) textoNativo = ocr.texto;
        if (ocr.paginas > 0) paginasAnalizadas = ocr.paginas;
      }
    } else {
      const ext = /png/i.test(String(mimeType || "")) ? ".png" : ".jpg";
      const imgPath = path.join(tmpDir, "entrada" + ext);
      fs.writeFileSync(imgPath, buffer);
      const ocr = extraerTextoConTesseract(imgPath, false, tmpDir, 1, "1300");
      textoNativo = ocr.texto;
      paginasAnalizadas = 1;
    }

    let saltarOllama = false;
  let datosExtraidosSep = null;
  if (/TITULO|CEDULA/i.test(String(tipo || ""))) {
    const normFull = normalizarTexto(textoNativo || "").replace(/\s+/g, " ").trim();
    console.log("[IA-TITULOS-DEBUG]", { tipo, len: normFull.length, tieneConstancia: /CONSTANCIA DE SITUACION/.test(normFull) });

    let cedulaGeneral = "";
    let institucionGeneral = "";
    let especialidad = "";
    let institucionEspecialidad = "";
    let cedulaEspecialidad = "";
    const curpDoc = (normFull.match(/\b([A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d)\b/) || [])[1] || "";

    if (/CONSTANCIA DE SITUACION PROFESIONAL|CEDULA PROFESIONAL|DIRECCION GENERAL DE PROFESIONES/.test(normFull)) {
      // 1. Buscar en Cadena original (formato lineal SEP) sobre texto normalizado sin acentos
      const reCadena = /CEDULA[\s|]+([^|]+?)[\s|]+((?:UNIVERSIDAD|INSTITUTO|ESCUELA|SECRETARIA|CENTRO)[^|]*?)[\s|]*SEP\s*\/\s*DGP[\s|]+\d{4}-\d{2}-\d{2}[\s|]+(\d{6,10})/g;
      let m;
      while ((m = reCadena.exec(normFull)) !== null) {
        const prof = m[1].trim();
        const inst = m[2].trim();
        const ced = m[3].trim();
        if (/LICENCIATURA|MEDICO CIRUJANO/.test(prof) && !cedulaGeneral) {
          institucionGeneral = inst;
          cedulaGeneral = ced;
        } else if (/ESPECIALIDAD|SUBESPECIALIDAD|MAESTRIA/.test(prof) && !cedulaEspecialidad) {
          especialidad = prof;
          institucionEspecialidad = inst;
          cedulaEspecialidad = ced;
        }
      }

      // 2. Respaldo directo para Cédula Profesional Electrónica (si no vino Constancia RNP)
      if (!cedulaEspecialidad) {
        const mElec = normFull.match(/(\d{7,10})\s+\d+\/\d+\s+\d+\|C1\|[^|]+\|[^|]+\|[^|]+\|[^|]+\|([^|]+?)\s+\d+\s+\d+\s+(ESPECIALIDAD[^|]+)/);
        if (mElec) {
          cedulaEspecialidad = mElec[1].trim();
          institucionEspecialidad = mElec[2].trim();
          especialidad = mElec[3].trim();
        }
      }
    }

    if (cedulaGeneral || cedulaEspecialidad) {
      datosExtraidosSep = {
        titularDocumento: cand ? `${cand.nombres || ""} ${cand.a_paterno || ""} ${cand.a_materno || ""}`.trim() : "",
        curpDocumento: curpDoc,
        tipoDocumentoReal: "CONSTANCIA SITUACION PROFESIONAL SEP",
        cedulaGeneral,
        institucionGeneral,
        especialidad,
        institucionEspecialidad,
        cedulaEspecialidad,
      };
      console.log("[IA-TITULOS-SEP-OK]", datosExtraidosSep);
      saltarOllama = true;
    } else {
      const idxCad = normFull.indexOf("CADENA ORIGINAL");
      console.log("[IA-TITULOS-NO-MATCH]", idxCad !== -1 ? normFull.slice(idxCad, idxCad + 350) : normFull.slice(0, 250));
    }
  }

  if (!saltarOllama && /CERTIFICADO/i.test(String(tipo || ""))) {
    const normCon = normalizarTexto(textoNativo || "").replace(/\s+/g, " ").trim();
    const mesesMap = {
      ENERO: "01", FEBRERO: "02", MARZO: "03", ABRIL: "04", MAYO: "05", JUNIO: "06",
      JULIO: "07", AGOSTO: "08", SEPTIEMBRE: "09", SETIEMBRE: "09", OCTUBRE: "10", NOVIEMBRE: "11", DICIEMBRE: "12"
    };
    const limpiarComas = (s) => String(s || "").replace(/,/g, " ").replace(/\s+/g, " ").trim();
    const certificados = [];
    let titularCon = "";

    const reBuscador = /CERTIFICACION\s+VIGENTE\s+(.+?)\s+DEL\s+(\d{1,2})\s+DE\s+([A-Z]+)\s+DE\s+(\d{4})\s+AL\s+(\d{1,2})\s+DE\s+([A-Z]+)\s+DE\s+(\d{4})\s+CONSEJO\s+QUE\s+CERTIFICA\s+(.+?)\s+CERTIFICADO\s+N[°ºO\s]*CERTIFICADO\s+([A-Z0-9-]+)/g;
    let mc;
    while ((mc = reBuscador.exec(normCon)) !== null) {
      const d1 = mc[2].padStart(2, "0"), m1 = mesesMap[mc[3]] || "01", y1 = mc[4];
      const d2 = mc[5].padStart(2, "0"), m2 = mesesMap[mc[6]] || "01", y2 = mc[7];
      certificados.push({
        tituloCertificado: limpiarComas(mc[1]),
        consejoEmisor: limpiarComas(mc[8]),
        inicioVigencia: `${y1}-${m1}-${d1}`,
        finVigencia: `${y2}-${m2}-${d2}`,
        folioCertificado: limpiarComas(mc[9]),
      });
      if (!titularCon) {
        const previo = normCon.slice(Math.max(0, mc.index - 120), mc.index);
        const mTit = previo.match(/DR\.?A?\.?\s+([A-Z\s]{5,60})$/);
        if (mTit) titularCon = limpiarComas(mTit[1]);
      }
    }

    if (certificados.length > 0) {
      datosExtraidosSep = {
        titularDocumento: titularCon || (cand ? `${cand.nombres || ""} ${cand.a_paterno || ""} ${cand.a_materno || ""}`.trim() : ""),
        curpDocumento: (normCon.match(/\b([A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d)\b/) || [])[1] || "",
        tipoDocumentoReal: "CERTIFICADO CONACEM VFO",
        certificados,
      };
      console.log("[IA-CONACEM-MULTI-OK]", { total: certificados.length, titular: datosExtraidosSep.titularDocumento });
      saltarOllama = true;
    }
  }

  let promptUsuario =
      PROMPTS_POR_DOCUMENTO[tipo] +
      '\nReglas estrictas: Devuelve únicamente datos reales visibles en el texto extraído. Si un dato (como la CURP) no aparece o es ilegible, devuelve cadena vacía "". Las fechas deben ir en formato YYYY-MM-DD. No inventes información.';

    if (textoNativo && textoNativo.length > 10) {
      promptUsuario += `\n\n[TEXTO EXTRAÍDO DEL DOCUMENTO (PDF / OCR)]:\n${textoNativo.slice(0, 12000)}`;
    } else {
      promptUsuario += "\n\n[TEXTO EXTRAÍDO]: (Documento en blanco o sin texto legible; devuelve cadenas vacías).";
    }

    const ollamaResp = await fetch(`${OLLAMA_URL}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(90000),
      body: JSON.stringify({
        model: OLLAMA_MODEL,
        stream: false,
        format: SCHEMAS_POR_DOCUMENTO[tipo],
        options: { temperature: 0, num_ctx: 3072, num_predict: 900, num_thread: 6 },
        messages: [
          {
            role: "system",
            content: "Eres un asistente auditor experto en credencialización médica hospitalaria en México. Extraes datos estructurados a partir de texto OCR de documentos oficiales, títulos, cédulas SEP, certificados CONACEM, pólizas RC y cartas de recomendación con máxima precisión y verificas siempre la identidad del titular.",
          },
          { role: "user", content: promptUsuario },
        ],
      }),
    });

    if (!ollamaResp.ok) {
      const errTxt = await ollamaResp.text();
      return res.status(502).json({ exito: false, mensaje: `Ollama HTTP ${ollamaResp.status}: ${errTxt}` });
    }

    const ollamaData = await ollamaResp.json();
    let datosExtraidos = JSON.parse(ollamaData?.message?.content || "{}");
    if (tipo === "TITULOS CEDULAS Y VFO") datosExtraidos = sanitizarDatosAcademicos(datosExtraidos);
    if (tipo === "FORMATO DE PRIVILEGIOS" && Array.isArray(datosExtraidos.privilegiosAutorizados)) {
      datosExtraidos.codigosDetectados = await cruzarPrivilegiosConCatalogo(datosExtraidos.privilegiosAutorizados, cand?.dpm_solicitados || "");
    }
    if (tipo === "CERTIFICADO Y VFO" && Array.isArray(datosExtraidos.certificados)) {
      const limpiarComaLegal = (s) => String(s || "").replace(/,\s*(A\.?\s*C\.?|S\.?\s*C\.?|S\.?\s*A\.?|C\.?\s*V\.?)/gi, " $1").replace(/\s+/g, " ").trim();
      datosExtraidos.certificados = datosExtraidos.certificados.map((c) => c ? { ...c, consejoEmisor: limpiarComaLegal(c.consejoEmisor), tituloCertificado: limpiarComaLegal(c.tituloCertificado) } : c);
    }
    const auditoria = auditarCongruenciaDocumento({
      tipo,
      datos: datosExtraidos,
      textoNativo,
      cand,
      curpSesion,
    });

    res.json({
      exito: true,
      modelo: OLLAMA_MODEL,
      paginasAnalizadas,
      tuvoTextoNativo: textoNativo.length > 40,
      datos: datosExtraidos,
      auditoria,
    });
  } catch (err) {
    console.error("[ia] POST /extraer-documento:", err);
    res.status(500).json({
      exito: false,
      mensaje: err.name === "TimeoutError"
        ? "Tiempo de espera agotado al procesar el documento en el servidor local."
        : "Error interno al procesar el documento con IA.",
    });
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
  }
});

const MAPA_CATEGORIAS_EXPEDIENTE = {
  IDENTIFICACION: { key: "identificacion", folder: "01_ENTRADA", titulo: "IDENTIFICACION OFICIAL", tipoExtractor: "IDENTIFICACION" },
  CURP: { key: "curpDoc", folder: "01_ENTRADA", titulo: "CURP", tipoExtractor: "CURP" },
  TITULOS_CEDULAS: { key: "academico", folder: "01_ENTRADA", titulo: "TITULOS Y CEDULAS VFO", tipoExtractor: "TITULOS CEDULAS Y VFO" },
  CERTIFICADO_CONACEM: { key: "certificado", folder: "01_ENTRADA", titulo: "CERTIFICADO Y VFO", tipoExtractor: "CERTIFICADO Y VFO" },
  CARTA_AUTORIZACION_DOCUMENTOS: { key: "cartaAuthDocs", folder: "01_ENTRADA", titulo: "CARTA DE AUTORIZACION DE DOCUMENTOS", tipoExtractor: "CARTA DE AUTORIZACION DE DOCUMENTOS" },
  CARTA_AUTORIZACION_PRIVILEGIOS: { key: "cartaAuthPriv", folder: "03_DICTAMEN", titulo: "CARTA DE AUTORIZACION DE PRIVILEGIOS", tipoExtractor: "CARTA DE AUTORIZACION DE PRIVILEGIOS" },
  DICTAMEN_COMITE_CREDENCIALES: { key: "dictamenComite", folder: "03_DICTAMEN", titulo: "DICTAMEN DE COMITE DE CREDENCIALES", tipoExtractor: "DICTAMEN DE COMITE DE CREDENCIALES" },
  FORMATO_PRIVILEGIOS: { key: "formatoPriv", folder: "03_DICTAMEN", titulo: "FORMATO DE PRIVILEGIOS", tipoExtractor: "FORMATO DE PRIVILEGIOS" },
  SOLICITUD_PRIVILEGIOS: { key: "solicitud", folder: "01_ENTRADA", titulo: "FORMATO DE SOLICITUD", tipoExtractor: "FORMATO DE SOLICITUD" },
  CARTA_DIRECTOR: { key: "cartaDir", folder: "01_ENTRADA", titulo: "CARTA AL DIRECTOR", tipoExtractor: "CARTA AL DIRECTOR" },
  CARTAS_RECOMENDACION: { key: "cartas", folder: "01_ENTRADA", titulo: "CARTAS DE RECOMENDACION", tipoExtractor: "CARTAS DE RECOMENDACION" },
  CV: { key: "cv", folder: "01_ENTRADA", titulo: "CURRICULUM VITAE", tipoExtractor: "CV" },
  POLIZA_RC: { key: "polizaRc", folder: "01_ENTRADA", titulo: "POLIZA RC", tipoExtractor: "POLIZA RC" },
};

const SCHEMA_CLASIFICACION_PAGINA_UNICA = {
  type: "object",
  properties: {
    categoria: {
      type: "string",
      enum: [
        "IDENTIFICACION",
        "CURP",
        "TITULOS_CEDULAS",
        "CERTIFICADO_CONACEM",
        "CARTA_AUTORIZACION_DOCUMENTOS",
        "CARTA_AUTORIZACION_PRIVILEGIOS",
        "DICTAMEN_COMITE_CREDENCIALES",
        "FORMATO_PRIVILEGIOS",
        "SOLICITUD_PRIVILEGIOS",
        "CARTA_DIRECTOR",
        "CARTAS_RECOMENDACION",
        "CV",
        "POLIZA_RC",
        "OTRO",
      ],
    },
    titular: { type: "string" },
    curp: { type: "string" },
  },
  required: ["categoria", "titular", "curp"],
};

function sumarAniosISO(isoStr, anios = 3) {
  if (!isoStr || !/^\d{4}-\d{2}-\d{2}$/.test(isoStr)) return "";
  const [y, m, d] = isoStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y + anios, m - 1, d));
  if (Number.isNaN(dt.getTime())) return "";
  return dt.toISOString().slice(0, 10);
}

function clasificarPaginaPorTextoDeterminista(txtPag) {
  const n = normalizarTexto(txtPag || "");
  if (!n || n.length < 20) return null;

  if (/CLAVE UNICA DE REGISTRO DE POBLACION|REGISTRO NACIONAL DE POBLACION|RENAPO|CONSTANCIA DE LA CLAVE UNICA/.test(n)) {
    return "CURP";
  }
  if (/A QUIEN CORRESPONDA/.test(n) && /RECOMENDAR|RECOMIEND|DESEMPENO|HONORABILIDAD|CONDUCTA/.test(n)) {
    return "CARTAS_RECOMENDACION";
  }
  if (/DICTAMEN/.test(n) && /COMITE DE CREDENCIALES|CREDENCIALIZACION/.test(n) && !/ACEPTADO.*NO ACEPTADO/.test(n)) {
    return "DICTAMEN_COMITE_CREDENCIALES";
  }
  if ((/FMHU|COMITE DE CREDENCIALES|SUBDIRECCION DE ASISTENCIA HOSPITALARIA/.test(n)) && (/RENOVAR|ACTUALIZAR LOS PRIVILEGIOS|VIGENCIA|DETERMINO OTORGAR|PRIVILEGIOS OTORGADOS/.test(n)) && !/EL QUE SUSCRIBE/.test(n)) {
    return "CARTA_AUTORIZACION_PRIVILEGIOS";
  }
  if (/VERIFIQUE LA AUTENTICIDAD|AUTORIZACION DE DOCUMENTOS|VERIFICACION DE DOCUMENTOS|AUTENTICIDAD DE LA DOCUMENTACION|AVISO DE PRIVACIDAD/.test(n) && !/SOLICITUD DE PRIVILEGIOS/.test(n)) {
    return "CARTA_AUTORIZACION_DOCUMENTOS";
  }
  if (/CONACEM|CONSEJO MEXICANO|CERTIFICACIONES DE ESTE CONSEJO|COMITE NORMATIVO NACIONAL|VIGENCIA DE CERTIFICACION|RECERTIFICACION/.test(n)) {
    return "CERTIFICADO_CONACEM";
  }
  if (/SOLICITUD DE PRIVILEGIOS|USO EXCLUSIVO DE LA INSTITUCION|DATOS GENERALES DEL SOLICITANTE/.test(n) && !/USO EXCLUSIVO DEL COMITE/.test(n)) {
    return "SOLICITUD_PRIVILEGIOS";
  }
  if ((/USO EXCLUSIVO DEL COMITE|USO EXCLUSIVO DEL JEFE|PROCEDIMIENTOS/.test(n)) && (/ACEPTADO|SOLICITADO/.test(n))) {
    return "FORMATO_PRIVILEGIOS";
  }
  if ((/DIRECTOR DE LA FACULTAD|DIRECTOR DEL HOSPITAL|PRESENTE/.test(n)) && (/EL QUE SUSCRIBE|SOLICITA LA AUTORIZACION|POR MEDIO DE LA PRESENTE/.test(n))) {
    return "CARTA_DIRECTOR";
  }
  if (/DIRECCION GENERAL DE PROFESIONES|CEDULA CON EFECTOS DE PATENTE|AUTORIZACION PARA EJERCER|REGISTRO NACIONAL DE PROFESIONISTAS|TITULO DE|MEDICO CIRUJANO|ESPECIALISTA EN|DIPLOMA|UNIVERSIDAD AUTONOMA|FACULTAD DE MEDICINA/.test(n)) {
    return "TITULOS_CEDULAS";
  }
  if (/RESPONSABILIDAD CIVIL|POLIZA|ASEGURADORA|SUMA ASEGURADA|PRIMA NETA|CERTIFICADO INDIVIDUAL/.test(n)) {
    return "POLIZA_RC";
  }
  if (/INSTITUTO NACIONAL ELECTORAL|CREDENCIAL PARA VOTAR|PASAPORTE|SECRETARIA DE RELACIONES EXTERIORES|CLAVE DE ELECTOR|DOMICILIO/.test(n)) {
    return "IDENTIFICACION";
  }
  if (/CURRICULUM VITAE|FORMACION ACADEMICA|EXPERIENCIA LABORAL|EXPERIENCIA PROFESIONAL|ESTUDIOS REALIZADOS/.test(n)) {
    return "CV";
  }
  return null;
}

async function llamarOllamaChat(schema, systemPrompt, userPrompt, _images = [], timeoutMs = 180000) {
  const resp = await fetch(`${OLLAMA_URL}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    signal: AbortSignal.timeout(timeoutMs),
    body: JSON.stringify({
      model: OLLAMA_MODEL,
      stream: false,
      format: schema,
      options: { temperature: 0, num_ctx: 3072, num_predict: 900, num_thread: 6 },
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: userPrompt },
      ],
    }),
  });
  if (!resp.ok) throw new Error(`Ollama HTTP ${resp.status}`);
  const j = await resp.json();
  return JSON.parse(j?.message?.content || "{}");
}

async function ejecutarExtraccionEspecializada(tipo, pdfPath, cand, curpSesion, dpmOverride = "") {
  let textoNativo = "";
  try {
    textoNativo = execFileSync("pdftotext", ["-layout", pdfPath, "-"], {
      timeout: 8000,
      maxBuffer: 5 * 1024 * 1024,
    }).toString("utf8").trim();
  } catch (e) {}

  if (textoNativo.length < 150 || tipo === "FORMATO DE PRIVILEGIOS") {
    const subTmp = fs.mkdtempSync(path.join(os.tmpdir(), "ia_sub_"));
    try {
      const escala = tipo === "FORMATO DE PRIVILEGIOS" ? "1450" : "1150";
      const ocr = extraerTextoConTesseract(pdfPath, true, subTmp, 12, escala);
      if (ocr.texto.length > textoNativo.length) textoNativo = ocr.texto;
    } finally {
      try { fs.rmSync(subTmp, { recursive: true, force: true }); } catch (e) {}
    }
  }

  if (tipo === "FORMATO DE PRIVILEGIOS") {
    const promptPriv = `Analiza el texto OCR extraído de la tabla de Privilegios Médicos.
Cada sección tiene un título en MAYÚSCULAS y debajo filas con el nombre del procedimiento y columnas de casillas (SOLICITADO / ACEPTADO / NO ACEPTADO).
Extrae en 'privilegiosDetallados' ÚNICAMENTE los procedimientos cuya línea muestre una marca de aceptación (X, ✓, V, [x], [✓], SI) en SOLICITADO o ACEPTADO, y que NO tengan marca en NO ACEPTADO.

[TEXTO OCR DE LA TABLA DE PRIVILEGIOS]:
${textoNativo.slice(0, 12000)}`;

    const resPriv = await llamarOllamaChat(
      SCHEMAS_POR_DOCUMENTO[tipo],
      "Eres un auditor documental conservador. Solo reportas procedimientos con marca explícita de aceptación.",
      promptPriv,
      [],
      90000
    );
    const detalladosAcum = Array.isArray(resPriv.privilegiosDetallados) ? resPriv.privilegiosDetallados : [];
    const dpmEfectivo = dpmOverride || cand?.area_priv || cand?.dpm_solicitados || "";
    const codigosDetectados = await cruzarPrivilegiosConCatalogo([], dpmEfectivo, detalladosAcum);
    const datos = {
      titularDocumento: cand ? `${cand.nombres || ""} ${cand.a_paterno || ""} ${cand.a_materno || ""}`.trim() : "",
      curpDocumento: "",
      tipoDocumentoReal: "FORMATO DE PRIVILEGIOS",
      privilegiosDetallados: detalladosAcum,
      codigosDetectados,
      privilegiosAutorizados: codigosDetectados.map((c) => c.privilegio),
    };
    const auditoria = auditarCongruenciaDocumento({ tipo, datos, textoNativo, cand, curpSesion });
    return { datos, auditoria };
  }

  let promptUsuario =
    PROMPTS_POR_DOCUMENTO[tipo] +
    '\nReglas estrictas: Devuelve únicamente datos reales visibles en el texto extraído. Si un dato no aparece o es ilegible, devuelve cadena vacía "". Las fechas deben ir en formato YYYY-MM-DD. No inventes información.';

  if (textoNativo && textoNativo.length > 10) {
    promptUsuario += `\n\n[TEXTO EXTRAÍDO DEL PDF / OCR]:\n${textoNativo.slice(0, 12000)}`;
  } else {
    promptUsuario += "\n\n[TEXTO EXTRAÍDO]: (Sin texto legible; devuelve cadenas vacías).";
  }

  let datos = await llamarOllamaChat(
    SCHEMAS_POR_DOCUMENTO[tipo],
    "Eres un asistente auditor experto en credencialización médica hospitalaria en México. Extraes datos con máxima precisión.",
    promptUsuario,
    [],
    90000
  );

  if (tipo === "TITULOS CEDULAS Y VFO") {
    datos = sanitizarDatosAcademicos(datos);
    const matchAe = textoNativo.match(/AUTORIZACI[OÓ]N\s*NO\.?\s*([A-Z]{1,4}-?\d{4,10})/i);
    if (matchAe && Array.isArray(datos.especialidades) && datos.especialidades.length > 0 && !datos.especialidades[0].cedula) {
      datos.especialidades[0].cedula = matchAe[1].toUpperCase();
    }
  }

  if (tipo === "CERTIFICADO Y VFO" && Array.isArray(datos.certificados)) {
    const limpiarComaLegal = (s) => String(s || "")
      .replace(/,\s*(A\.?\s*C\.?|S\.?\s*C\.?|S\.?\s*A\.?|C\.?\s*V\.?)/gi, " $1")
      .replace(/^(EL|LA)\s+CONSEJO/i, "CONSEJO")
      .replace(/^(CERTIFICADO|DIPLOMA)\s+(COMO|DE)\s+/i, "")
      .replace(/\s+/g, " ")
      .trim();
    datos.certificados = datos.certificados.map((c) => {
      if (!c) return c;
      let fol = String(c.folioCertificado || "").trim();
      if (/^\d{4}\s*[-–]\s*\d{4}$/.test(fol) || /^FMHU/i.test(fol)) fol = "";
      return {
        ...c,
        consejoEmisor: limpiarComaLegal(c.consejoEmisor),
        tituloCertificado: limpiarComaLegal(c.tituloCertificado),
        folioCertificado: fol,
      };
    });
  }

  if (tipo === "CARTA DE AUTORIZACION DE PRIVILEGIOS" || tipo === "DICTAMEN DE COMITE DE CREDENCIALES") {
    if (!datos.inicioVigencia && datos.fechaSesion && /^\d{4}-\d{2}-\d{2}$/.test(datos.fechaSesion)) {
      datos.inicioVigencia = datos.fechaSesion;
    }
    if (datos.inicioVigencia && /^\d{4}-\d{2}-\d{2}$/.test(datos.inicioVigencia) && (!datos.finVigencia || !/^\d{4}-\d{2}-\d{2}$/.test(datos.finVigencia))) {
      datos.finVigencia = sumarAniosISO(datos.inicioVigencia, 3);
    }
  }

  if (tipo === "CARTAS DE RECOMENDACION" && textoNativo) {
    const matchesProf = [...textoNativo.matchAll(/\b(DR\.?\s+[A-ZÁÉÍÓÚÑ][A-ZÁÉÍÓÚÑ.\s]{6,55})/g)]
      .map((m) => m[1].replace(/\s+/g, " ").trim())
      .filter((nom) => !cand || evaluarCoincidenciaNombre(`${cand.nombres} ${cand.a_paterno} ${cand.a_materno}`, nom).estado === "distinto");
    const unicos = Array.from(new Set(matchesProf));
    if (!datos.profesor1 && unicos[0]) datos.profesor1 = unicos[0];
    if (!datos.profesor2 && unicos[1]) datos.profesor2 = unicos[1];
    if (!datos.profesor3 && unicos[2]) datos.profesor3 = unicos[2];
  }

  const auditoria = auditarCongruenciaDocumento({ tipo, datos, textoNativo, cand, curpSesion });
  return { datos, auditoria };
}

function construirPaqueteSeparado(tmpDir, pagePdfs, clasificacionPorPagina, folClean) {
  const grupos = {};
  for (const item of clasificacionPorPagina) {
    if (!item) continue;
    const cat = String(item.categoria || "OTRO").toUpperCase();
    const mapInfo = MAPA_CATEGORIAS_EXPEDIENTE[cat];
    if (!mapInfo) continue;
    if (!grupos[cat]) grupos[cat] = new Set();
    grupos[cat].add(item.pagina);
  }

  const archivosSeparados = {};
  const rutasOut = {};
  for (const [cat, pagSet] of Object.entries(grupos)) {
    const mapInfo = MAPA_CATEGORIAS_EXPEDIENTE[cat];
    const paginasOrdenadas = Array.from(pagSet).sort((a, b) => a - b);
    const inputsPdf = paginasOrdenadas.map((n) => path.join(tmpDir, pagePdfs[n - 1]));
    const outPdf = path.join(tmpDir, `sep_${mapInfo.key}.pdf`);

    if (inputsPdf.length === 1) {
      fs.copyFileSync(inputsPdf[0], outPdf);
    } else {
      execFileSync("pdfunite", [...inputsPdf, outPdf], { timeout: 25000 });
    }

    rutasOut[mapInfo.key] = { outPdf, mapInfo };
    archivosSeparados[mapInfo.key] = {
      key: mapInfo.key,
      categoria: cat,
      titulo: mapInfo.titulo,
      folder: mapInfo.folder,
      paginas: paginasOrdenadas,
      fileName: `${folClean || "EXP"}_${mapInfo.titulo.replace(/\s+/g, "_")}.pdf`,
      mimeType: "application/pdf",
      base64: fs.readFileSync(outPdf).toString("base64"),
    };
  }
  return { archivosSeparados, rutasOut };
}

router.post("/procesar-expediente-completo", async (req, res) => {
  const { dataBase64, folioOficial, curpSesion, dpmActual } = req.body || {};
  if (!dataBase64) {
    return res.status(400).json({ exito: false, mensaje: "No se recibió el archivo PDF." });
  }

  const folClean = String(folioOficial || "").trim().toUpperCase();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ia_master_"));

  try {
    let cand = null;
    if (folClean) {
      const medRes = await pool.query(
        "SELECT folio, a_paterno, a_materno, nombre AS nombres, curp, fecha_nac, dpm_esp AS dpm_solicitados, area_priv FROM medicos WHERE UPPER(TRIM(folio)) = $1 LIMIT 1",
        [folClean]
      );
      if (medRes.rows.length > 0) cand = medRes.rows[0];
    }

    const masterPath = path.join(tmpDir, "maestro.pdf");
    fs.writeFileSync(masterPath, Buffer.from(dataBase64, "base64"));

    execFileSync("pdfseparate", [masterPath, path.join(tmpDir, "page-%04d.pdf")], { timeout: 30000 });
    const pagePdfs = fs.readdirSync(tmpDir)
      .filter((f) => /^page-\d+\.pdf$/i.test(f))
      .sort((a, b) => parseInt(a.match(/(\d+)/)[1], 10) - parseInt(b.match(/(\d+)/)[1], 10));

    if (pagePdfs.length === 0) {
      return res.status(400).json({ exito: false, mensaje: "El PDF no contiene páginas válidas." });
    }

    const maxPaginas = Math.min(pagePdfs.length, 25);
    // Imágenes globales omitidas: OCR en lote solo para páginas escaneadas

    const clasificacionPorPagina = new Array(maxPaginas);
    const pendientesVision = [];

    const textosPorPagina = new Array(maxPaginas).fill("");
    for (let pIdx = 0; pIdx < maxPaginas; pIdx++) {
      try {
        textosPorPagina[pIdx] = execFileSync("pdftotext", ["-layout", path.join(tmpDir, pagePdfs[pIdx]), "-"], { timeout: 3000 }).toString("utf8").trim();
      } catch (e) {}
    }

    // Procesar páginas sin texto nativo con Tesseract en lotes paralelos de 4
    const indicesSinTexto = [];
    for (let pIdx = 0; pIdx < maxPaginas; pIdx++) {
      if (textosPorPagina[pIdx].length < 80) indicesSinTexto.push(pIdx);
    }

    for (let b = 0; b < indicesSinTexto.length; b += 4) {
      const lote = indicesSinTexto.slice(b, b + 4);
      await Promise.all(lote.map(async (pIdx) => {
        const resOcr = extraerTextoConTesseract(path.join(tmpDir, pagePdfs[pIdx]), true, tmpDir, 1, "1300");
        if (resOcr && resOcr.texto) {
          textosPorPagina[pIdx] = resOcr.texto.replace(/^--- PÁGINA 1 ---\n/, "").trim();
        }
      }));
    }

    console.log("[OCR-PAGS]", textosPorPagina.map((t, i) => `P${i + 1}:${t.length}c`).join(" "));

    for (let pIdx = 0; pIdx < maxPaginas; pIdx++) {
      const numPag = pIdx + 1;
      const txtPag = textosPorPagina[pIdx] || "";
      const catDeterminista = clasificarPaginaPorTextoDeterminista(txtPag);
      if (catDeterminista) {
        clasificacionPorPagina[pIdx] = { pagina: numPag, categoria: catDeterminista, titular: "", curp: "", metodo: "OCR" };
      } else if (txtPag.length < 25) {
        clasificacionPorPagina[pIdx] = { pagina: numPag, categoria: "OTRO", titular: "", curp: "", metodo: "VACIA" };
      } else {
        pendientesVision.push({ pIdx, numPag, txtPag });
      }
    }

    for (let i = 0; i < pendientesVision.length; i++) {
      const itemVis = pendientesVision[i];
      await (async ({ pIdx, numPag, txtPag }) => {
        
        const promptPag = `Clasifica EXCLUSIVAMENTE esta única página (Página ${numPag}) en UNA de las siguientes categorías exactas:
- CURP: Constancia oficial de Clave Única de Registro de Población.
- IDENTIFICACION: Credencial INE / IFE / Pasaporte / ID oficial.
- TITULOS_CEDULAS: Título universitario, Cédula Profesional SEP, Acuerdo de Autorización de Especialidad SEP o Constancia VFO.
- CERTIFICADO_CONACEM: Diploma de Consejo Médico de Especialidad (anverso o reverso) o Constancia VFO de CONACEM.
- CARTA_AUTORIZACION_DOCUMENTOS: Carta o escrito firmado por el médico autorizando al Hospital Universitario / Recursos Humanos a verificar la autenticidad de sus documentos o el aviso de privacidad/datos personales.
- CARTA_AUTORIZACION_PRIVILEGIOS: Oficio firmado por el Director del Hospital Universitario (ej. 'FMHU-...') dirigido al médico informando la aprobación o renovación de sus privilegios con vigencia.
- DICTAMEN_COMITE_CREDENCIALES: Acta, resolución o Dictamen oficial emitido/firmado por el Comité de Credenciales sobre la evaluación de un médico (sin ser la tabla cuadriculada de procedimientos).
- FORMATO_PRIVILEGIOS: Tabla cuadriculada de procedimientos médicos con columnas 'SOLICITADO / ACEPTADO / NO ACEPTADO'.
- SOLICITUD_PRIVILEGIOS: Formulario 'Solicitud de Privilegios Médicos Quirúrgicos' o reverso 'Para uso exclusivo de la Institución'.
- CARTA_DIRECTOR: Carta firmada por el médico dirigida al Director del Hospital ('Presente.- El que suscribe Dr.(a)... Solicita la autorización para ejercer...').
- CARTAS_RECOMENDACION: Carta encabezada por 'A QUIEN CORRESPONDA' recomendando al médico.
- CV: Currículum Vitae.
- POLIZA_RC: Póliza de Seguro de Responsabilidad Civil Médica.
- OTRO: Portadas o páginas en blanco.
[TEXTO DE ESTA PÁGINA]: ${txtPag ? txtPag.slice(0, 1500) : "(Imagen escaneada)"}`;

        try {
          const resClas = await llamarOllamaChat(
            SCHEMA_CLASIFICACION_PAGINA_UNICA,
            "Eres un clasificador documental de precisión.",
            promptPag,
            [],
            90000
          );
          clasificacionPorPagina[pIdx] = { pagina: numPag, categoria: resClas.categoria || "OTRO", titular: resClas.titular || "", curp: resClas.curp || "", metodo: "IA" };
        } catch (e) {
          clasificacionPorPagina[pIdx] = { pagina: numPag, categoria: "OTRO", titular: "", curp: "", metodo: "FALLBACK" };
        }
      })(itemVis);
    }

    const { archivosSeparados, rutasOut } = construirPaqueteSeparado(tmpDir, pagePdfs, clasificacionPorPagina, folClean);
    const extracciones = {};
    const alertasGlobales = [];

    for (const [key, info] of Object.entries(rutasOut)) {
      const { outPdf, mapInfo } = info;
      if (["CURP", "TITULOS CEDULAS Y VFO", "CERTIFICADO Y VFO", "POLIZA RC", "CARTA DE AUTORIZACION DE DOCUMENTOS", "CARTA DE AUTORIZACION DE PRIVILEGIOS", "DICTAMEN DE COMITE DE CREDENCIALES", "FORMATO DE PRIVILEGIOS", "CARTA AL DIRECTOR", "FORMATO DE SOLICITUD", "CARTAS DE RECOMENDACION"].includes(mapInfo.tipoExtractor)) {
        try {
          const extRes = await ejecutarExtraccionEspecializada(mapInfo.tipoExtractor, outPdf, cand, curpSesion, dpmActual);
          if (extRes.auditoria?.bloquearAutorelleno) {
            alertasGlobales.push(`${mapInfo.titulo}: ${(extRes.auditoria.alertas || []).map((a) => a.mensaje).join("; ")}`);
          } else {
            extracciones[key] = extRes.datos;
          }
        } catch (e) {}
      }
    }

    console.log("[IA-MASTER]", { totalPaginas: pagePdfs.length, cats: clasificacionPorPagina.map(c => c?.categoria), separados: Object.keys(archivosSeparados), extracciones: Object.keys(extracciones), alertas: alertasGlobales });
    res.json({
      exito: true,
      totalPaginas: pagePdfs.length,
      paginasProcesadas: maxPaginas,
      clasificacion: clasificacionPorPagina,
      archivosSeparados,
      extracciones,
      alertasGlobales,
    });
  } catch (err) {
    console.error("[ia] POST /procesar-expediente-completo:", err);
    res.status(500).json({
      exito: false,
      mensaje: err.name === "TimeoutError"
        ? "Tiempo de espera agotado al procesar el expediente completo con IA."
        : "Error interno procesando el expediente completo con IA.",
    });
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
  }
});

router.post("/reseparar-paginas", async (req, res) => {
  const { dataBase64, folioOficial, clasificacion } = req.body || {};
  if (!dataBase64 || !Array.isArray(clasificacion)) {
    return res.status(400).json({ exito: false, mensaje: "Faltan datos para re-separar el expediente." });
  }
  const folClean = String(folioOficial || "").trim().toUpperCase();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ia_resep_"));
  try {
    const masterPath = path.join(tmpDir, "maestro.pdf");
    fs.writeFileSync(masterPath, Buffer.from(dataBase64, "base64"));
    execFileSync("pdfseparate", [masterPath, path.join(tmpDir, "page-%04d.pdf")], { timeout: 25000 });
    const pagePdfs = fs.readdirSync(tmpDir)
      .filter((f) => /^page-\d+\.pdf$/i.test(f))
      .sort((a, b) => parseInt(a.match(/(\d+)/)[1], 10) - parseInt(b.match(/(\d+)/)[1], 10));

    const { archivosSeparados } = construirPaqueteSeparado(tmpDir, pagePdfs, clasificacion, folClean);
    res.json({ exito: true, archivosSeparados });
  } catch (err) {
    console.error("[ia] POST /reseparar-paginas:", err);
    res.status(500).json({ exito: false, mensaje: "Error interno del servidor." });
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
  }
});

module.exports = router;
