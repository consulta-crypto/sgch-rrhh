const path = require("path");
const express = require("express");
const { Pool } = require("pg");
require("dotenv").config({ path: path.join(__dirname, "..", ".env") });
const { pool, requireEnv, obtenerFechaHoraLocal } = require("../db");

const router = express.Router();

// Sin contraseña por defecto: falla al arrancar si SGC_USR_PRIV_RO_PASS no está definida.
const passwordRo = requireEnv("SGC_USR_PRIV_RO_PASS").replace(/^["']|["']$/g, "");

const poolSgcRo = new Pool({
  host: requireEnv("SGC_DB_HOST", "DB_HOST"),
  port: Number(requireEnv("SGC_DB_PORT", "DB_PORT")),
  database: String(process.env.SGC_DB_NAME || "hu_rrhh_sgc").trim(),
  user: String(process.env.SGC_USR_PRIV_RO || "usr_privilegios_ro").trim(),
  password: String(passwordRo),
  max: 4,
});

function normEmp(val) {
  return String(val || "").trim().toUpperCase().replace(/^0+/, "") || String(val || "").trim().toUpperCase();
}

function normalizarTexto(txt) {
  return String(txt || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toUpperCase()
    .replace(/[^A-Z0-9\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function tokensNombre(txt) {
  const stop = new Set(["DE", "DEL", "LA", "LAS", "LOS", "Y", "DR", "DRA", "MED", "ESPECIALISTA"]);
  return normalizarTexto(txt)
    .split(" ")
    .filter((t) => t.length >= 2 && !stop.has(t));
}

function calcularSimilitudNombre(nombreA, nombreB) {
  const nA = normalizarTexto(nombreA);
  const nB = normalizarTexto(nombreB);
  if (!nA || !nB) return 0;
  if (nA === nB) return 100;

  const tokA = tokensNombre(nA);
  const tokB = tokensNombre(nB);
  if (!tokA.length || !tokB.length) return 0;

  const setB = new Set(tokB);
  let comunes = 0;
  for (const t of tokA) {
    if (setB.has(t)) comunes++;
  }

  const apA = tokA.slice(0, 2);
  let apellidosCoincidentes = 0;
  for (const ap of apA) {
    if (setB.has(ap)) apellidosCoincidentes++;
  }

  const unionSize = new Set([...tokA, ...tokB]).size;
  const jaccard = unionSize > 0 ? comunes / unionSize : 0;
  const coberturaA = comunes / tokA.length;

  let score = Math.round(jaccard * 55 + coberturaA * 35 + apellidosCoincidentes * 10);
  if (nA.includes(nB) || nB.includes(nA)) {
    score = Math.max(score, 85);
  }
  return Math.min(99, score);
}

// La tabla public.importacion_candidatos_sgc (y su índice) se crean en
// init-db/privilegios-schema.sql; la app solo necesita permisos DML sobre ella.

// Honoríficos/títulos que la vista SGC antepone al nombre (ej. "DR. ALEJANDRO MORALES GARZA").
const HONORIFICOS = new Set([
  "DR", "DRA", "DRES", "MC", "MED", "ESP", "LIC", "ING", "MTRO", "MTRA", "PROF", "QFB", "ENF", "PSIC", "CD", "CP",
]);
// Partículas que forman parte de un apellido compuesto ("DE LA CRUZ", "DEL VALLE", "VAN DER ...").
const PARTICULAS = new Set(["DE", "DEL", "LA", "LAS", "LOS", "Y", "SAN", "SANTA", "VAN", "VON", "DER", "DA", "DI", "MC", "MAC"]);

const claveToken = (t) => t.toUpperCase().replace(/[.,]/g, "");

// v_candidatos_dpm_privilegios.nombre_completo viene como "[HONORÍFICO] NOMBRE(S) APELLIDO_PATERNO APELLIDO_MATERNO"
// (así lo construye la vista: nombre + apellido_paterno + apellido_materno). Se separa de derecha a izquierda:
// los dos últimos grupos son apellidos (un grupo = token + partículas que lo preceden); el resto, nombres.
function separarNombre(nombreCompleto = "") {
  let tokens = String(nombreCompleto || "").trim().split(/\s+/).filter(Boolean);
  while (tokens.length > 1 && HONORIFICOS.has(claveToken(tokens[0]))) tokens.shift();
  if (tokens.length === 0) return { a_paterno: "", a_materno: "", nombres: "" };

  const grupos = [];
  let pendiente = [];
  for (const t of tokens) {
    pendiente.push(t);
    if (!PARTICULAS.has(claveToken(t))) {
      grupos.push(pendiente.join(" "));
      pendiente = [];
    }
  }
  if (pendiente.length) grupos.push(pendiente.join(" ")); // termina en partícula: se conserva

  if (grupos.length === 1) return { a_paterno: grupos[0], a_materno: "", nombres: "" };
  if (grupos.length === 2) return { a_paterno: grupos[1], a_materno: "", nombres: grupos[0] };
  return {
    a_paterno: grupos[grupos.length - 2],
    a_materno: grupos[grupos.length - 1],
    nombres: grupos.slice(0, -2).join(" "),
  };
}

router.get("/candidatos", async (req, res) => {
  try {
    const vistaRes = await poolSgcRo.query(`
      SELECT
        persona_id,
        id_empleado,
        nombre_completo,
        codigo_dp,
        titulo_puesto,
        codigo_area,
        titulo_area,
        turno,
        fecha_ingreso
      FROM rrhh_maestro.v_candidatos_dpm_privilegios
      ORDER BY nombre_completo ASC, id_empleado ASC
    `);

    const estadoRes = await pool.query(`
      SELECT id_empleado, decision, folio_vinculado, resuelto_por, resuelto_en
      FROM public.importacion_candidatos_sgc
    `);
    const mapDecisiones = new Map(estadoRes.rows.map((r) => [String(r.id_empleado).trim(), r]));

    const medicosRes = await pool.query(`
      SELECT
        folio,
        id_empl,
        TRIM(CONCAT_WS(' ', a_paterno, a_materno, nombre)) AS nombre_completo,
        area_priv,
        estatus_medico
      FROM public.medicos
      ORDER BY folio DESC
      LIMIT 1000
    `);

    const candPrivRes = await pool.query(`
      SELECT
        folio_candidato AS folio,
        id_empl,
        TRIM(CONCAT_WS(' ', a_paterno, a_materno, nombres)) AS nombre_completo,
        estatus
      FROM public.candidatos
      ORDER BY folio_candidato DESC
      LIMIT 1000
    `);

    const baseComparacion = [
      ...medicosRes.rows.map((m) => ({
        origen: "medicos",
        folio: m.folio,
        id_empl: m.id_empl || "",
        nombre_completo: m.nombre_completo || "",
        area_priv: m.area_priv || "",
        estatus: m.estatus_medico || "",
      })),
      ...candPrivRes.rows.map((c) => ({
        origen: "candidatos",
        folio: c.folio,
        id_empl: c.id_empl || "",
        nombre_completo: c.nombre_completo || "",
        area_priv: "",
        estatus: c.estatus || "",
      })),
    ];

    const matchPorEmpleado = new Map();
    for (const item of baseComparacion) {
      if (!item.id_empl || !String(item.id_empl).trim()) continue;
      const kExact = String(item.id_empl).trim().toUpperCase();
      const kNorm = normEmp(item.id_empl);
      if (!matchPorEmpleado.has(kExact)) matchPorEmpleado.set(kExact, item);
      if (!matchPorEmpleado.has(kNorm)) matchPorEmpleado.set(kNorm, item);
    }

    const candidatos = vistaRes.rows.map((c) => {
      const idTrim = String(c.id_empleado || "").trim();
      const dec = mapDecisiones.get(idTrim);
      const existenteMatricula =
        matchPorEmpleado.get(idTrim.toUpperCase()) ||
        matchPorEmpleado.get(normEmp(idTrim)) ||
        null;

      const posibles = baseComparacion
        .map((reg) => {
          const sameEmp =
            Boolean(idTrim) &&
            Boolean(reg.id_empl) &&
            (String(reg.id_empl).trim().toUpperCase() === idTrim.toUpperCase() ||
              normEmp(reg.id_empl) === normEmp(idTrim));
          const simNombre = calcularSimilitudNombre(c.nombre_completo, reg.nombre_completo);
          const score = sameEmp ? 100 : simNombre;
          const motivo =
            sameEmp && simNombre >= 60
              ? "Matrícula y nombre/apellidos"
              : sameEmp
                ? "Número de empleado"
                : "Nombre y apellidos";
          return {
            ...reg,
            score,
            motivo,
          };
        })
        .filter((r) => r.score >= 55)
        .sort((a, b) => b.score - a.score)
        .slice(0, 6);

      const existente = existenteMatricula || (posibles.length && posibles[0].score >= 85 ? posibles[0] : null);

      return {
        ...c,
        ya_registrado: Boolean(existente),
        registro_existente: existente,
        posibles_coincidencias: posibles,
        decision: dec ? dec.decision : existente ? "YA_REGISTRADO" : "PENDIENTE",
        folio_vinculado: dec ? dec.folio_vinculado : existente ? existente.folio : null,
        resuelto_por: dec ? dec.resuelto_por : null,
        resuelto_en: dec ? dec.resuelto_en : null,
      };
    });

    res.json({
      ok: true,
      rol_lectura_sgc: "usr_privilegios_ro",
      candidatos,
      medicos_existentes: medicosRes.rows.slice(0, 300),
    });
  } catch (err) {
    console.error("Error GET /api/migracion-sgc/candidatos:", err);
    res.status(500).json({ ok: false, error: "Error interno del servidor." });
  }
});

// Auditoría ESTRICTA: a diferencia de db.registrarCambioExpediente (que traga los errores),
// estas funciones propagan cualquier fallo para que el resolver haga ROLLBACK y responda 500.
// `cambios` solo admite folios reales de public.medicos (FK fk_medico_cambios); los eventos
// sin folio real (DESCARTAR, MARCAR_EXISTENTE) van únicamente a bitacora_auditoria.
async function auditarBitacora(db, tipoEvento, usuario, detalle) {
  await db.query(
    "INSERT INTO bitacora_auditoria (fecha_hora, tipo_evento, usuario, detalle) VALUES (NOW(), $1, $2, $3)",
    [String(tipoEvento), String(usuario || "SISTEMA"), String(detalle || "")]
  );
}

async function auditarCambioExpediente(db, folio, tipoCambio, descCambio, responsable) {
  await db.query(
    "INSERT INTO cambios (fecha, folio, tipo_cambio, desc_cambio, responsable) VALUES ($1, $2, $3, $4, $5)",
    [
      obtenerFechaHoraLocal(),
      String(folio).trim().toUpperCase(),
      String(tipoCambio).toUpperCase(),
      String(descCambio).toUpperCase(),
      String(responsable || "SISTEMA"),
    ]
  );
}

router.post("/resolver", async (req, res) => {
  const { id_empleado, accion, folio_existente, usuario } = req.body || {};
  const idEmp = String(id_empleado || "").trim();
  const act = String(accion || "").trim().toUpperCase();
  const resp = String(usuario || req.usuario?.correo || req.usuario?.nombre || "SUPER_ADMIN").trim();

  if (!idEmp || !["APROBAR_NUEVO", "VINCULAR", "DESCARTAR", "MARCAR_EXISTENTE"].includes(act)) {
    return res.status(400).json({ ok: false, error: "Parámetros inválidos para resolver candidato" });
  }

  let client = null;
  try {
    const candRes = await poolSgcRo.query(
      `SELECT persona_id, id_empleado, nombre_completo, codigo_dp, titulo_puesto, codigo_area, titulo_area, turno, fecha_ingreso
       FROM rrhh_maestro.v_candidatos_dpm_privilegios
       WHERE id_empleado = $1::text
       LIMIT 1`,
      [idEmp]
    );
    if (candRes.rowCount === 0) {
      return res.status(404).json({ ok: false, error: "Candidato no encontrado en v_candidatos_dpm_privilegios" });
    }
    const c = candRes.rows[0];
    const { a_paterno, a_materno, nombres } = separarNombre(c.nombre_completo);

    let folioResultado = null;

    client = await pool.connect();
    await client.query("BEGIN");

    if (act === "APROBAR_NUEVO") {
      folioResultado = `SGC-${idEmp}-${Date.now().toString().slice(-5)}`;
      await client.query(
        `INSERT INTO public.medicos (
          folio, id_empl, a_paterno, a_materno, nombre,
          area_priv, estatus_medico, estatus_proceso, observaciones
        ) VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::text, 'ACTIVO', 'CANDIDATO_SGC', $7::text)
        ON CONFLICT (folio) DO NOTHING`,
        [
          folioResultado,
          idEmp,
          a_paterno,
          a_materno,
          nombres || c.nombre_completo || "",
          c.titulo_area || c.codigo_area || "",
          `Importado desde rrhh_maestro.v_candidatos_dpm_privilegios (DP: ${c.codigo_dp || "N/D"} - ${c.titulo_puesto || ""})`,
        ]
      );
      const detAlta = `Aprobado nuevo desde SGC (${idEmp})`;
      await auditarCambioExpediente(client, folioResultado, "ALTA_SGC", detAlta, resp);
      await auditarBitacora(client, "ALTA_SGC", resp, `${folioResultado}: ${detAlta}`);
    } else if (act === "VINCULAR") {
      folioResultado = String(folio_existente || "").trim();
      if (!folioResultado) {
        await client.query("ROLLBACK");
        return res.status(400).json({ ok: false, error: "Selecciona un médico/folio existente para vincular" });
      }
      const prevRes = await client.query(
        `SELECT id_empl FROM public.medicos WHERE folio = $1::text LIMIT 1`,
        [folioResultado]
      );
      const matriculaAnterior = prevRes.rowCount > 0 ? String(prevRes.rows[0].id_empl || "").trim() : "";
      const notaVinculo = matriculaAnterior && matriculaAnterior !== idEmp
        ? `ID empleado sustituido de ${matriculaAnterior} a ${idEmp} desde SGC (persona_id ${c.persona_id || "N/D"})`
        : `ID empleado asignado/vinculado ${idEmp} desde SGC (persona_id ${c.persona_id || "N/D"})`;

      await client.query(
        `UPDATE public.medicos
         SET id_empl = $1::text,
             observaciones = CASE
               WHEN COALESCE(TRIM(observaciones), '') = '' THEN $2::text
               ELSE observaciones || ' | ' || $2::text
             END
         WHERE folio = $3::text`,
        [idEmp, notaVinculo, folioResultado]
      );
      await auditarCambioExpediente(client, folioResultado, "VINCULO_SGC", notaVinculo, resp);
      await auditarBitacora(client, "VINCULO_SGC", resp, `${folioResultado}: ${notaVinculo}`);
    } else if (act === "DESCARTAR") {
      await auditarBitacora(client, "DESCARTE_SGC", resp, `Candidato ${idEmp} (${c.nombre_completo}) descartado`);
    } else if (act === "MARCAR_EXISTENTE") {
      await auditarBitacora(client, "MARCAR_EXISTENTE_SGC", resp, `Candidato ${idEmp} (${c.nombre_completo}) marcado como existente`);
    }

    await client.query(
      `INSERT INTO public.importacion_candidatos_sgc (
        id_empleado, persona_id, nombre_completo, codigo_dp, titulo_puesto,
        codigo_area, titulo_area, turno, fecha_ingreso,
        decision, folio_vinculado, resuelto_por, resuelto_en
      ) VALUES ($1::text, $2::bigint, $3::text, $4::text, $5::text, $6::text, $7::text, $8::text, $9::text, $10::text, $11::text, $12::text, NOW())
      ON CONFLICT (id_empleado) DO UPDATE SET
        decision = EXCLUDED.decision,
        folio_vinculado = EXCLUDED.folio_vinculado,
        resuelto_por = EXCLUDED.resuelto_por,
        resuelto_en = NOW()`,
      [
        c.id_empleado,
        c.persona_id ? Number(c.persona_id) : null,
        c.nombre_completo || "",
        c.codigo_dp || "",
        c.titulo_puesto || "",
        c.codigo_area || "",
        c.titulo_area || "",
        c.turno || "",
        c.fecha_ingreso ? String(c.fecha_ingreso).slice(0, 10) : "",
        act,
        folioResultado || "",
        resp,
      ]
    );

    await client.query("COMMIT");
    res.json({ ok: true, id_empleado: idEmp, decision: act, folio: folioResultado });
  } catch (err) {
    if (client) await client.query("ROLLBACK").catch(() => {});
    console.error("Error POST /api/migracion-sgc/resolver:", err);
    res.status(500).json({ ok: false, error: "Error interno del servidor." });
  } finally {
    if (client) client.release();
  }
});

module.exports = router;
