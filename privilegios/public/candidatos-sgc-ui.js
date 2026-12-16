(function () {
  let candidatosLista = [];
  let medicosExistentes = [];
  let idxActual = 0;

  function obtenerToken() {
    return localStorage.getItem("token") || sessionStorage.getItem("token") || "";
  }

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function obtenerAreaRegistro(reg) {
    if (!reg) return "Sin área";
    return reg.area_priv || reg.area || reg.estatus || "Sin área";
  }

  window.abrirModalMigrarCandidatos = async function () {
    const modal = document.getElementById("modalMigrarCandidatosSgc");
    const box = document.getElementById("sgcBandejaContenido");
    if (!modal || !box) return;
    modal.style.display = "flex";
    box.innerHTML = "Consultando candidatos SGC-RRHH...";

    const headers = { "Content-Type": "application/json" };
    const tk = obtenerToken();
    if (tk) headers["Authorization"] = "Bearer " + tk;

    try {
      const r = await fetch("/api/migracion-sgc/candidatos", { headers: headers });
      const d = await r.json();
      if (!d.ok) {
        box.innerHTML = '<div style="color:#b91c1c;">Error: ' + esc(d.error || "No autorizado") + "</div>";
        return;
      }
      medicosExistentes = d.medicos_existentes || [];
      candidatosLista = (d.candidatos || []).filter(function (c) {
        return c.decision === "PENDIENTE" || c.decision === "YA_REGISTRADO";
      });
      idxActual = 0;
      renderActual();
    } catch (e) {
      box.innerHTML = '<div style="color:#b91c1c;">Error de red: ' + esc(e.message) + "</div>";
    }
  };

  window.cerrarModalMigrarCandidatos = function () {
    const modal = document.getElementById("modalMigrarCandidatosSgc");
    if (modal) modal.style.display = "none";
  };

  function renderActual() {
    const box = document.getElementById("sgcBandejaContenido");
    if (!box) return;
    if (!candidatosLista.length) {
      box.innerHTML = "<p>No hay candidatos pendientes por revisar.</p>";
      return;
    }
    if (idxActual >= candidatosLista.length) idxActual = 0;
    const c = candidatosLista[idxActual];
    const ex = c.registro_existente;
    const sugeridos = c.posibles_coincidencias || [];

    const estadoHtml = c.ya_registrado && ex
      ? '<div style="background:#fef3c7;border:1px solid #f59e0b;color:#92400e;border-radius:8px;padding:8px 10px;margin-bottom:10px;">' +
        "Posible registro en <b>" + esc(ex.origen) + "</b> · Folio <b>" + esc(ex.folio) + "</b>" +
        "</div>"
      : '<div style="background:#ecfdf5;border:1px solid #10b981;color:#065f46;border-radius:8px;padding:8px 10px;margin-bottom:10px;">' +
        "Sin coincidencia previa en Privilegios." +
        "</div>";

    const sugeridosHtml = sugeridos.length
      ? '<div style="margin-bottom:12px;border:1px solid #cbd5e1;border-radius:8px;padding:10px;background:#fff;">' +
        '<div style="font-weight:700;color:#0f4c81;margin-bottom:6px;">Posibles médicos coincidentes:</div>' +
        sugeridos
          .map(function (s, i) {
            return (
              '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 8px;border-top:' +
              (i === 0 ? "none" : "1px solid #e2e8f0") +
              ';">' +
              "<div>" +
              "<b>" + esc(s.nombre_completo || "") + "</b> " +
              '<span style="color:#475569;">(Folio ' + esc(s.folio) +
              " · Matrícula: " + esc(s.id_empl || "N/D") +
              " · Área: " + esc(obtenerAreaRegistro(s)) +
              " · " + esc(s.score) + "% " + esc(s.motivo) + ")</span>" +
              "</div>" +
              '<button type="button" class="btn-conectar-sugerido" data-folio="' + esc(s.folio) + '" ' +
              'style="padding:4px 10px;border:none;border-radius:6px;background:#0284c7;color:#fff;font-weight:600;cursor:pointer;white-space:nowrap;">Conectar</button>' +
              "</div>"
            );
          })
          .join("") +
        "</div>"
      : "";

    const folioDefault = ex && ex.origen === "medicos" ? String(ex.folio) : "";
    const opts = medicosExistentes
      .map(function (m) {
        const selected = folioDefault && String(m.folio) === folioDefault ? " selected" : "";
        return (
          '<option value="' + esc(m.folio) + '"' + selected + ">" +
          esc(m.folio) + " — " + esc(m.nombre_completo || "") +
          "</option>"
        );
      })
      .join("");

    box.innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">' +
      "<b>Candidato " + (idxActual + 1) + " de " + candidatosLista.length + "</b>" +
      '<div style="display:flex;gap:6px;">' +
      '<button type="button" id="btnSgcPrev">← Anterior</button>' +
      '<button type="button" id="btnSgcNext">Siguiente →</button>' +
      "</div></div>" +
      estadoHtml +
      '<div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px;margin-bottom:12px;">' +
      "<div><b>Nombre:</b> " + esc(c.nombre_completo || "") + "</div>" +
      "<div><b>Matrícula SGC:</b> " + esc(c.id_empleado || "") + " · <b>Persona ID:</b> " + esc(c.persona_id ?? "N/D") + "</div>" +
      "<div><b>DP:</b> " + esc(c.codigo_dp || "") + " — " + esc(c.titulo_puesto || "") + "</div>" +
      "<div><b>Área SGC:</b> " + esc(c.codigo_area || "") + " — " + esc(c.titulo_area || "") + " · <b>Turno:</b> " + esc(c.turno || "N/D") + "</div>" +
      "</div>" +
      sugeridosHtml +
      '<div style="margin-bottom:12px;">' +
      '<label style="display:block;font-weight:600;margin-bottom:4px;">Vincular a otro médico del padrón:</label>' +
      '<select id="sgcSelectVincular" style="width:100%;padding:8px;border:1px solid #cbd5e1;border-radius:6px;">' +
      '<option value="">— Seleccionar médico —</option>' +
      opts +
      "</select></div>" +
      '<div style="display:flex;gap:8px;flex-wrap:wrap;">' +
      '<button type="button" id="btnSgcAprobar" style="padding:8px 14px;border:none;border-radius:6px;background:#15803d;color:#fff;font-weight:700;cursor:pointer;">Aprobar nuevo</button>' +
      '<button type="button" id="btnSgcVincular" style="padding:8px 14px;border:none;border-radius:6px;background:#0369a1;color:#fff;font-weight:700;cursor:pointer;">Vincular a existente</button>' +
      '<button type="button" id="btnSgcDescartar" style="padding:8px 14px;border:none;border-radius:6px;background:#b91c1c;color:#fff;font-weight:700;cursor:pointer;">Descartar</button>' +
      "</div>";

    document.getElementById("btnSgcPrev").onclick = function () { idxActual = Math.max(0, idxActual - 1); renderActual(); };
    document.getElementById("btnSgcNext").onclick = function () { idxActual = Math.min(candidatosLista.length - 1, idxActual + 1); renderActual(); };
    document.getElementById("btnSgcAprobar").onclick = function () { resolver(c, "APROBAR_NUEVO"); };
    document.getElementById("btnSgcVincular").onclick = function () { resolver(c, "VINCULAR"); };
    document.getElementById("btnSgcDescartar").onclick = function () { resolver(c, "DESCARTAR"); };

    document.querySelectorAll(".btn-conectar-sugerido").forEach(function (btn) {
      btn.onclick = function () {
        const folioTarget = btn.getAttribute("data-folio");
        const sel = document.getElementById("sgcSelectVincular");
        if (sel && folioTarget) sel.value = folioTarget;
        resolver(c, "VINCULAR", folioTarget);
      };
    });
  }

  function confirmarAccion(candidato, accion, folioExistente) {
    const nombre = candidato.nombre_completo || "";
    const idEmp = String(candidato.id_empleado || "").trim();
    const areaSgc = (candidato.codigo_area ? candidato.codigo_area + " — " : "") + (candidato.titulo_area || "Sin área");

    if (accion === "VINCULAR") {
      const medicoObj = medicosExistentes.find(function (m) {
        return String(m.folio) === String(folioExistente);
      });
      const matActual = medicoObj ? String(medicoObj.id_empl || "").trim() : "";
      const areaDestino = obtenerAreaRegistro(medicoObj);
      const detalleMat = matActual && matActual !== idEmp
        ? `Matrícula cambiará de ${matActual} a ${idEmp}.`
        : `Matrícula SGC: ${idEmp} (actual en registro: ${matActual || "ninguna"}).`;

      return window.confirm(
        `Confirmar vinculación\n\n` +
        `Candidato: ${nombre} (${idEmp})\n` +
        `Folio destino: ${folioExistente} — ${medicoObj ? (medicoObj.nombre_completo || "") : ""}\n` +
        `Área SGC: ${areaSgc} | Área en registro: ${areaDestino}\n` +
        `${detalleMat}\n\n` +
        `¿Deseas guardar este cambio?`
      );
    }

    if (accion === "APROBAR_NUEVO") {
      return window.confirm(
        `Confirmar alta nueva\n\n` +
        `Candidato: ${nombre} (${idEmp})\n` +
        `Área SGC: ${areaSgc}\n\n` +
        `¿Crear nuevo registro en médicos?`
      );
    }

    return window.confirm(
      `Confirmar descarte\n\n` +
      `Candidato: ${nombre} (${idEmp})\n\n` +
      `¿Marcar como descartado?`
    );
  }

  async function resolver(candidato, accion, folioForzado) {
    const idEmpleado = candidato.id_empleado;
    const sel = document.getElementById("sgcSelectVincular");
    const folioExistente = accion === "VINCULAR" ? (folioForzado || (sel ? sel.value : "")) : "";
    if (accion === "VINCULAR" && !folioExistente) {
      alert("Selecciona un médico existente antes de vincular.");
      return;
    }

    if (!confirmarAccion(candidato, accion, folioExistente)) {
      return;
    }

    const headers = { "Content-Type": "application/json" };
    const tk = obtenerToken();
    if (tk) headers["Authorization"] = "Bearer " + tk;

    try {
      const r = await fetch("/api/migracion-sgc/resolver", {
        method: "POST",
        headers: headers,
        body: JSON.stringify({
          id_empleado: idEmpleado,
          accion: accion,
          folio_existente: folioExistente,
        }),
      });
      const d = await r.json();
      if (!d.ok) {
        alert(d.error || "Error al resolver candidato");
        return;
      }
      candidatosLista = candidatosLista.filter(function (x) {
        return x.id_empleado !== idEmpleado;
      });
      renderActual();
    } catch (e) {
      alert("Error de red: " + e.message);
    }
  }
})();
