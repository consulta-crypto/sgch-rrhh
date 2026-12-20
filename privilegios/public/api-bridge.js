function __normalizarFechasISOObj(val) {
  if (Array.isArray(val)) return val.map(__normalizarFechasISOObj);
  if (val && typeof val === "object") {
    for (const k of Object.keys(val)) {
      if (typeof val[k] === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(val[k])) {
        val[k] = val[k].slice(0, 10);
      } else if (val[k] && typeof val[k] === "object") {
        val[k] = __normalizarFechasISOObj(val[k]);
      }
    }
  }
  return val;
}
(function () {
  function limpiarAlmacenLocalSesion() {
    sessionStorage.removeItem("SESION_PRIVILEGIOS");
    try {
      for (let i = localStorage.length - 1; i >= 0; i--) {
        const k = localStorage.key(i);
        if (k && /sesion|usuario|privilegios|auth|pin/i.test(k)) {
          localStorage.removeItem(k);
        }
      }
    } catch (e) {}
  }

  function getOperador() {
    if (window.USUARIO_ACTUAL && window.USUARIO_ACTUAL.correo) return window.USUARIO_ACTUAL.correo;
    try {
      const s = JSON.parse(sessionStorage.getItem("SESION_PRIVILEGIOS") || "{}");
      if (s.correo) return s.correo;
    } catch (e) {}
    return "";
  }

  function getTokenSesion() {
    try {
      const s = JSON.parse(sessionStorage.getItem("SESION_PRIVILEGIOS") || "{}");
      if (s.token) return s.token;
    } catch (e) {}
    return "";
  }

  function tieneSesionLocal() {
    return Boolean(getOperador() || getTokenSesion());
  }

  // Adjuntar automáticamente cookie y Authorization Bearer a cualquier fetch("/api/...")
  const _origFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    const urlStr = typeof input === "string" ? input : (input && input.url) || "";
    if (urlStr.includes("/api/")) {
      const opts = Object.assign({}, init);
      if (!opts.credentials) opts.credentials = "include";
      const tok = getTokenSesion();
      const hdrs = new Headers(opts.headers || (input instanceof Request ? input.headers : undefined));
      if (tok && !hdrs.has("Authorization")) hdrs.set("Authorization", "Bearer " + tok);
      const op = getOperador();
      if (op && !hdrs.has("x-usuario-operador")) hdrs.set("x-usuario-operador", op);
      opts.headers = hdrs;
      return _origFetch(input, opts);
    }
    return _origFetch(input, init);
  };

  async function apiFetch(url, options = {}) {
    const tok = getTokenSesion();
    const headers = Object.assign(
      {
        "Content-Type": "application/json",
        "x-usuario-operador": getOperador(),
      },
      tok ? { Authorization: "Bearer " + tok } : {},
      options.headers || {}
    );

    const resp = await fetch(url, Object.assign({ credentials: "include" }, options, { headers }));

    if (!resp.ok) {
      const txt = await resp.text();
      // Validación del servidor (400), cuerpo demasiado grande (413) o límite de peticiones (429): se
      // devuelve el JSON { exito:false, mensaje } para que la pantalla muestre el mensaje en español, igual
      // que cuando estas rutas respondían 200 con exito:false.
      if (resp.status === 400 || resp.status === 413 || resp.status === 429) {
        try {
          const cuerpo = JSON.parse(txt);
          if (cuerpo && typeof cuerpo.mensaje === "string") return cuerpo;
        } catch (e) { /* cuerpo no JSON: se lanza el error genérico de abajo */ }
      }
      if (resp.status === 401 || resp.status === 403) {
        const esDuplicado = txt.includes("DUPLICATED_SESSION");
        const esBloqueoTemp = txt.includes("CUENTA_BLOQUEADA_TEMPORALMENTE");
        const esExtSuspendido = txt.includes("ACCESO_EXTERNO_SUSPENDIDO");
        const esSesionInvalida =
          resp.status === 401 ||
          esDuplicado ||
          esBloqueoTemp ||
          esExtSuspendido ||
          /Sesión expirada|token inválido|Sesión no iniciada/i.test(txt);

        if (esSesionInvalida && (esDuplicado || esBloqueoTemp || esExtSuspendido || (tieneSesionLocal() && !window._alertSesionMostrado))) {
          window._alertSesionMostrado = true;
          limpiarAlmacenLocalSesion();
          alert(
            esDuplicado
              ? "Tu sesión fue cerrada porque ingresaste desde otro dispositivo."
              : esBloqueoTemp
              ? "Tu cuenta fue bloqueada temporalmente por el administrador."
              : esExtSuspendido
              ? "El acceso externo al sistema ha sido suspendido temporalmente por actualización."
              : "Sesión expirada o no iniciada."
          );
          window.location.reload();
        }
      }
      throw new Error(`HTTP ${resp.status}: ${txt}`);
    }
    return resp.json();
  }

  const ENDPOINTS = {
    consultarEstadoSistema: () => apiFetch("/api/auth/estado-sistema"),
    obtenerSesionUsuario: async () => {
      try {
        const s = JSON.parse(sessionStorage.getItem("SESION_PRIVILEGIOS"));
        if (s && s.autenticado) return s;
      } catch (e) {}

      try {
        const res = await apiFetch("/api/auth/sesion");
        if (res.autenticado) {
          sessionStorage.setItem("SESION_PRIVILEGIOS", JSON.stringify({
            autenticado: true, token: res.token || "", correo: res.correo, nombre: res.nombre, rol: res.rol, accesoArea: res.accesoArea, modulosPermitidos: res.modulosPermitidos, soloLectura: res.soloLectura
          }));
        }
        return res;
      } catch (err) {
        return { autenticado: false };
      }
    },
    validarAccesoBackend: async (correo, pin) => {
      // Los fallos de login responden 4xx/503 con JSON ({ autenticado:false, mensaje }); se leen aquí
      // directamente para mostrar el mensaje en vez de tratarlos como sesión caducada.
      const respLogin = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ correo, pin }),
      });
      let res = await respLogin.json().catch(() => ({ autenticado: false, mensaje: "Error del servidor (HTTP " + respLogin.status + ")." }));
      if (res.requiere2FA && typeof window.solicitarCodigo2FA === "function") {
        res = await window.solicitarCodigo2FA(res.correo, res.mensaje);
      }
      if (res.autenticado) {
        window._alertSesionMostrado = false;
        sessionStorage.removeItem("RELOAD_LIMPIO");
        sessionStorage.setItem(
          "SESION_PRIVILEGIOS",
          JSON.stringify({ autenticado: true, token: res.token || "", correo: res.correo, nombre: res.nombre, rol: res.rol, accesoArea: res.accesoArea, modulosPermitidos: res.modulosPermitidos, soloLectura: res.soloLectura })
        );
        setTimeout(() => {
          const puedeVerComite = res.rol === "SUPER_ADMIN" || (Array.isArray(res.modulosPermitidos) && res.modulosPermitidos.includes("comite"));
        if (puedeVerComite && typeof window.cargarDropdownSesionesComite === "function") {
            window.cargarDropdownSesionesComite();
          }
        }, 300);
      }
      return res;
    },
    cerrarSesionBackend: async () => {
      limpiarAlmacenLocalSesion();
      return apiFetch("/api/auth/logout", { method: "POST" });
    },
    registrarBloqueoSeguridadBackend: (correo, intentos) =>
      apiFetch("/api/auth/bloqueo", { method: "POST", body: JSON.stringify({ correo, intentos }) }),
    getDirectorioMedicosV2: (correo, pin) =>
      apiFetch("/api/medicos/directorio", { method: "POST", body: JSON.stringify({ correo, pin }) }),
    obtenerPrivilegiosAsignadosBackend: (folio) =>
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/privilegios`),
    obtenerDetallePrivilegiosMedico: (folio) =>
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/privilegios`),
    obtenerCatalogoPrivilegiosCompletoBackend: () =>
      apiFetch("/api/medicos/catalogo/completo"),
    agregarComentarioExpedienteBackend: (folio, comentario, usuarioOperador) =>
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/comentarios`, {
        method: "POST",
        body: JSON.stringify({ comentario, usuarioOperador }),
      }),
    actualizarUbicacionExpedienteBackend: (folio, ubicacion, notas, usuarioOperador) =>
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/ubicacion`, {
        method: "POST",
        body: JSON.stringify({ ubicacion, notas, usuarioOperador }),
      }),
    renovarCertificadoExpressBackend: (datos, archivoB64, usuarioOperador) =>
      apiFetch(`/api/medicos/${encodeURIComponent(datos.folio)}/renovar-certificado`, {
        method: "POST",
        body: JSON.stringify({ ...datos, archivoB64, usuarioOperador }),
      }),
    enviarRecordatorioCertificadoBackend: (folio, correo, nombre, usuarioOperador) =>
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/recordatorio-certificado`, {
        method: "POST",
        body: JSON.stringify({ correo, nombre, usuarioOperador }),
      }),
    obtenerDetalleAuditoriaBackend: (folio, usuario) =>
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/auditoria?usuario=${encodeURIComponent(usuario || getOperador())}`),
    actualizarExpedienteExistenteBackend: (datos, archivosB64, usuarioOperador) =>
      apiFetch("/api/medicos/auditoria/guardar", {
        method: "POST",
        body: JSON.stringify({ datos, archivosB64, usuarioOperador }),
      }),
    obtenerListaAuditoriaBackend: (usuario) =>
      apiFetch(`/api/medicos/inventario/auditoria?usuario=${encodeURIComponent(usuario || getOperador())}`),
    obtenerArchivosExpedienteBackend: (folio) => apiFetch(`/api/medicos/expediente-archivos/${encodeURIComponent(folio)}`),
    guardarDocumentoAuditoriaBackend: (payload) =>
      apiFetch("/api/medicos/auditoria/guardar-documento", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    obtenerArchivosExpedienteBackend: (folio) =>
      apiFetch(`/api/medicos/expediente-archivos/${encodeURIComponent(folio)}`),
    obtenerHistorialCambiosBackend: () => apiFetch("/api/medicos/historial/cambios"),
    generarInformePDFIndividual: async (medico, operador) => {
      const res = await apiFetch("/api/medicos/pdf/ficha-individual", {
        method: "POST",
        body: JSON.stringify({ medico, operador: operador || getOperador() }),
      });
      return res.url;
    },
    generarInformePDFListado: async (listado, filtro) => {
      const res = await apiFetch("/api/medicos/pdf/listado", {
        method: "POST",
        body: JSON.stringify({ listado, filtro }),
      });
      return res.url;
    },
    obtenerHistorialCorreosBackend: (folio) =>
      apiFetch(`/api/medicos/historial/correos${folio ? `?folio=${encodeURIComponent(folio)}` : ""}`),
    obtenerSesionesComiteDisponibles: () => apiFetch("/api/comite/sesiones"),
    crearNuevaSesionComiteBackend: (fecha) =>
      apiFetch("/api/comite/sesiones", {
        method: "POST",
        body: JSON.stringify({ fecha, usuarioOperador: getOperador() }),
      }),
    reprogramarSesionComiteBackend: (fechaOriginal, fechaNueva) =>
      apiFetch("/api/comite/reprogramar", {
        method: "POST",
        body: JSON.stringify({ fechaOriginal, fechaNueva, usuarioOperador: getOperador() }),
      }),
    cancelarSesionComiteBackend: (fechaSesion) =>
      apiFetch("/api/comite/cancelar", {
        method: "POST",
        body: JSON.stringify({ fechaSesion, usuarioOperador: getOperador() }),
      }),
    obtenerMedicosParaSesionComite: (fechaSesion) =>
      apiFetch(`/api/comite/agenda?fecha=${encodeURIComponent(fechaSesion)}`),
    programarMedicoParaComite: (folio, fechaSesion, usuarioEjecuta) =>
      apiFetch("/api/comite/programar", {
        method: "POST",
        body: JSON.stringify({ folio, fechaSesion, usuarioEjecuta }),
      }),
    quitarMedicoDeSesionBackend: (folio) =>
      apiFetch("/api/comite/quitar-medico", { method: "POST", body: JSON.stringify({ folio }) }),
    quitarMultiplesMedicosDeSesionBackend: (folios) =>
      apiFetch("/api/comite/quitar-multiples", { method: "POST", body: JSON.stringify({ folios }) }),
    alternarCasoEspecialBackend: (folio, notaEspecial, marcar) =>
      apiFetch("/api/comite/caso-especial", {
        method: "POST",
        body: JSON.stringify({ folio, notaEspecial, marcar }),
      }),
    obtenerProcedimientosParaDictamen: (folio) =>
      apiFetch(`/api/comite/procedimientos/${encodeURIComponent(folio)}`),
    guardarDictamenGranularComite: (payload) =>
      apiFetch("/api/comite/dictamen", { method: "POST", body: JSON.stringify(payload) }),
    descargarOrdenDeDiaPDF: async (fechaSesion) =>
      `/api/comite/orden-dia?fecha=${encodeURIComponent(fechaSesion)}`,
    verificarTokenMagicoBackend: (clave) =>
      apiFetch("/api/preregistro/verificar-token", { method: "POST", body: JSON.stringify({ clave }) }),
    cargarAreasParaInvitacionesBackend: () => apiFetch("/api/preregistro/areas-invitaciones"),
    generarYEnviarInvitacionBackend: (correo, dpmSeleccionados, privilegiosPaquete = []) =>
      apiFetch("/api/preregistro/invitaciones", {
        method: "POST",
        body: JSON.stringify({ correo, dpmSeleccionados, privilegiosPaquete }),
      }),
    obtenerCatalogosPreRegistroBackend: () => apiFetch("/api/preregistro/catalogos"),
    guardarPreRegistroBackend: (paqueteDatos) =>
      apiFetch("/api/preregistro/guardar", { method: "POST", body: JSON.stringify(paqueteDatos) }),
    obtenerCandidatosPendientesBackend: () => apiFetch("/api/preregistro/candidatos"),
    obtenerListaCandidatosPendientes: () => apiFetch("/api/preregistro/candidatos"),
    obtenerSiguienteFolioServidor: () => apiFetch("/api/preregistro/siguiente-folio"),
    registrarNuevoMedicoBD: (payload) =>
      apiFetch("/api/preregistro/ventanilla/alta-manual", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    promoverCandidatoARegistroOficial: (idSolicitud, folioManual, usuarioOperador) =>
      apiFetch("/api/preregistro/ventanilla/aprobar", {
        method: "POST",
        body: JSON.stringify({ idSolicitud, folioManual, usuarioOperador: usuarioOperador || getOperador() }),
      }),
    obtenerHistorialInvitacionesBackend: () => apiFetch("/api/preregistro/invitaciones/historial"),
    revocarInvitacionBackend: (id) =>
      apiFetch(`/api/preregistro/invitaciones/${encodeURIComponent(id)}`, { method: "DELETE" }),
    editarPreRegistroAdminBackend: (payload) =>
      apiFetch(`/api/preregistro/candidatos/${encodeURIComponent(payload.folio)}`, {
        method: "PUT",
        body: JSON.stringify(payload),
      }),
    cancelarPreRegistroBackend: (folio) =>
      apiFetch(`/api/preregistro/candidatos/${encodeURIComponent(folio)}`, { method: "DELETE" }),
    obtenerDatosImpresionFormato: (folio) =>
      apiFetch(`/api/preregistro/formato-impresion/${encodeURIComponent(folio)}`),
    crearEstructuraInicialBackend: (payload) =>
      apiFetch("/api/preregistro/expediente/paso1", { method: "POST", body: JSON.stringify(payload) }),
    actualizarAcademicaBackend: (data) =>
      apiFetch("/api/preregistro/expediente/paso2", { method: "PATCH", body: JSON.stringify(data) }),
    actualizarConsejosBackend: (data) =>
      apiFetch("/api/preregistro/expediente/paso3", { method: "PATCH", body: JSON.stringify(data) }),
    actualizarPolizaBackend: (data) =>
      apiFetch("/api/preregistro/expediente/paso4", { method: "PATCH", body: JSON.stringify(data) }),
    subirArchivoIndividualBackend: (folderId, archivoObj) =>
      apiFetch("/api/preregistro/expediente/subir-archivo", {
        method: "POST",
        body: JSON.stringify({ folderId, archivoObj }),
      }),
    registrarEntregaSolicitudCandidatoBackend: (folio, payload) =>
      apiFetch(`/api/preregistro/candidatos/${encodeURIComponent(folio)}/entrega-solicitud`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    finalizarExpedienteBackend: (data) =>
      apiFetch("/api/preregistro/expediente/finalizar", { method: "POST", body: JSON.stringify(data) }),
    autenticarMedicoPorToken: (folio, token) =>
      apiFetch("/api/portal/autenticar", { method: "POST", body: JSON.stringify({ folio, token }) }),
    procesarRefrendoYConsumirToken: (folio, correo, telefono, esSoloConfirmacion) =>
      apiFetch("/api/portal/refrendo", {
        method: "POST",
        body: JSON.stringify({ folio, correo, telefono, esSoloConfirmacion }),
      }),
    generarTokenParaMedicoServicio: (folio, usuarioCreador) =>
      apiFetch("/api/portal/generar-token", {
        method: "POST",
        body: JSON.stringify({ folio, usuarioCreador }),
      }),
    obtenerServiciosDirectorioJefaturas: () => apiFetch("/api/portal/servicios-jefaturas"),
    obtenerMedicosPorServicioConTokens: (codigo) =>
      apiFetch(`/api/portal/medicos-servicio/${encodeURIComponent(codigo)}`),
    generarTokensMasivosPorServicioBackend: (codigoTarget) =>
      apiFetch("/api/portal/tokens-masivos", {
        method: "POST",
        body: JSON.stringify({ codigoTarget, usuarioCreador: getOperador() }),
      }),
    enviarReporteMasivoAJefaturaBackend: (codigoDep, nombreServicio, correoJefeTarget, mensajePersonalizado) =>
      apiFetch("/api/portal/enviar-reporte-jefatura", {
        method: "POST",
        body: JSON.stringify({ codigoDep, nombreServicio, correoJefeTarget, mensajePersonalizado }),
      }),
    adminObtenerUsuarios: () => apiFetch("/api/admin/usuarios"),
    adminGuardarUsuario: (datos, esNuevo, usuarioOperador) =>
      apiFetch("/api/admin/usuarios", {
        method: "POST",
        body: JSON.stringify({ datos, esNuevo, usuarioOperador }),
      }),
    adminEliminarUsuario: (correo) =>
      apiFetch(`/api/admin/usuarios/${encodeURIComponent(correo)}`, { method: "DELETE" }),
    adminObtenerDirectorio: () => apiFetch("/api/admin/directorio"),
    adminGuardarDirectorio: (datos, esNuevo, usuarioOperador) =>
      apiFetch("/api/admin/directorio", {
        method: "POST",
        body: JSON.stringify({ datos, esNuevo, usuarioOperador }),
      }),
    adminObtenerPrivilegios: () => apiFetch("/api/admin/privilegios"),
    adminAgregarItemPrivilegio: (datos, usuarioOperador) =>
      apiFetch("/api/admin/privilegios/item", {
        method: "POST",
        body: JSON.stringify({ datos, usuarioOperador }),
      }),
    adminObtenerSiguienteDPM: () => apiFetch("/api/admin/privilegios/siguiente-dpm"),
    adminGuardarPrivilegioBloque: (datos, usuarioOperador) =>
      apiFetch("/api/admin/privilegios/bloque", {
        method: "POST",
        body: JSON.stringify({ datos, usuarioOperador }),
      }),
    adminDesactivarPrivilegio: (codigoP) =>
      apiFetch(`/api/admin/privilegios/${encodeURIComponent(codigoP)}`, { method: "DELETE" }),
    adminObtenerMedicosGestion: () => apiFetch("/api/admin/medicos"),
    adminObtenerHistorialFolio: (folio) =>
      apiFetch(`/api/admin/medicos/${encodeURIComponent(folio)}/historial`),
    adminGuardarGestionExpediente: (folio, datos, usuarioOperador) =>
      apiFetch(`/api/admin/medicos/${encodeURIComponent(folio)}/gestion`, {
        method: "POST",
        body: JSON.stringify({ datos, usuarioOperador }),
      }),
        obtenerListaAuditoriaBackend: (usuario) => 
      apiFetch(`/api/medicos/inventario/auditoria?usuario=${encodeURIComponent(usuario || getOperador())}`),
    obtenerDetalleAuditoriaBackend: (folio, usuario) => 
      apiFetch(`/api/medicos/${encodeURIComponent(folio)}/auditoria?usuario=${encodeURIComponent(usuario || getOperador())}`),
    actualizarExpedienteExistenteBackend: (datos, archivosB64, usuarioOperador) => 
      apiFetch("/api/medicos/auditoria/guardar", { method: "POST", body: JSON.stringify({ datos, archivosB64, usuarioOperador }) }),
    obtenerHistorialCorreosBackend: (folio, usuario) => 
      apiFetch(`/api/medicos/historial/correos${folio ? `?folio=${encodeURIComponent(folio)}` : ""}`),
    obtenerHistorialAuditoriaBackend: () => apiFetch("/api/admin/bitacora-accesos"),
  };

  function crearRunner(onSuccess, onFailure) {
    return new Proxy(
      {},
      {
        get(_, prop) {
          if (prop === "withSuccessHandler") return (fn) => crearRunner(fn, onFailure);
          if (prop === "withFailureHandler") return (fn) => crearRunner(onSuccess, fn);
          return (...args) => {
            const handler = ENDPOINTS[prop];
            if (!handler) {
              const err = new Error(`Función no mapeada en api-bridge.js: ${String(prop)}`);
              console.warn(err.message);
              if (typeof onFailure === "function") onFailure(err);
              return;
            }
            Promise.resolve(handler(...args))
              .then((res) => {
                if (typeof onSuccess === "function") onSuccess(res);
              })
              .catch((err) => {
                console.error(`Error en ${String(prop)}:`, err);
                if (typeof onFailure === "function") onFailure(err);
              });
          };
        },
      }
    );
  }

  window.google = window.google || {};
  window.google.script = {
    run: crearRunner(null, null),
    url: {
      getLocation: (cb) => {
        const params = Object.fromEntries(new URLSearchParams(window.location.search).entries());
        if (typeof cb === "function") cb({ parameter: params, hash: window.location.hash });
      },
    },
  };
  
  window.addEventListener("load", () => {
    fetch("/api/auth/sesion", { credentials: "same-origin" })
      .then(r => r.json())
      .then(est => {
        if (!est.autenticado) {
          const habiaSesionVieja = Boolean(sessionStorage.getItem("SESION_PRIVILEGIOS"));
          if (habiaSesionVieja) {
            limpiarAlmacenLocalSesion();
            if (!sessionStorage.getItem("RELOAD_LIMPIO")) {
              sessionStorage.setItem("RELOAD_LIMPIO", "1");
              window.location.reload();
            }
          }
        } else {
          sessionStorage.removeItem("RELOAD_LIMPIO");
          if (!sessionStorage.getItem("SESION_PRIVILEGIOS")) {
            sessionStorage.setItem("SESION_PRIVILEGIOS", JSON.stringify({
              autenticado: true, token: est.token || "", correo: est.correo, nombre: est.nombre || "Usuario", rol: est.rol, accesoArea: est.accesoArea, modulosPermitidos: est.modulosPermitidos, soloLectura: est.soloLectura
            }));
            window.location.reload();
          }
        }
      }).catch(() => {});
  });

  document.addEventListener("click", (e) => {
    const btn = e.target.closest("button, a");
    if (btn && /salir|cerrar sesi/i.test(btn.textContent || "")) {
      limpiarAlmacenLocalSesion();
      fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" }).catch(() => {});
    }
  });
})();
