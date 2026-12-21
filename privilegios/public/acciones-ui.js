// Acciones de interfaz sin onclick="..." con datos interpolados (Lote 4, mitigación XSS).
//
// Problema: en onclick="f('${dato}')" el navegador decodifica las entidades HTML del atributo ANTES de
// ejecutar el JavaScript, así que escapar el dato como HTML (&#39;) no impide cerrar la cadena e inyectar
// código. Solución: el HTML solo declara QUÉ acción ejecutar (nombre fijo escrito en el código) y los
// datos van como JSON en data-args, que se leen con getAttribute + JSON.parse y nunca se evalúan.
//
// Uso en una vista:
//   '<button type="button" ' + window.attrAccion('abrirModalRenovacion', m.folio) + '>...</button>'
//   `<select ${window.attrAccionCambio('miFuncion', idx)}>`
//   window.ELEMENTO_ACCION como argumento se sustituye por el propio elemento (equivale a "this").
// Solo se ejecutan funciones globales de ACCIONES_PERMITIDAS.
(function () {
  "use strict";

  var MAPA_ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  function escHTML(valor) {
    if (valor === null || valor === undefined) return "";
    return String(valor).replace(/[&<>"']/g, function (c) { return MAPA_ESC[c]; });
  }
  window.escHTML = escHTML;

  var ACCIONES_PERMITIDAS = {
    // Comité
    abrirModalDictamen: 1, ejecutarQuitarMedico: 1, marcarComoEspecial: 1, quitarMedicoDeSesion: 1,
    // Administración
    modalUsuario: 1, eliminarUsuario: 1, modalDirectorio: 1, modalAgregarItemPrivilegio: 1,
    desactivarPrivilegio: 1, abrirModalGestion: 1,
    // Asignación manual, auditoría y consulta
    abrirModalEmisionCarta: 1, editarFolioDesdeInventarioAuditoria: 1, verPdfSeparadoIA: 1,
    abrirModalRenovacion: 1, enviarRecordatorioCertificado: 1,
    // Creación de expediente, invitaciones y ventanilla
    registrarEntregaSolicitudModal: 1, cancelarFolioAdmin: 1, abrirModalEditarAdmin: 1,
    imprimirFormatoOficialAdmin: 1, toggleDpmPaqueteInv: 1, aprobarCandidatoForm: 1,
  };

  var MARCA_ELEMENTO = "__elementoAccion__";
  window.ELEMENTO_ACCION = { $el: MARCA_ELEMENTO };

  function construir(atributo, nombre, args) {
    return atributo + '="' + escHTML(nombre) + '" data-args="' + escHTML(JSON.stringify(args)) + '"';
  }
  window.attrAccion = function (nombre) {
    return construir("data-accion", nombre, Array.prototype.slice.call(arguments, 1));
  };
  window.attrAccionCambio = function (nombre) {
    return construir("data-accion-cambio", nombre, Array.prototype.slice.call(arguments, 1));
  };

  function despachar(evento, atributo) {
    var objetivo = evento.target;
    if (!objetivo || typeof objetivo.closest !== "function") return;
    var el = objetivo.closest("[" + atributo + "]");
    if (!el) return;
    var nombre = el.getAttribute(atributo);
    if (!Object.prototype.hasOwnProperty.call(ACCIONES_PERMITIDAS, nombre)) {
      console.warn("[acciones-ui] Acción no permitida:", nombre);
      return;
    }
    var fn = window[nombre];
    if (typeof fn !== "function") {
      console.warn("[acciones-ui] Acción no disponible en esta vista:", nombre);
      return;
    }
    var args;
    try {
      args = JSON.parse(el.getAttribute("data-args") || "[]");
    } catch (e) {
      console.warn("[acciones-ui] data-args inválido en", nombre);
      return;
    }
    if (!Array.isArray(args)) args = [];
    args = args.map(function (a) { return a && a.$el === MARCA_ELEMENTO ? el : a; });
    fn.apply(el, args);
  }

  document.addEventListener("click", function (e) { despachar(e, "data-accion"); });
  document.addEventListener("change", function (e) { despachar(e, "data-accion-cambio"); });
})();
