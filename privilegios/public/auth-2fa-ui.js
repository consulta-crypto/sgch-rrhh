(function () {
  function inyectarModales() {
    if (document.getElementById("modal2FAOverlay")) return;

    const style = document.createElement("style");
    style.textContent = `
      .hu-sec-overlay { position:fixed; inset:0; background:rgba(15,23,42,.65); backdrop-filter:blur(3px); z-index:99999; display:none; align-items:center; justify-content:center; padding:16px; }
      .hu-sec-card { background:#fff; border-radius:12px; max-width:420px; width:100%; padding:28px; box-shadow:0 20px 40px rgba(0,0,0,.25); font-family:system-ui,-apple-system,sans-serif; }
      .hu-sec-code { font-size:28px; letter-spacing:8px; text-align:center; font-weight:700; font-family:monospace; padding:12px; border:2px solid #cbd5e1; border-radius:8px; width:100%; box-sizing:border-box; }
      .hu-sec-code:focus { outline:none; border-color:#0d6efd; }
      .hu-sec-btn { width:100%; padding:11px; border:none; border-radius:8px; font-weight:600; cursor:pointer; font-size:15px; }
      .hu-sec-btn-primary { background:#0d6efd; color:#fff; }
      .hu-sec-btn-primary:hover { background:#0b5ed7; }
      .hu-sec-btn-link { background:transparent; color:#64748b; font-size:13px; margin-top:8px; }
      .hu-sec-alert { padding:10px 12px; border-radius:6px; font-size:13px; margin-bottom:14px; display:none; }
    `;
    document.head.appendChild(style);

    const wrapper = document.createElement("div");
    wrapper.innerHTML = `
      <!-- MODAL 2FA -->
      <div id="modal2FAOverlay" class="hu-sec-overlay">
        <div class="hu-sec-card">
          <div style="text-align:center;margin-bottom:14px;">
            <div style="font-size:36px;">🛡️</div>
            <h4 style="margin:6px 0 4px;color:#0f172a;">Verificación en Dos Pasos</h4>
            <p id="txtDestino2FA" style="margin:0;font-size:13px;color:#475569;"></p>
          </div>
          <div id="alert2FA" class="hu-sec-alert"></div>
          <input id="inputCodigo2FA" class="hu-sec-code" type="text" inputmode="numeric" maxlength="6" placeholder="000000" autocomplete="one-time-code" />
          <button id="btnConfirmar2FA" class="hu-sec-btn hu-sec-btn-primary" style="margin-top:16px;">Verificar e Ingresar</button>
          <button id="btnCancelar2FA" class="hu-sec-btn hu-sec-btn-link">Cancelar</button>
        </div>
      </div>

      <!-- MODAL RECUPERACIÓN DE CLAVE -->
      <div id="modalRecOverlay" class="hu-sec-overlay">
        <div class="hu-sec-card">
          <div style="text-align:center;margin-bottom:14px;">
            <div style="font-size:34px;">🔑</div>
            <h4 style="margin:6px 0 4px;color:#0f172a;">Recuperar Clave de Acceso</h4>
            <p style="margin:0;font-size:13px;color:#475569;">Restablece tu PIN o contraseña mediante código a tu correo.</p>
          </div>
          <div id="alertRec" class="hu-sec-alert"></div>

          <div id="paso1Rec">
            <label style="font-size:13px;font-weight:600;color:#334155;">Correo Institucional Registrado</label>
            <input id="inputCorreoRec" type="email" placeholder="usuario@hospital.com" style="width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:8px;margin:6px 0 14px;box-sizing:border-box;" />
            <button id="btnEnviarRec" class="hu-sec-btn hu-sec-btn-primary">Enviar Código de Recuperación</button>
          </div>

          <div id="paso2Rec" style="display:none;">
            <label style="font-size:13px;font-weight:600;color:#334155;">Código de 6 dígitos recibido</label>
            <input id="inputCodigoRec" class="hu-sec-code" type="text" inputmode="numeric" maxlength="6" placeholder="000000" style="margin:6px 0 12px;" />
            <label style="font-size:13px;font-weight:600;color:#334155;">Nueva Clave (mínimo 6 caracteres)</label>
            <input id="inputNuevaClaveRec" type="password" placeholder="Nueva contraseña o PIN" style="width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:8px;margin:6px 0 14px;box-sizing:border-box;" />
            <button id="btnGuardarRec" class="hu-sec-btn hu-sec-btn-primary">Guardar Nueva Clave</button>
          </div>

          <button id="btnCerrarRec" class="hu-sec-btn hu-sec-btn-link">Cerrar</button>
        </div>
      </div>
    `;
    document.body.appendChild(wrapper);

    // Enlace "¿Olvidaste tu clave?" debajo del botón de acceso en View_Login
    const secAuth = document.getElementById("seccionAuth");
    if (secAuth && !document.getElementById("linkOlvideClave")) {
      const btnSubmit = secAuth.querySelector("button[type='submit'], #btnLogin, button.btn-primary");
      const targetContainer = btnSubmit ? btnSubmit.parentElement : secAuth;
      const linkDiv = document.createElement("div");
      linkDiv.style.cssText = "text-align:center;margin-top:12px;";
      linkDiv.innerHTML = `<a href="#" id="linkOlvideClave" style="font-size:13px;color:#0d6efd;text-decoration:none;font-weight:500;">¿Olvidaste tu PIN o contraseña?</a>`;
      targetContainer.appendChild(linkDiv);

      document.getElementById("linkOlvideClave").addEventListener("click", (e) => {
        e.preventDefault();
        const correoPrevio = (secAuth.querySelector("input[type='email'], #loginCorreo, #correoUsuario") || {}).value || "";
        document.getElementById("inputCorreoRec").value = correoPrevio;
        document.getElementById("paso1Rec").style.display = "block";
        document.getElementById("paso2Rec").style.display = "none";
        mostrarAlerta("alertRec", "", false);
        document.getElementById("modalRecOverlay").style.display = "flex";
      });
    }

    // Eventos Modal Recuperación
    document.getElementById("btnCerrarRec").onclick = () => {
      document.getElementById("modalRecOverlay").style.display = "none";
    };

    document.getElementById("btnEnviarRec").onclick = async () => {
      const correo = document.getElementById("inputCorreoRec").value.trim();
      if (!correo) return mostrarAlerta("alertRec", "Escribe tu correo registrado.", true);
      const btn = document.getElementById("btnEnviarRec");
      btn.disabled = true;
      btn.textContent = "Enviando...";
      try {
        const r = await fetch("/api/auth/recuperar-solicitar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ correo }),
        }).then((res) => res.json());
        mostrarAlerta("alertRec", r.mensaje, !r.exito);
        if (r.exito) {
          document.getElementById("paso1Rec").style.display = "none";
          document.getElementById("paso2Rec").style.display = "block";
          document.getElementById("inputCodigoRec").focus();
        }
      } catch (err) {
        mostrarAlerta("alertRec", "Error de conexión: " + err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Enviar Código de Recuperación";
      }
    };

    document.getElementById("btnGuardarRec").onclick = async () => {
      const correo = document.getElementById("inputCorreoRec").value.trim();
      const codigo = document.getElementById("inputCodigoRec").value.trim();
      const nuevoPin = document.getElementById("inputNuevaClaveRec").value.trim();
      const btn = document.getElementById("btnGuardarRec");
      btn.disabled = true;
      btn.textContent = "Guardando...";
      try {
        const r = await fetch("/api/auth/recuperar-confirmar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ correo, codigo, nuevoPin }),
        }).then((res) => res.json());
        mostrarAlerta("alertRec", r.mensaje, !r.exito);
        if (r.exito) {
          setTimeout(() => {
            document.getElementById("modalRecOverlay").style.display = "none";
          }, 1800);
        }
      } catch (err) {
        mostrarAlerta("alertRec", "Error: " + err.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Guardar Nueva Clave";
      }
    };
  }

  function mostrarAlerta(id, texto, esError) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!texto) {
      el.style.display = "none";
      return;
    }
    el.style.display = "block";
    el.style.background = esError ? "#fee2e2" : "#dcfce7";
    el.style.color = esError ? "#991b1b" : "#166534";
    el.textContent = texto;
  }

  window.solicitarCodigo2FA = function (correo, mensajeInicial) {
    inyectarModales();
    return new Promise((resolve) => {
      const overlay = document.getElementById("modal2FAOverlay");
      const input = document.getElementById("inputCodigo2FA");
      const btnOk = document.getElementById("btnConfirmar2FA");
      const btnCancel = document.getElementById("btnCancelar2FA");

      document.getElementById("txtDestino2FA").textContent = `Enviamos un código de 6 dígitos a ${correo}`;
      mostrarAlerta("alert2FA", mensajeInicial || "", false);
      input.value = "";
      overlay.style.display = "flex";
      setTimeout(() => input.focus(), 100);

      const validar = async () => {
        const codigo = input.value.trim();
        if (codigo.length !== 6) {
          return mostrarAlerta("alert2FA", "Ingresa los 6 dígitos del código.", true);
        }
        btnOk.disabled = true;
        btnOk.textContent = "Verificando...";
        try {
          const resp = await fetch("/api/auth/verificar-2fa", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ correo, codigo }),
          }).then((r) => r.json());

          if (resp.autenticado) {
            overlay.style.display = "none";
            resolve(resp);
          } else {
            mostrarAlerta("alert2FA", resp.mensaje || "Código incorrecto.", true);
          }
        } catch (err) {
          mostrarAlerta("alert2FA", "Error de red: " + err.message, true);
        } finally {
          btnOk.disabled = false;
          btnOk.textContent = "Verificar e Ingresar";
        }
      };

      btnOk.onclick = validar;
      input.onkeydown = (e) => {
        if (e.key === "Enter") validar();
      };
      btnCancel.onclick = () => {
        overlay.style.display = "none";
        resolve({ autenticado: false, mensaje: "Verificación en dos pasos cancelada por el usuario." });
      };
    });
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", inyectarModales);
  } else {
    inyectarModales();
  }
})();
