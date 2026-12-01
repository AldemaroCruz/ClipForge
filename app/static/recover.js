"use strict";
(() => {
  const form = document.getElementById("recovery-form");
  const code = document.getElementById("recovery-code");
  const password = document.getElementById("recovery-new-password");
  const confirmation = document.getElementById("recovery-confirm-password");
  const status = document.getElementById("recovery-status");
  const clear = () => {code.value="";password.value="";confirmation.value="";};
  window.addEventListener("pagehide", clear);
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const button=form.querySelector("button[type=submit]");
    if(button.disabled) return;
    status.textContent="";
    if(password.value!==confirmation.value) {status.textContent="Las contraseñas no coinciden.";return;}
    button.disabled=true;
    form.setAttribute("aria-busy", "true");
    status.textContent="Comprobando el código…";
    try {
      await window.ClipForgeAuth.recover(code.value,password.value);
      form.hidden=true;
      status.textContent="Contraseña actualizada. Tus sesiones anteriores se cerraron. Inicia sesión para continuar.";
      const login=document.getElementById("recovery-login-link");
      login.hidden=false;
      login.focus();
    } catch(error) {status.textContent=error instanceof TypeError ? "No pudimos conectar con ClipForge. Volvé a intentar." : error.message;}
    finally {clear();button.disabled=false;form.removeAttribute("aria-busy");}
  });
})();
