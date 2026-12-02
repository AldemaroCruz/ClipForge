"use strict";

(() => {
  const workspace = document.getElementById("advanced-editor");
  const detail = document.getElementById("workspace-detail");
  const controlsHost = document.getElementById("advanced-controls");
  const toolSelect = document.getElementById("advanced-tool");
  const player = document.getElementById("advanced-source-video");
  const sourceHeading = document.getElementById("advanced-source-heading");
  const sourceVersion = document.getElementById("advanced-source-version");
  const unsaved = document.getElementById("advanced-unsaved");
  const guidance = document.getElementById("advanced-unavailable");
  const back = document.getElementById("advanced-back");
  const retryButton = document.getElementById("advanced-retry");
  const sources = new WeakMap();
  const actions = new WeakMap();
  const panels = new Map();
  let projectId;
  let selection;
  let active;
  let returnTo;

  function pauseMedia(root) {
    for (const video of root.querySelectorAll("video")) if (!video.paused) video.pause();
  }

  function leave({focus = false} = {}) {
    if (workspace.hidden) return;
    pauseMedia(workspace);
    workspace.hidden = true;
    detail.removeAttribute("data-advanced-open");
    if (focus) {
      const target = returnTo?.getClientRects().length ? returnTo : document.getElementById("job-title");
      target.focus({preventScroll: false});
    }
  }

  function close(dialog) {
    if (dialog.open) dialog.close();
    if (panels.get(active)?.dialog === dialog) leave({focus: true});
  }

  function discard() {
    leave();
    for (const {reset} of panels.values()) reset();
    for (const panel of panels.values()) panel.retry = null;
    selection = null;
    active = null;
    returnTo = null;
    if (player.hasAttribute("src")) {
      player.removeAttribute("src");
      player.load();
    }
  }

  function selectProject(id) {
    if (projectId === id) return;
    discard();
    projectId = id;
  }

  function hasUnsavedChanges() {
    return [...panels.values()].some(panel => panel.dirty?.());
  }

  function unavailable(tool) {
    if (tool === "translation") return "Elegí una revisión guardada con subtítulos compatibles para traducirlos.";
    if (tool === "pauses") return "Elegí una revisión guardada con un recorte continuo de 1 a 60 segundos para revisar pausas.";
    if (tool === "audio" && !selection.draft && !selection.exported) {
      return "Para mejorar audio, abrí el clip como borrador desde Fragmento y exportalo. Volvé a esta herramienta desde la exportación.";
    }
    return selection.draft
      ? "Esta herramienta requiere una exportación completada. Volvé a la edición, guardá el borrador y exportá esa revisión. Abrí la herramienta en la salida cuando esté lista."
      : "Esta herramienta no está disponible para la revisión elegida. Volvé a las versiones del proyecto para elegir una fuente compatible.";
  }

  function show(tool, focusHeading = false) {
    active = tool;
    toolSelect.value = tool;
    const choice = selection.tools.get(tool);
    for (const [key, panel] of panels) {
      const hidden = key !== tool || !choice;
      if (hidden) pauseMedia(panel.dialog);
      panel.dialog.hidden = hidden;
    }
    guidance.hidden = Boolean(choice);
    guidance.textContent = choice ? "" : unavailable(tool);
    const panel = panels.get(tool);
    retryButton.hidden = !choice || !panel.retry;
    player.pause();
    if (choice && !panel.dialog.open) {
      retry(tool, null);
      void choice();
    }
    if (focusHeading) (choice ? panel.heading : toolSelect).focus();
    else toolSelect.focus({preventScroll: true});
  }

  function open(trigger, source, controls, tool) {
    if (!source || source.id !== projectId) return;
    const tools = new Map();
    for (const control of controls) {
      if (control.hidden) continue;
      const value = actions.get(control);
      if (value) tools.set(value.tool, value.activate);
    }
    if (selection?.key !== source.key) {
      if (hasUnsavedChanges() && !window.confirm("¿Descartar los cambios sin guardar de las herramientas avanzadas y abrir otra revisión?")) return;
      discard();
      selection = {...source, tools};
      const path = source.path || source.player.getAttribute("src");
      player.hidden = !path;
      if (path) {
        const position = source.player.currentTime || source.start || 0;
        player.src = path;
        player.currentTime = position;
      }
    } else {
      selection = {...selection, ...source, tools};
    }
    returnTo = trigger;
    back.textContent = source.editor ? "Volver a la edición" : "Volver a las versiones";
    for (const section of detail.querySelectorAll(":scope > [data-project-section]:not([hidden])")) pauseMedia(section);
    sourceHeading.textContent = source.title;
    sourceVersion.textContent = source.revision == null ? "Exportación guardada"
      : (source.draft ? "Borrador guardado" : "Versión guardada") + " · revisión " + source.revision;
    unsaved.hidden = !source.dirty;
    workspace.hidden = false;
    detail.setAttribute("data-advanced-open", "");
    show(tool || active || tools.keys().next().value || "translation", true);
  }

  function bind(control, tool, activate) {
    actions.set(control, {tool, activate});
    control.dataset.advancedTool = tool;
    control.addEventListener("click", () => {
      const root = control.closest("[data-advanced-source]");
      const getSource = sources.get(root);
      if (getSource) open(control, getSource(), root.querySelectorAll("[data-advanced-tool]"), tool);
    });
    return control;
  }

  function group(container) {
    const controls = [...container.querySelectorAll("[data-advanced-tool]")];
    if (!controls.length) return;
    const group = document.createElement("div");
    group.className = "ux-card-tools";
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", "Herramientas avanzadas de esta versión");
    group.append(...controls);
    container.append(group);
  }

  function attach(root, source) {
    root.dataset.advancedSource = "";
    sources.set(root, typeof source === "function" ? source : () => source);
  }

  function register(tool, dialog, reset, dirty) {
    const heading = document.getElementById(dialog.getAttribute("aria-labelledby"));
    heading.tabIndex = -1;
    controlsHost.append(dialog);
    panels.set(tool, {dialog, heading, reset, dirty});
  }

  function retry(tool, action) {
    panels.get(tool).retry = action;
    if (tool === active) retryButton.hidden = !action;
  }

  workspace.addEventListener("play", event => {
    for (const video of workspace.querySelectorAll("video")) {
      if (video !== event.target && !video.paused) video.pause();
    }
  }, true);
  toolSelect.addEventListener("change", () => show(toolSelect.value));
  back.addEventListener("click", () => leave({focus: true}));
  retryButton.addEventListener("click", () => {
    const action = panels.get(active)?.retry;
    retry(active, null);
    void action?.();
  });
  workspace.addEventListener("keydown", event => {
    if (event.key !== "Escape" || event.defaultPrevented || event.target === toolSelect) return;
    event.preventDefault();
    leave({focus: true});
  });

  window.ClipForgeAdvanced = {attach, bind, group, open, register, close, leave, retry, selectProject, hasUnsavedChanges};
})();
