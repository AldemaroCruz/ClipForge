"use strict";

(() => {
  const el = name => document.getElementById("audio-edit-" + name);
  const dialog = el("dialog");
  if (!dialog) return;

  const auth = window.ClipForgeAuth;
  const advanced = window.ClipForgeAdvanced;
  const idPattern = /^[a-f0-9]{32}$/;
  const time = new Intl.NumberFormat("es", {minimumFractionDigits: 2, maximumFractionDigits: 2});
  const level = el("level-volume");
  const noise = el("reduce-noise");
  const timeline = el("timeline");
  const players = {original: el("original"), preview: el("preview")};
  let projectId = null;
  let view = null;

  const current = state => view === state && dialog.open;
  const pending = edit => ["queued", "running"].includes(edit?.status);
  const settings = () => ({level_volume: level.checked, reduce_noise: noise.checked});
  const request = (state, suffix, body) => auth.json("/jobs/" + state.id + "/audio-edits" + suffix,
    {...(body === undefined ? {} : auth.payload(body)), signal: state.controller.signal});

  function matchingEdit(state) {
    const edit = state.edit;
    return edit?.settings.level_volume === level.checked && edit?.settings.reduce_noise === noise.checked ? edit : null;
  }

  function stopMedia(video) {
    if (!video.hasAttribute("src")) return;
    video.pause();
    video.removeAttribute("src");
    video.load();
  }

  function close() {
    if (view) {
      clearTimeout(view.timer);
      view.controller.abort();
      view = null;
    }
    Object.values(players).forEach(stopMedia);
    advanced.close(dialog);
  }

  function selectProject(id) {
    if (projectId === id) return;
    close();
    projectId = id;
  }

  function isManualVariant(item) {
    return Boolean(item.audio_origin && !item.pause_origin && !idPattern.test(item.draft_id));
  }

  function button(id, item) {
    if (item.status !== "completed") return null;
    const origin = item.audio_origin;
    const selection = typeof item.archive_selection === "string" ? item.archive_selection.split(":") : [];
    const source = origin?.source || {id: item.id, revision: Number(selection[2])};
    if (!idPattern.test(source.id) || !Number.isSafeInteger(source.revision) || source.revision < 1) return null;
    const milliseconds = Math.round((item.duration ?? (item.end - item.start)) * 1000);
    if (!(milliseconds >= 1000 && milliseconds <= 60_000)) return null;
    const control = document.createElement("button");
    control.type = "button";
    control.className = "secondary";
    control.textContent = origin ? "Reabrir ajustes de audio" : "Mejorar audio";
    control.dataset[origin ? "audioSettings" : "improveAudio"] = item.id;
    return advanced.bind(control, "audio", () => open(id, source, origin?.edit_id));
  }

  async function open(id, source, editId) {
    if (id !== projectId || !idPattern.test(id) || dialog.open) return;
    const state = {id, source: null, controller: new AbortController(), busy: false, error: "",
      edit: null, active: "original", position: 0};
    view = state;
    level.checked = false;
    noise.checked = false;
    el("workspace").hidden = true;
    el("playback-status").textContent = "";
    activity.show(el("status"), "Cargando la variante fuente.");
    dialog.show();
    try {
      const params = new URLSearchParams({source_id: source.id, revision: source.revision});
      const loaded = await request(state, editId ? "/" + editId : "?" + params);
      if (!current(state)) return;
      if (loaded.source.id !== source.id || loaded.source.revision !== source.revision) {
        throw new Error("No se pudo comprobar la revisión fuente.");
      }
      state.source = loaded.source;
      state.edit = editId ? loaded : null;
      level.checked = state.edit?.settings.level_volume === true;
      noise.checked = state.edit?.settings.reduce_noise === true;
      const {title, revision, duration} = state.source;
      el("source-detail").textContent = (title || "Variante fuente") + " · revisión " + revision + " · " + time.format(duration) + " s";
      players.original.src = "/jobs/" + id + "/exports/" + state.source.id + "/files/clip.mp4?inline=true";
      timeline.max = duration;
      position(state, 0);
      activePlayer(state, "original");
      el("workspace").hidden = false;
      update(state);
    } catch (error) {
      if (current(state)) el("status").textContent = error.message;
    }
  }

  function position(state, value) {
    state.position = Math.min(state.source.duration, Math.max(0, value));
    timeline.value = state.position;
    const stamp = time.format(state.position) + " de " + time.format(state.source.duration) + " s";
    timeline.setAttribute("aria-valuetext", stamp);
    el("position").textContent = stamp;
  }

  function activePlayer(state, name) {
    if (state.active !== name) players[state.active].pause();
    state.active = name;
    for (const [key, video] of Object.entries(players)) {
      video.hidden = key !== name;
      el(key + "-select").setAttribute("aria-pressed", String(key === name));
    }
    el("pause").disabled = players[name].paused;
  }

  function play(name) {
    const state = view;
    const video = players[name];
    if (!state?.source || !video.hasAttribute("src")) return;
    const previous = players[state.active];
    if (previous.ended) position(state, 0);
    else if (previous.readyState && !previous.seeking) position(state, previous.currentTime);
    activePlayer(state, name);
    el("playback-status").textContent = "";
    if (state.position >= state.source.duration) position(state, 0);
    // A seek before metadata sets the initial playback position. Calling play
    // in the click also allows the browser to load media with preload="none".
    video.currentTime = state.position;
    void video.play().catch(error => {
      if (current(state) && state.active === name && error.name !== "AbortError") {
        el("playback-status").textContent = "No se pudo reproducir el audio. Volvé a intentarlo.";
      }
    });
  }

  function previewUrl(state, edit) {
    if (edit?.status !== "completed" || !idPattern.test(edit.id)) return "";
    const expected = "/jobs/" + state.id + "/audio-edits/" + edit.id + "/preview";
    return edit.preview_url === expected ? expected : "";
  }

  const activity = window.ClipForgeActivity;

  function statusText(state, edit) {
    if (state.error) return state.error;
    if (state.busy) return state.busy === "approve" ? "Guardando la variante…" : "Solicitando la comparación de audio…";
    if (edit?.status === "queued") return "En espera de procesamiento.";
    if (edit?.status === "running") return edit.stage === "analyzing" ? "Analizando audio." : "Preparando comparación.";
    if (edit?.status === "failed") return edit.error || "No se pudo preparar la comparación.";
    if (!edit && state.edit?.status === "completed") return "Cambiaron los ajustes. Prepará otra comparación antes de guardar.";
    if (edit?.status !== "completed") return "";
    if (!edit.settings.level_volume && !edit.settings.reduce_noise) {
      return "Resultado disponible. Se reutiliza la fuente con sus ajustes originales.";
    }
    if (edit.saved_export) return "Variante guardada.";
    return "Resultado disponible. Al guardar se usará este mismo MP4.";
  }

  function update(state) {
    const edit = matchingEdit(state);
    const url = previewUrl(state, edit);
    const {preview} = players;
    if (url && preview.getAttribute("src") !== url) preview.src = url;
    if (!url) {
      stopMedia(preview);
      if (state.active === "preview") {
        activePlayer(state, "original");
        players.original.currentTime = state.position;
      }
    }
    activity.show(el("status"), statusText(state, edit), state.error ? undefined
      : state.busy === "approve" ? "ring" : state.busy || pending(edit) ? "audio" : undefined);
    level.disabled = noise.disabled = state.busy || pending(edit);
    el("prepare").disabled = level.disabled || edit?.status === "completed";
    el("prepare").textContent = edit?.status === "failed" ? "Reintentar preparación" : "Preparar comparación";
    el("preview-select").disabled = !url;
    el("approve").hidden = !url || Boolean(edit.saved_export);
    el("approve").disabled = state.busy;
    el("open").hidden = !edit?.saved_export || edit?.source_only;
    watch(state, edit);
  }

  function watch(state, edit) {
    clearTimeout(state.timer);
    if (state.busy || !pending(edit)) return;
    state.timer = setTimeout(async () => {
      try {
        const updated = await request(state, "/" + edit.id);
        if (!current(state) || state.edit !== edit) return;
        state.error = "";
        state.edit = updated;
      } catch (error) {
        if (!current(state) || state.edit !== edit) return;
        if ([401, 403, 404, 410].includes(error.status)) state.edit = null;
        state.error = "No se pudo actualizar la comparación. " + (state.edit ? "Se muestra el último estado conocido. " : "") + error.message;
      }
      update(state);
    }, state.error ? 4400 : 2200);
  }

  async function mutate(action) {
    const state = view;
    if (!state?.source || el(action).disabled) return;
    const retry = action === "prepare" && matchingEdit(state)?.status === "failed";
    state.error = "";
    state.busy = action;
    update(state);
    try {
      const edit = action === "prepare" ? await request(state, "", {
        source_id: state.source.id, revision: state.source.revision, ...settings(), ...(retry ? {retry: true} : {}),
      }) : await request(state, "/" + state.edit.id + "/approve", {});
      if (current(state)) state.edit = edit;
    } catch (error) {
      state.error = error.message;
    } finally {
      state.busy = false;
      if (current(state)) update(state);
    }
  }

  function focusExport(saved, selector) {
    const id = view?.id;
    if (!id || !idPattern.test(saved?.id)) return;
    close();
    void window.ClipForgeEditorial?.focusSource(id, {kind: "export", id: saved.id}, selector);
  }

  el("close").addEventListener("click", close);
  dialog.addEventListener("cancel", event => { event.preventDefault(); close(); });
  for (const control of [level, noise]) control.addEventListener("change", () => {
    if (!view?.source) return;
    view.error = "";
    el("playback-status").textContent = "";
    update(view);
  });
  for (const action of ["prepare", "approve"]) el(action).addEventListener("click", () => void mutate(action));
  for (const [name, video] of Object.entries(players)) {
    el(name + "-select").addEventListener("click", () => play(name));
    video.addEventListener("timeupdate", () => {
      if (view?.source && view.active === name && !video.seeking && video.readyState) position(view, video.currentTime);
    });
    for (const event of ["play", "pause", "ended"]) video.addEventListener(event, () => {
      if (view?.active === name) el("pause").disabled = video.paused;
    });
  }
  el("pause").addEventListener("click", () => { if (view) players[view.active].pause(); });
  timeline.addEventListener("input", () => {
    if (!view?.source) return;
    position(view, timeline.valueAsNumber);
    players[view.active].currentTime = view.position;
  });
  el("source-open").addEventListener("click", () => focusExport(view?.source, "[data-improve-audio]"));
  el("open").addEventListener("click", () => focusExport(view?.edit?.saved_export, "[data-audio-settings]"));

  advanced.register("audio", dialog, close, () => Boolean(view?.source && (level.checked || noise.checked)
    && !matchingEdit(view)?.saved_export));
  window.ClipForgeAudioReview = {selectProject, button, isManualVariant};
})();
