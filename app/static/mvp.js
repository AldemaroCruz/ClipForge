"use strict";

// The beta job list remains the single source of current selection.
(() => {
  const element = id => document.getElementById(id);
  const panel = element("mvp-editor");
  if (!panel) return;

  const details = element("mvp-editor-details");
  const form = element("mvp-range-form");
  const source = element("mvp-source");
  const startInput = element("mvp-start");
  const endInput = element("mvp-end");
  const markStart = element("mvp-mark-start");
  const markEnd = element("mvp-mark-end");
  const preview = element("mvp-preview");
  const editDraft = element("mvp-edit-draft");
  const submit = element("mvp-export");
  const status = element("mvp-status");
  const results = element("mvp-results");
  const auth = window.ClipForgeAuth;
  const controls = [startInput, endInput, markStart, markEnd, preview, editDraft, submit];
  const idPattern = /^[a-f0-9]{32}$/;
  const activeStates = new Set(["queued", "validating", "rendering"]);
  let jobId = null;
  let currentView = 0;
  let previewEnd = null;
  let pollTimer = null;
  let exportSignature = "";
  let exportObservation = 0;
  let focusedExport = null;

  function disableControls(disabled) {
    controls.forEach(control => { control.disabled = disabled; });
  }

  function reset() {
    currentView += 1;
    clearTimeout(pollTimer);
    previewEnd = null;
    source.pause();
    if (source.hasAttribute("src")) {
      source.removeAttribute("src");
      source.load();
    }
    results.replaceChildren();
    exportSignature = "";
    focusedExport = null;
    form.reset();
    status.textContent = "";
    disableControls(true);
  }

  function selectJob(job, hasAvailable) {
    editDraft.hidden = !(job?.status === "completed" || hasAvailable) || !window.ClipForgeEditorial;
    const eligible = job?.pilot === true && idPattern.test(job.id)
      && (hasAvailable || ["completed", "failed"].includes(job.status))
      && Number.isFinite(job.media?.duration_seconds) && job.media.duration_seconds >= 1;
    const next = eligible ? job.id : null;
    if (next === jobId) return;
    reset();
    details.open = false;
    jobId = next;
    panel.hidden = !jobId;
  }

  function visible(id, view) {
    return id === jobId && view === currentView && details.open;
  }

  function url(id, path) {
    return "/jobs/" + id + path;
  }

  function text(tag, value, className) {
    const node = document.createElement(tag);
    node.textContent = value;
    if (className) node.className = className;
    return node;
  }

  function link(value, href) {
    const node = text("a", value);
    node.href = href;
    return node;
  }

  const activity = window.ClipForgeActivity;
  const advanced = window.ClipForgeAdvanced;

  function renderExports(id, exports) {
    const zip = window.ClipForgeZip;
    zip?.syncExports(id, "manual", exports);
    const signature = JSON.stringify(exports.map(item => [
      item.id, item.status, item.start, item.end, item.retryable, item.after_process, item.archive_selection, item.archive_files,
    ]));
    if (signature === exportSignature) return;
    exportSignature = signature;
    results.replaceChildren(...exports.map(item => {
      const article = text("article", "", "beta-clip");
      article.dataset.exportId = item.id;
      const range = item.start.toFixed(2) + "–" + item.end.toFixed(2) + " s";
      const title = item.audio_origin ? (item.title || "Clip manual · Audio") : "Clip manual";
      article.append(text("h3", title));
      article.append(text("p", range + " del original", "muted"));
      if (item.audio_origin) {
        article.dataset.audioVariant = "";
        article.append(text("p", "Variante con audio mejorado · revisión fuente " + item.audio_origin.source.revision, "muted"));
      }
      if (item.status === "completed") {
        const files = url(id, "/exports/" + item.id + "/files/");
        const player = document.createElement("video");
        player.src = files + "clip.mp4?inline=true";
        player.controls = true;
        player.playsInline = true;
        player.preload = "none";
        player.setAttribute("aria-label", title);
        const links = text("div", "", "actions");
        const available = Array.isArray(item.archive_files) ? item.archive_files : ["mp4", "srt", "vtt"];
        const download = item.audio_origin ? "Descargar MP4 con audio mejorado" : "Descargar clip manual";
        for (const [extension, label] of [["mp4", download], ["srt", "Subtítulos SRT"], ["vtt", "Subtítulos VTT"]]) {
          if (available.includes(extension)) links.append(link(label, files + "clip." + extension));
        }
        const publication = window.ClipForgePublication?.action(id, item.archive_selection, title);
        if (publication) links.append(publication);
        const audio = window.ClipForgeAudioReview?.button(id, item);
        if (audio) links.append(audio);
        const format = window.ClipForgeEditorial?.formatButton(id, item);
        if (format) links.append(format);
        const follow = window.ClipForgePersonFollow?.button(id, item.archive_selection,
          item.duration ?? item.pause_origin?.plan?.duration ?? (item.end - item.start), item.person_follow_origin, item.id);
        if (follow) links.append(follow);
        if (!item.audio_origin && item.cues?.length && item.archive_selection) {
          const translation = window.ClipForgeTranslation?.button(id, {
            kind: "export", id: item.id, revision: Number(item.archive_selection.split(":").at(-1)),
          });
          if (translation) links.append(translation);
        }
        if (!item.audio_origin && item.archive_selection) {
          const pause = window.ClipForgePauses?.button(id, {
            kind: "export", id: item.id, revision: Number(item.archive_selection.split(":").at(-1)),
            start: item.start, end: item.end,
          });
          if (pause) links.append(pause);
        }
        advanced.attach(article, {id, key: item.archive_selection || item.id, title,
          revision: Number(item.archive_selection?.split(":").at(-1)) || item.draft_revision, player, exported: true});
        advanced.group(links);
        article.append(player, links);
        const include = zip?.includeExport(id, "manual", item.id, (item.audio_origin ? title : "clip manual") + " " + range);
        if (include) article.append(include);
      } else {
        const label = item.status === "failed" ? "No se pudo generar este clip."
          : item.status === "queued" && item.after_process === true ? "Clip en cola · espera el turno de este trabajo."
          : item.status === "queued" ? "Clip en cola." : "Generando clip…";
        const progress = text("p", label, "status");
        activity.mark(progress, item.status === "queued" ? "clock" : activeStates.has(item.status) ? "video" : undefined);
        article.append(progress);
        if (item.status === "failed" && item.retryable === true) {
          const retry = text("button", "Reintentar clip manual", "secondary");
          retry.type = "button";
          retry.addEventListener("click", () => retryExport(id, item.id, retry));
          article.append(retry);
        }
      }
      return article;
    }));
    showFocusedExport();
  }

  function showFocusedExport() {
    if (!focusedExport) return;
    const card = [...results.children].find(element => element.dataset.exportId === focusedExport.id);
    if (!card) return;
    const {selector} = focusedExport;
    focusedExport = null;
    card.scrollIntoView({block: "nearest"});
    (card.querySelector(selector) || card.querySelector("a"))?.focus({preventScroll: true});
  }

  function focusExport(id, exportId, selector = "button[data-subtitle-translation]") {
    if (id !== jobId) return;
    document.dispatchEvent(new CustomEvent("clipforge-project-section", {detail: {id, hash: "#mvp-editor"}}));
    focusedExport = {id: exportId, selector};
    if (details.open) {
      showFocusedExport();
      if (focusedExport) void refreshExports(id, currentView);
    } else {
      details.open = true;
    }
  }

  async function refreshExports(id, view) {
    clearTimeout(pollTimer);
    const observation = ++exportObservation;
    try {
      const response = await auth.json(url(id, "/exports"));
      if (!visible(id, view) || observation !== exportObservation) return;
      const exports = response.exports.filter(item => idPattern.test(item.id)
        && !item.pause_origin && !item.format_origin && !item.person_follow_origin
        && (item.clip_file === "manual.mp4" || window.ClipForgeAudioReview?.isManualVariant(item))
        && Number.isFinite(item.start) && Number.isFinite(item.end));
      results.removeAttribute("data-status-stale");
      renderExports(id, exports);
      if (exports.some(item => activeStates.has(item.status))) {
        pollTimer = setTimeout(() => refreshExports(id, view), 3000);
      }
    } catch (error) {
      if (visible(id, view) && observation === exportObservation) {
        results.setAttribute("data-status-stale", "");
        activity.show(status, "No se pudieron actualizar las exportaciones. Se muestran los últimos estados conocidos. " + error.message);
      }
    }
  }

  async function retryExport(id, exportId, button) {
    const view = currentView;
    if (button.disabled || !visible(id, view)) return;
    button.disabled = true;
    status.textContent = "";
    try {
      const item = await auth.json(url(id, "/exports/" + exportId + "/retry"), auth.payload({}));
      if (!visible(id, view)) return;
      if (item.id !== exportId) throw new Error("No se pudo verificar el reintento.");
      status.textContent = "Se solicitó el reintento de este clip manual.";
      await refreshExports(id, view);
    } catch (error) {
      if (visible(id, view)) status.textContent = error.message;
    } finally {
      if (visible(id, view)) button.disabled = false;
    }
  }

  async function openEditor() {
    const id = jobId;
    if (!id) return;
    const view = ++currentView;
    try {
      const workspace = await auth.json(url(id, "/workspace"));
      if (!visible(id, view)) return;
      const duration = workspace.source_duration;
      if (!Number.isFinite(duration) || duration < 1) throw new Error("No se pudo comprobar la duración del original.");
      source.src = url(id, "/source");
      startInput.value = 0;
      endInput.value = Math.min(30, duration).toFixed(3);
      startInput.max = (duration - 1).toFixed(3);
      endInput.max = duration.toFixed(3);
      disableControls(false);
      await refreshExports(id, view);
    } catch (error) {
      if (visible(id, view)) status.textContent = error.message;
    }
  }

  function selection() {
    if (!form.reportValidity()) return null;
    return {start: startInput.valueAsNumber, end: endInput.valueAsNumber};
  }

  async function changeRange(generate) {
    const id = jobId;
    const view = currentView;
    const range = selection();
    if (!id || !range) return;
    const control = generate ? submit : preview;
    activity.mark(control, "ring");
    activity.show(status, generate ? "Preparando tu exportación…" : "Preparando la reproducción…");
    disableControls(true);
    try {
      if (generate) {
        const request = auth.payload(range);
        request.headers["Idempotency-Key"] = "manual-" + id + "-"
          + Math.round(range.start * 1000) + "-" + Math.round(range.end * 1000);
        const result = await auth.json(url(id, "/editor/exports"), request);
        if (!visible(id, view)) return;
        status.textContent = result.status === "completed" ? "El clip ya está disponible."
          : result.status === "failed" ? "Este fragmento no pudo generarse."
          : result.after_process === true ? "Clip manual en cola · espera el turno de este trabajo." : "Clip manual en cola.";
        await refreshExports(id, view);
      } else {
        const valid = await auth.json(url(id, "/editor/range"), auth.payload(range));
        if (!visible(id, view)) return;
        activity.show(status, "");
        previewEnd = valid.end;
        source.currentTime = valid.start;
        await source.play();
      }
    } catch (error) {
      if (visible(id, view)) status.textContent = error.message;
    } finally {
      activity.mark(control);
      if (visible(id, view)) disableControls(false);
    }
  }

  details.addEventListener("toggle", () => {
    if (details.open) openEditor();
    else reset();
  });
  markStart.addEventListener("click", () => { startInput.value = source.currentTime.toFixed(3); });
  markEnd.addEventListener("click", () => { endInput.value = source.currentTime.toFixed(3); });
  preview.addEventListener("click", () => changeRange(false));
  editDraft.addEventListener("click", async () => {
    const id = jobId;
    const view = currentView;
    const range = selection();
    if (!id || !range) return;
    disableControls(true);
    try {
      await window.ClipForgeEditorial.createManualDraft(id, range);
    } catch (error) {
      if (visible(id, view)) status.textContent = error.message;
    } finally {
      if (visible(id, view)) disableControls(false);
    }
  });
  form.addEventListener("submit", event => {
    event.preventDefault();
    changeRange(true);
  });
  source.addEventListener("timeupdate", () => {
    if (previewEnd !== null && source.currentTime >= previewEnd) {
      source.pause();
      previewEnd = null;
    }
  });

  window.ClipForgeMvp = {selectJob, focusExport};
})();
