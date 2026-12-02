"use strict";

(() => {
  const el = name => document.getElementById("pause-" + name);
  const dialog = el("dialog");
  if (!dialog) return;

  const auth = window.ClipForgeAuth;
  const advanced = window.ClipForgeAdvanced;
  const {sourceTime} = window.ClipForgeCaptionFields;
  const kinds = {draft: "Borrador", export: "Exportación", automatic: "Clip automático"};
  const pending = new Set(["queued", "running", "validating", "rendering"]);
  const identity = /^[a-f0-9]{32}$/;
  const seconds = new Intl.NumberFormat("es", {maximumFractionDigits: 3, minimumFractionDigits: 2});
  let projectId = null;
  let view = null;

  const current = state => view === state && dialog.open;
  const span = (start, end) => sourceTime(start) + "–" + sourceTime(end);
  const duration = amount => seconds.format(amount) + " s";
  const sourceKey = source => [source.kind, source.id, source.revision, source.selection || ""].join(":");
  const planKey = ids => [...ids].sort().join(",");
  const request = (state, suffix, body) => auth.json("/jobs/" + state.id + "/pause-reviews" + suffix,
    {...(body === undefined ? {} : auth.payload(body)), signal: state.controller.signal});

  function node(tag, text) {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    return item;
  }

  const activity = window.ClipForgeActivity;

  function status(state, message, kind) {
    if (current(state)) activity.show(el("status"), message, kind);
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
    stopMedia(el("original"));
    stopMedia(el("preview"));
    advanced.close(dialog);
  }

  function selectProject(id) {
    if (projectId === id) return;
    close();
    projectId = id;
  }

  function eligible(start, end) {
    const milliseconds = Math.round((end - start) * 1000);
    return milliseconds >= 1000 && milliseconds <= 60_000;
  }

  function button(id, source) {
    if (!source || !kinds[source.kind] || !Number.isSafeInteger(source.revision)) return null;
    if (Number.isFinite(source.start) && Number.isFinite(source.end) && !eligible(source.start, source.end)) return null;
    const control = node("button", "Revisar pausas");
    control.type = "button";
    control.className = "secondary";
    control.dataset.pauseReview = sourceKey(source);
    return advanced.bind(control, "pauses", () => open(id, source));
  }

  function chooseSource(state, key) {
    const source = state.sources.get(key);
    advanced.retry("pauses", null);
    state.source = source;
    state.key = key;
    state.review = null;
    state.checked = new Set();
    state.renders = new Map();
    state.context = null;
    stopMedia(el("original"));
    stopMedia(el("preview"));
    el("listen").hidden = true;
    el("candidates").replaceChildren();
    el("source").value = key;
    el("source-detail").textContent = source ? "Revisión " + source.revision + " · " + span(source.start, source.end) + " del original."
      : state.sources.size ? "La revisión elegida ya no está disponible. Podés seleccionar otra revisión guardada."
        : "No hay revisiones continuas disponibles de 1 a 60 segundos.";
    sourceNote(state);
    update(state);
  }

  async function open(id, preferred, dirty = false, origin = null) {
    if (!identity.test(id) || id !== projectId || dialog.open) return;
    const state = {id, preferred: preferred ? sourceKey(preferred) : "", dirty, sources: new Map(), key: "",
      checked: new Set(), renders: new Map(), available: new Set(), reviews: [],
      controller: new AbortController(), busy: true};
    view = state;
    el("workspace").hidden = true;
    activity.show(el("status"), "Cargando revisiones guardadas.", "ring");
    dialog.show();
    try {
      const library = await request(state, "");
      if (!current(state)) return;
      state.reviews = library.reviews;
      for (const review of state.reviews) state.sources.set(sourceKey(review.source), review.source);
      if (origin && preferred) state.sources.set(state.preferred, preferred);
      for (const source of library.sources) {
        const key = sourceKey(source);
        state.available.add(key);
        state.sources.set(key, source);
      }
      const key = state.preferred ? (state.sources.has(state.preferred) ? state.preferred : "")
        : state.available.values().next().value || state.sources.keys().next().value || "";
      el("source").replaceChildren(new Option("Elegí una revisión", ""), ...[...state.sources].map(([id, item]) => new Option(
        [kinds[item.kind], item.title, "revisión " + item.revision].filter(Boolean).join(" · "), id)));
      chooseSource(state, key);
      el("workspace").hidden = false;
      status(state, "");
      const review = origin?.review_id || state.reviews.find(item => sourceKey(item.source) === key)?.id;
      if (review) await loadReview(state, review, origin?.render_id);
      reviewStatus(state);
    } catch (error) {
      status(state, error.message);
    } finally {
      state.busy = false;
      if (current(state)) update(state);
    }
  }

  async function loadReview(state, id, renderId) {
    const item = await request(state, "/" + id);
    if (!current(state) || sourceKey(item.source) !== state.key) return;
    setReview(state, item);
    if (renderId) {
      const restored = item.renders?.find(render => render.id === renderId)
        || await request(state, "/" + id + "/renders/" + renderId);
      if (!current(state) || state.review.id !== id) return;
      state.checked = new Set(restored.pause_ids);
      state.renders.set(planKey(restored.pause_ids), restored);
      for (const box of el("candidates").querySelectorAll("input")) box.checked = state.checked.has(box.value);
      update(state);
    }
  }

  function setReview(state, review) {
    state.review = review;
    sourceNote(state);
    state.reviews = [review, ...state.reviews.filter(item => item.id !== review.id)];
    for (const render of review.renders || []) state.renders.set(planKey(render.pause_ids), render);
    el("candidates").replaceChildren(...(review.candidates || []).map(candidate => {
      const row = node("li");
      const label = node("label");
      label.className = "beta-check";
      const box = node("input");
      box.type = "checkbox";
      box.value = candidate.id;
      box.checked = state.checked.has(candidate.id);
      box.dataset.pauseCandidate = candidate.id;
      box.addEventListener("change", () => {
        if (box.checked) state.checked.add(candidate.id);
        else state.checked.delete(candidate.id);
        update(state);
      });
      label.append(box, node("span", span(candidate.start, candidate.end) + " · Retirar " + duration(candidate.duration)));
      const listen = node("button", "Escuchar con contexto");
      listen.type = "button";
      listen.className = "secondary";
      listen.dataset.pauseListen = candidate.id;
      listen.setAttribute("aria-label", "Escuchar " + span(candidate.start, candidate.end) + " con contexto");
      listen.addEventListener("click", () => listenTo(state, candidate));
      row.append(label, listen);
      return row;
    }));
    update(state);
  }

  function sourceNote(state) {
    const {source, key} = state;
    const notes = [];
    if (source && !state.available.has(key)) notes.push("Esta revisión se conserva en sus variantes guardadas.");
    if (source && key === state.preferred && state.dirty) notes.push("Tenés cambios sin guardar. Se usará la revisión guardada que figura arriba.");
    if (source?.translated || state.review?.source.translated) {
      notes.push("Los subtítulos traducidos se mantienen estáticos. Sólo se proponen cortes fuera de sus frases.");
    }
    el("source-note").textContent = notes.join(" ");
    el("source-note").hidden = !notes.length;
  }

  function listenTo(state, candidate) {
    if (!current(state)) return;
    const video = el("original");
    const path = "/jobs/" + state.id + "/source";
    const interval = {start: candidate.listen_start, end: candidate.listen_end};
    if (!Number.isFinite(interval.start) || !(interval.start < interval.end)) return;
    state.context = interval;
    el("preview").pause();
    el("listen").hidden = false;
    el("listen-range").textContent = span(interval.start, interval.end) + " del original.";
    video.preload = "metadata";
    if (!video.hasAttribute("src")) video.src = path;
    else if (video.error) video.load();
    // Seeking before metadata sets the initial playback position. Request play
    // in the click so a browser cannot wait for play to load its metadata.
    video.currentTime = interval.start;
    void video.play().catch(error => {
      if (!current(state) || interval !== state.context || error.name === "AbortError") return;
      status(state, error.name === "NotAllowedError"
        ? "Pulsá reproducir para escuchar el original desde el punto marcado."
        : "No se pudo reproducir el original. Volvé a escuchar la pausa.");
    });
  }

  function activeRender(state) {
    return state.renders.get(planKey(state.checked));
  }

  function showResult(state, render) {
    const preview = el("preview");
    const root = "/jobs/" + state.id + "/pause-reviews/" + state.review?.id + "/renders/" + render?.id;
    const url = render?.status === "completed" && render.preview_url === root + "/preview" ? render.preview_url : "";
    el("result").hidden = !render;
    preview.hidden = !url;
    el("approve").hidden = !url || Boolean(render.saved_export);
    el("approve").disabled = state.busy;
    el("open").hidden = !render?.saved_export;
    const highlight = el("highlight-note");
    const fallback = ["partial", "unavailable"].includes(render?.highlight_status);
    highlight.textContent = fallback ? "Los subtítulos sin marcas verificables quedan estáticos." : "";
    highlight.hidden = !fallback;
    if (url && preview.getAttribute("src") !== url) preview.src = url;
    else if (!url) stopMedia(preview);
    activity.show(el("render-info"), render?.saved_export ? "Variante guardada."
      : render?.status === "completed" ? "Resultado disponible. Revisá los empalmes en el archivo que se guardará al aprobar."
        : render?.error || (render?.status === "failed" ? "No se pudo preparar la vista previa."
          : render?.status === "queued" ? "En espera de procesamiento." : "Preparando comparación."),
      pending.has(render?.status) ? "audio" : undefined);
  }

  function update(state) {
    const source = state.source;
    const review = state.review;
    const candidates = review?.candidates || [];
    const render = activeRender(state);
    const ready = review?.status === "completed";
    el("source").disabled = state.busy || !state.sources.size;
    el("original-open").disabled = !source || state.busy;
    el("analyze").hidden = ready;
    el("analyze").disabled = !state.available.has(state.key) || state.busy || pending.has(review?.status);
    el("review").hidden = !ready;
    el("guidance").textContent = state.renders.size && !render
      ? "Cambió la selección. Prepará otra vista previa antes de aprobar."
      : candidates.length ? "Escuchá cada pausa y marcá sólo las que quieras retirar."
        : "No se encontraron pausas internas con evidencia suficiente para recortar.";
    for (const box of el("candidates").querySelectorAll("input")) box.disabled = state.busy;
    const original = source ? source.end - source.start : 0;
    const removed = candidates.filter(item => state.checked.has(item.id)).reduce((total, item) => total + item.duration, 0);
    const result = render?.duration ?? Math.max(0, original - removed);
    el("duration").textContent = "Original · " + duration(original) + " · Resultado · " + duration(result);
    el("render").hidden = !candidates.length;
    el("render").disabled = state.busy || !state.checked.size || result < 1 || Boolean(render && render.status !== "failed");
    showResult(state, render);
    watch(state, review, render);
  }

  function watch(state, review, render) {
    clearTimeout(state.timer);
    const epoch = state.pollEpoch = (state.pollEpoch || 0) + 1;
    if (state.busy || !review || !current(state)) return;
    const renderPending = pending.has(render?.status);
    if (!renderPending && !pending.has(review.status)) return;
    const suffix = "/" + review.id + (renderPending ? "/renders/" + render.id : "");
    state.timer = setTimeout(async () => {
      try {
        const item = await request(state, suffix);
        if (!current(state) || state.pollEpoch !== epoch || state.review?.id !== review.id
            || (renderPending && activeRender(state)?.id !== render.id)) return;
        if (renderPending) state.renders.set(planKey(item.pause_ids), item);
        else setReview(state, item);
        reviewStatus(state);
        update(state);
      } catch (error) {
        if (current(state) && state.pollEpoch === epoch && state.review?.id === review.id) {
          activity.mark(el("render-info"));
          advanced.retry("pauses", () => watch(state, state.review, activeRender(state)));
          status(state, "No se pudo actualizar el análisis de pausas. Se muestra el último estado conocido. " + error.message);
        }
      }
    }, 2200);
  }

  function reviewStatus(state) {
    const review = state.review;
    const messages = {queued: "En espera de procesamiento.", running: "Analizando audio.",
      completed: "Resultado disponible.",
      failed: review?.error || "No se pudo analizar esta revisión."};
    status(state, messages[review?.status] || "", pending.has(review?.status) ? "audio" : undefined);
  }

  async function changeSource(key) {
    const state = view;
    if (!state || state.busy) return;
    state.busy = true;
    chooseSource(state, key);
    try {
      const review = state.reviews.find(item => sourceKey(item.source) === key);
      if (review) await loadReview(state, review.id);
      reviewStatus(state);
    } catch (error) {
      status(state, error.message);
    } finally {
      state.busy = false;
      if (current(state)) update(state);
    }
  }

  async function mutate(action) {
    const state = view;
    if (!state || state.busy || el(action).disabled) return;
    state.busy = true;
    update(state);
    const messages = {analyze: "Solicitando el análisis de pausas…", render: "Preparando la vista previa…", approve: "Guardando la variante…"};
    status(state, messages[action], action === "approve" ? "ring" : "audio");
    try {
      const render = activeRender(state);
      const {kind, id, revision, selection} = state.source;
      const reviewPath = "/" + state.review?.id + "/renders";
      const item = action === "analyze" ? await request(state, "", {source: {kind, id, revision, ...(selection ? {selection} : {})}})
        : action === "render" ? await request(state, reviewPath, {pause_ids: [...state.checked]})
          : await request(state, reviewPath + "/" + render.id + "/approve", {});
      if (!current(state)) return;
      if (action === "analyze") setReview(state, item);
      else state.renders.set(planKey(item.pause_ids), item);
      reviewStatus(state);
    } catch (error) {
      status(state, error.message);
    } finally {
      state.busy = false;
      if (current(state)) update(state);
    }
  }

  el("close").addEventListener("click", close);
  dialog.addEventListener("cancel", event => { event.preventDefault(); close(); });
  el("source").addEventListener("change", event => void changeSource(event.target.value));
  el("original").addEventListener("timeupdate", event => {
    if (view?.context && event.target.currentTime >= view.context.end) event.target.pause();
  });
  el("original").addEventListener("play", () => el("preview").pause());
  el("preview").addEventListener("play", () => el("original").pause());
  for (const action of ["analyze", "render", "approve"]) el(action).addEventListener("click", () => void mutate(action));
  el("original-open").addEventListener("click", () => {
    const {id, source} = view;
    close();
    void window.ClipForgeEditorial?.focusSource(id, source);
  });
  el("open").addEventListener("click", () => {
    const {id} = view;
    const saved = activeRender(view)?.saved_export;
    if (!saved) return;
    close();
    void window.ClipForgeEditorial?.focusSource(id, {kind: "export", id: saved.id});
  });

  advanced.register("pauses", dialog, close, () => Boolean(view?.checked.size && !activeRender(view)?.saved_export));
  window.ClipForgePauses = {selectProject, button, open, eligible};
})();
