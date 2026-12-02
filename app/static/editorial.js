"use strict";

(() => {
  const el = id => document.getElementById("editorial-" + id);
  const panel = document.getElementById("editorial");
  if (!panel) return;

  const details = el("details");
  const auth = window.ClipForgeAuth;
  const logos = window.ClipForgeLogos;
  const source = el("source");
  const observesFrames = typeof source.requestVideoFrameCallback === "function";
  const idPattern = /^[a-f0-9]{32}$/;
  const candidatePattern = /^[1-9][0-9]*$/;
  const active = status => ["queued", "running", "validating", "rendering"].includes(status);
  const profiles = {
    "9:16": {width: 1080, height: 1920, label: "Vertical", preview: "11.25rem"},
    "1:1": {width: 1080, height: 1080, label: "Cuadrado", preview: "13rem"},
    "16:9": {width: 1920, height: 1080, label: "Horizontal", preview: "18rem"},
  };
  const framingDefaults = {format: "9:16", framing: "contain", crop_x: 0.5, crop_y: 0.5, crop_zoom: 1};
  let view = null;
  let previewEnd = null;
  let previewSegments = [];
  let frameCallback = null;
  let framingCapture = null;

  function node(tag, value, className) {
    const result = document.createElement(tag);
    if (value !== undefined) result.textContent = value;
    if (className) result.className = className;
    return result;
  }

  function button(value, action) {
    const result = node("button", value, "secondary");
    result.type = "button";
    if (action) result.addEventListener("click", action);
    return result;
  }

  function request(state, suffix, options = {}) {
    return auth.sessionJson("/jobs/" + state.id + suffix, {...options, signal: state.controller.signal});
  }

  function mountEditorTools(form, initial) {
    const controls = [...form.querySelectorAll("button[data-tool]")];
    const panels = [...form.querySelectorAll("[data-editor-tool]")];
    const narrow = matchMedia("(max-width: 680px)");
    function open(tool, reveal = false) {
      for (const control of controls) control.setAttribute("aria-pressed", String(control.dataset.tool === tool));
      for (const panel of panels) {
        panel.toggleAttribute("data-current", panel.dataset.editorTool === tool);
        if (reveal && !narrow.matches && panel.dataset.editorTool === tool) panel.scrollIntoView({block: "nearest"});
      }
    }
    for (const control of controls) control.addEventListener("click", () => open(control.dataset.tool, true));
    form.addEventListener("invalid", event => {
      const panel = event.target.closest("[data-editor-tool]");
      if (panel && !panel.hasAttribute("data-current")) open(panel.dataset.editorTool);
    }, true);
    open(initial);
    return open;
  }
  const advanced = window.ClipForgeAdvanced;
  const draftTool = mountEditorTools(el("draft-form"), "trim");

  function sourcePath(state) {
    return "/jobs/" + state.id + "/source";
  }

  function visible(state) {
    return view === state && details.open;
  }

  const activity = window.ClipForgeActivity;

  function status(state, text, id = "status", kind) {
    if (visible(state)) activity.show(el(id), text, kind);
  }

  function clearTimers(state) {
    clearTimeout(state.runTimer);
    clearTimeout(state.exportTimer);
  }

  function stopPreview() {
    previewEnd = null;
    previewSegments = [];
    source.pause();
  }

  function advancePreview() {
    const next = previewSegments.shift();
    if (!next) {
      stopPreview();
      return;
    }
    previewEnd = next.source_end;
    source.currentTime = next.source_start;
  }

  function updateFrameControls() {
    const available = Boolean(view?.draft && !view.draft.translation_origin && !view.draft.format_origin
      && Number.isFinite(view.frameTime) && !source.seeking);
    el("mark-start").disabled = !available;
    el("mark-end").disabled = !available;
  }

  function resetFrameObservation() {
    if (frameCallback !== null) source.cancelVideoFrameCallback(frameCallback);
    frameCallback = null;
    if (view) view.frameTime = null;
    draftHighlight.frame(null);
    updateFrameControls();
  }

  function observeSourceFrames(state) {
    if (!observesFrames || frameCallback !== null || !visible(state)) return;
    frameCallback = source.requestVideoFrameCallback((_now, frame) => {
      frameCallback = null;
      if (!visible(state)) return;
      state.frameTime = frame.mediaTime;
      updateFrameControls();
      if (!source.seeking) draftHighlight.frame(source.paused ? source.currentTime : frame.mediaTime);
      if (!source.seeking && previewEnd !== null && frame.mediaTime >= previewEnd) advancePreview();
      observeSourceFrames(state);
    });
  }

  function setSearchAvailability(state, canSearch) {
    state.canSearch = canSearch;
    el("heading").textContent = canSearch ? "Buscar momentos por tema" : "Editar y exportar clips";
    el("draft-empty").textContent = canSearch ? "Elige una propuesta para crear un borrador."
      : "Crea un borrador desde «Elegir fragmento del original».";
    for (const part of ["config", "selection", "status"]) el(part).hidden = !canSearch;
    if (!canSearch) {
      clearTimeout(state.runTimer);
      state.runSequence = (state.runSequence || 0) + 1;
      resetConsent();
      el("history").hidden = true;
      el("results").hidden = true;
    }
  }

  function selectJob(job, hasAvailable) {
    const canSearch = job?.status === "completed";
    const eligible = job?.pilot === true && (canSearch || hasAvailable) && idPattern.test(job.id)
      && Number.isFinite(job.media?.duration_seconds) && job.media.duration_seconds >= 1;
    const id = eligible ? job.id : null;
    if ((view?.id ?? null) === id) {
      if (view && view.canSearch !== canSearch) {
        setSearchAvailability(view, canSearch);
        if (canSearch && visible(view)) void loadSearch(view);
      }
      return;
    }
    if (view) {
      clearTimers(view);
      view.controller.abort();
    }
    draftHighlight.sync(null);
    stopPreview();
    resetFrameObservation();
    resetFramingPreview();
    source.removeAttribute("src");
    source.load();
    details.open = false;
    el("selection").reset();
    el("draft-form").reset();
    draftStyles.reset();
    draftLogos.reset();
    logos.show(el("sample").querySelector(".caption-frame"), null);
    for (const name of ["config", "status", "draft-status", "summary", "search-topic", "search-guidance", "search-limit",
      "candidates", "exports", "drafts", "runs", "cues", "transcript-origin", "format-origin"]) {
      el(name).replaceChildren();
    }
    for (const name of ["history", "older-runs", "results", "search-details", "search-guidance", "search-limit", "empty", "retry",
      "draft-label", "drafts", "draft-form", "output"]) el(name).hidden = true;
    el("draft-empty").hidden = false;
    el("draft-fields").disabled = false;
    el("drafts").disabled = false;
    view = id ? {id, duration: job.media.duration_seconds, options: job.options,
      controller: new AbortController()} : null;
    resetConsent();
    if (view) setSearchAvailability(view, canSearch);
    panel.hidden = !view;
  }

  function resetConsent() {
    if (view) view.preview = null;
    el("consent-panel").hidden = true;
    el("consent").checked = false;
    el("run").disabled = true;
    el("payload").replaceChildren();
    el("instructions").replaceChildren();
  }

  function selectionControls(state) {
    const available = state.canSearch && state.config?.configured === true && state.context?.available === true;
    el("preview-button").disabled = !available || state.selectionBusy || state.analysisActive;
    el("brief").disabled = Boolean(state.selectionBusy);
    el("guidance").disabled = Boolean(state.selectionBusy);
    el("max-clips").disabled = Boolean(state.selectionBusy);
    el("retry").disabled = el("preview-button").disabled;
    el("run").disabled = !available || !state.preview || !el("consent").checked || state.selectionBusy || state.analysisActive;
  }

  async function loadAvailability(state) {
    if (!state.canSearch) return;
    state.config = null;
    state.context = null;
    selectionControls(state);
    try {
      const config = await auth.json("/ai/config", {signal: state.controller.signal});
      if (!visible(state) || !state.canSearch) return;
      const context = config.configured === true ? await request(state, "/selections/context") : null;
      if (!visible(state) || !state.canSearch) return;
      state.config = config;
      state.context = context;
      const available = config.configured === true
        ? [config.provider, config.model].filter(Boolean).join(" · ")
        : (config.reason || "La selección por IA no está disponible en este momento.");
      el("config").textContent = context && !context.available
        ? [available, context.note || "Este trabajo no tiene una transcripción utilizable."].join(" ")
        : available;
      selectionControls(state);
    } catch (error) {
      if (visible(state)) el("config").textContent = "No se pudo consultar la selección por IA. " + error.message;
    }
  }

  async function prepareSelection(retryOf) {
    const state = view;
    const topic = el("brief").value.trim();
    const instructions = el("guidance").value.trim();
    if (!state?.canSearch || el("preview-button").disabled) return;
    if (!topic) {
      status(state, "Escribí un tema para preparar la búsqueda.");
      return;
    }
    resetConsent();
    state.selectionBusy = true;
    selectionControls(state);
    status(state, "Preparando la revisión.", "status", "ring");
    try {
      const result = await request(state, "/selections/preview", auth.payload({
        mode: "llm", topic, instructions, max_clips: Number(el("max-clips").value), min_seconds: 20, max_seconds: 60,
        window_start: 0, window_end: null,
      }));
      if (!visible(state) || !state.canSearch) return;
      const id = Array.from(crypto.getRandomValues(new Uint8Array(16)),
        byte => byte.toString(16).padStart(2, "0")).join("");
      state.preview = {id, token: result.preview_token, spec: result.spec, retryOf};
      const provider = result.provider;
      el("destination").textContent = [provider?.provider, provider?.model, provider?.destination,
        result.eligible_range_count + " intervalos candidatos",
        result.budget?.provider_calls && result.budget.provider_calls + " solicitudes previstas",
      ].filter(Boolean).join(" · ");
      el("payload").textContent = JSON.stringify(result.payload_text, null, 2);
      el("instructions").textContent = result.system_instructions || "";
      el("consent-panel").hidden = false;
      if (retryOf) el("consent-panel").scrollIntoView({block: "nearest"});
      status(state, "Ya podés revisar el contenido que se enviará.");
    } catch (error) {
      status(state, error.message);
    } finally {
      state.selectionBusy = false;
      if (visible(state)) selectionControls(state);
    }
  }

  async function beginSelection() {
    const state = view;
    if (!state?.canSearch || el("run").disabled) return;
    const preview = state.preview;
    state.selectionBusy = true;
    selectionControls(state);
    try {
      const sending = request(state, "/selections", auth.payload({
        ...preview.spec, preview_token: preview.token, request_id: preview.id, consent: true,
        ...(preview.retryOf ? {retry_of: preview.retryOf} : {}),
      }));
      status(state, "Solicitando propuestas.", "status", "ai");
      const item = await sending;
      if (!visible(state) || !state.canSearch) return;
      resetConsent();
      state.runId = item.id;
      await loadRuns(state);
    } catch (error) {
      if (error.status === 409) resetConsent();
      const guidance = !error.status || error.status >= 500
        ? " Podés actualizar el historial o volver a pulsar el botón para consultar la misma solicitud." : "";
      status(state, error.message + guidance);
    } finally {
      state.selectionBusy = false;
      if (visible(state)) selectionControls(state);
    }
  }

  function runLabel(item) {
    const date = new Date(item.created_at * 1000);
    const label = Number.isFinite(date.getTime()) ? date.toLocaleString() : item.id.slice(0, 8);
    const phase = item.outcome === "no_matches" ? "Sin coincidencias"
      : item.status === "completed" ? "Completado" : item.status === "failed" ? "Fallido" : "En curso";
    return [item.spec?.topic || item.spec?.brief, label, phase].filter(Boolean).join(" · ");
  }

  async function loadRuns(state) {
    if (!state.canSearch) return;
    clearTimeout(state.runTimer);
    const sequence = (state.runSequence || 0) + 1;
    state.runSequence = sequence;
    try {
      const pageSize = 50;
      let result = await request(state, "/selections?limit=" + pageSize);
      const analyses = new Map(result.analyses.map(item => [item.id, item]));
      for (let page = 1; result.has_more && page < (state.historyPages || 1); page++) {
        if (!visible(state) || sequence !== state.runSequence) return;
        result = await request(state, "/selections?limit=" + pageSize + "&offset=" + page * pageSize);
        for (const item of result.analyses) analyses.set(item.id, item);
      }
      if (!visible(state) || sequence !== state.runSequence) return;
      const runs = [...analyses.values()].filter(item => idPattern.test(item.id) && item.mode === "llm");
      if (state.run?.id === state.runId && state.run?.mode === "llm" && !runs.some(run => run.id === state.runId)) {
        runs.push(state.run);
      }
      state.analysisActive = runs.some(item => active(item.status));
      el("history").hidden = !runs.length;
      el("older-runs").hidden = !result.has_more;
      el("older-runs").disabled = false;
      el("runs").replaceChildren(...runs.map(item => new Option(runLabel(item), item.id)));
      if (runs.length) {
        const item = runs.find(run => run.id === state.runId) ?? runs[0];
        state.runId = item.id;
        el("runs").value = item.id;
        await loadRun(state, item.id, sequence);
      }
      if (visible(state) && sequence === state.runSequence) selectionControls(state);
    } catch (error) {
      if (visible(state) && sequence === state.runSequence) {
        el("older-runs").disabled = false;
        status(state, "No se pudo actualizar el análisis. Usa «Actualizar análisis» para recuperar el estado. " + error.message);
      }
    }
  }

  async function loadRun(state, runId, sequence) {
    try {
      const item = await request(state, "/selections/" + runId);
      if (!visible(state) || sequence !== state.runSequence || runId !== state.runId) return;
      state.run = item;
      el("results").hidden = false;
      const topic = item.spec?.topic || item.spec?.brief;
      const guidance = item.spec?.instructions;
      const limit = item.spec?.max_clips;
      el("search-details").hidden = !topic;
      el("search-topic").textContent = topic ? "Tema buscado · " + topic : "";
      el("search-guidance").hidden = !guidance;
      el("search-guidance").textContent = guidance ? "Instrucciones adicionales · " + guidance : "";
      el("search-limit").hidden = !limit;
      el("search-limit").textContent = limit ? "Máximo de propuestas · " + limit : "";
      const summary = [item.provider, item.model].filter(Boolean).join(" · ");
      const noMatches = item.status === "completed" && item.outcome === "no_matches";
      el("empty").hidden = !noMatches;
      el("retry").hidden = item.status !== "failed" || !item.retryable;
      el("summary").textContent = [summary, item.summary, item.error, ...(item.warnings || [])]
        .filter(Boolean).join("\n");
      el("candidates").replaceChildren(...(item.candidates || [])
        .filter(candidate => candidatePattern.test(candidate.id))
        .map(candidate => candidateCard(state, item, candidate)));
      if (noMatches) {
        status(state, "Búsqueda completada.");
      } else if (item.status === "completed") {
        status(state, item.candidates?.length ? "Propuestas guardadas." : "El análisis terminó sin propuestas válidas.");
      } else if (item.status === "failed") {
        status(state, "El análisis no se completó. Revisá el detalle del error.");
      } else {
        status(state, "Análisis en curso. Puedes retomarlo desde este trabajo.", "status", active(item.status) ? "ai" : undefined);
      }
      if (state.analysisActive || active(item.status)) {
        state.runTimer = setTimeout(() => loadRuns(state), 2500);
      }
      return item;
    } catch (error) {
      if (sequence === state.runSequence && runId === state.runId) {
        status(state, "No se pudo actualizar el análisis. Usa «Actualizar análisis» para recuperar el estado. " + error.message);
      }
    }
  }

  function sourceTime(seconds) {
    const millis = Math.round(seconds * 1000);
    const minutes = String(Math.floor(millis / 60_000)).padStart(2, "0");
    const wholeSeconds = String(Math.floor(millis / 1000) % 60).padStart(2, "0");
    const fraction = String(millis % 1000).padStart(3, "0").replace(/0+$/, "");
    return minutes + ":" + wholeSeconds + (fraction ? "." + fraction : "");
  }

  function candidateCard(state, item, candidate) {
    const card = node("article", undefined, "beta-clip");
    const {id, range_id: rangeId, start, end} = candidate;
    if (rangeId) card.dataset.rangeId = rangeId;
    card.dataset.candidateId = id;
    card.dataset.start = start;
    card.dataset.end = end;
    card.append(node("h3", candidate.title),
      node("p", sourceTime(start) + "–" + sourceTime(end) + " del original", "editorial-interval muted"));
    if (candidate.reason) {
      const reason = node("div", undefined, "editorial-reason");
      reason.append(node("strong", "Por qué coincide según la IA"), node("p", candidate.reason));
      card.append(reason);
    }
    const excerpt = candidate.evidence?.text || candidate.transcript_excerpt;
    if (excerpt) {
      const evidence = node("figure", undefined, "editorial-evidence");
      const cue = candidate.evidence;
      const label = cue ? "Transcripción guardada · " + sourceTime(cue.start) + "–" + sourceTime(cue.end)
        : "Transcripción guardada";
      evidence.append(node("figcaption", label, "muted"), node("blockquote", excerpt));
      if (cue?.truncated) evidence.append(node("p", "Extracto parcial.", "muted"));
      card.append(evidence);
    }
    if (candidate.context_before || candidate.context_after) {
      const context = node("details");
      context.append(node("summary", "Contexto"));
      if (candidate.context_before) context.append(node("p", "Antes · " + candidate.context_before));
      if (candidate.context_after) context.append(node("p", "Después · " + candidate.context_after));
      card.append(context);
    }
    const actions = node("div", undefined, "actions");
    actions.append(
      button("Reproducir intervalo", () => playRange(state, start, end).catch(error => status(state, error.message))),
      button("Crear / abrir borrador", event => createDraft(state, item.id, id, event.currentTarget)),
    );
    card.append(actions);
    return card;
  }

  async function playRange(state, start, end, remaining = []) {
    if (!visible(state)) return;
    source.scrollIntoView({block: "nearest"});
    previewSegments = remaining;
    previewEnd = end;
    source.currentTime = start;
    await source.play();
  }

  function setDraftBusy(state, busy) {
    state.draftBusy = busy;
    if (view === state) {
      el("draft-fields").disabled = busy;
      el("drafts").disabled = busy;
      el("advanced-tools").disabled = busy;
      el("save").disabled = busy;
      el("export").disabled = busy;
    }
  }

  function showProjectSection(state, hash) {
    document.dispatchEvent(new CustomEvent("clipforge-project-section", {detail: {id: state.id, hash}}));
  }

  function focusDraft(state) {
    showProjectSection(state, "#editorial");
    el("identity").focus();
  }

  async function createDraft(state, runId, candidateId, control) {
    if (!visible(state) || state.draftBusy) return;
    const current = state.draft;
    if (current && !formMatches(current) && !window.confirm("¿Descartar los cambios sin guardar del borrador?")) return;
    control.disabled = true;
    setDraftBusy(state, true);
    try {
      const item = await request(state, "/selections/" + runId + "/candidates/" + candidateId + "/draft", auth.payload({}));
      if (!visible(state)) return;
      mountDraft(state, item);
      await loadDrafts(state);
      if (visible(state)) focusDraft(state);
      status(state, "Borrador listo para editar.", "draft-status");
    } catch (error) {
      status(state, error.message);
    } finally {
      setDraftBusy(state, false);
      control.disabled = false;
    }
  }

  async function openNewDraft(id, create) {
    const state = view;
    if (state?.id !== id || state.draftBusy) return false;
    if (state.draft && !formMatches(state.draft)
      && !window.confirm("¿Descartar los cambios sin guardar del borrador?")) return false;
    setDraftBusy(state, true);
    const openedForDraft = !details.open;
    if (openedForDraft) state.draftTogglePending = true;
    details.open = true;
    let listedDrafts = false;
    try {
      const item = await create(state);
      if (!item || !visible(state)) return false;
      mountDraft(state, item);
      focusDraft(state);
      listedDrafts = true;
      await loadDrafts(state);
      if (!visible(state)) return;
      status(state, "Borrador listo para editar.", "draft-status");
      return true;
    } catch (error) {
      status(state, error.message, "draft-status");
      throw error;
    } finally {
      setDraftBusy(state, false);
      if (openedForDraft && visible(state)) void loadPanel(state, !listedDrafts);
    }
  }

  function createManualDraft(id, range) {
    return openNewDraft(id, async state => {
      const options = await request(state, "/editor/range", auth.payload(range));
      if (!visible(state)) return null;
      const body = auth.payload({
        title: "Fragmento manual", start: options.start, end: options.end,
        options: {...state.options, burn_subtitles: false}, cues: options.cues,
      });
      body.headers["Idempotency-Key"] = "manual-draft-" + id + "-"
        + Math.round(options.start * 1000) + "-" + Math.round(options.end * 1000);
      return request(state, "/drafts", body);
    });
  }

  function createClipDraft(id, file, clip, caption, title) {
    return openNewDraft(id, state => {
      const body = auth.payload({
        title, clip_file: file, start: caption.start, end: caption.end,
        options: {...state.options, ...clip.options, ...caption.style}, cues: caption.cues, logo: caption.logo ?? null,
      });
      body.headers["Idempotency-Key"] = "automatic-draft-" + id + "-" + file + "-" + caption.revision;
      return request(state, "/drafts", body);
    });
  }

  function createTranscriptDraft(id, selection, key) {
    return openNewDraft(id, state => {
      const body = auth.payload(selection);
      body.headers["Idempotency-Key"] = key;
      return request(state, "/transcript-selection/drafts", body);
    });
  }

  function openTranslationDraft(id, draftId) {
    if (!idPattern.test(draftId)) return false;
    return openNewDraft(id, state => request(state, "/drafts/" + draftId));
  }

  function formatLabel(value) {
    const format = Object.hasOwn(profiles, value) ? value : framingDefaults.format;
    const {label, width, height} = profiles[format];
    return label + " " + format + " · " + width + " × " + height;
  }

  async function openFormat(id, sourceId, revision, control) {
    if (view?.id !== id || !idPattern.test(sourceId) || !Number.isSafeInteger(revision) || revision < 1) return;
    if (view.draftBusy) return;
    try {
      const opened = await openNewDraft(id, state => {
        activity.mark(control, "ring");
        status(state, "Preparando el cambio de formato…", "draft-status");
        return request(state, "/exports/" + sourceId + "/format-draft", auth.payload({revision}));
      });
      if (opened) el("format").focus({preventScroll: true});
    } catch {
      // The editor reports the request error in its status region.
    } finally {
      activity.mark(control);
    }
  }

  function formatButton(id, item) {
    const [kind, sourceId, rawRevision] = item.archive_selection?.split(":") || [];
    const revision = Number(rawRevision);
    if (view?.id !== id || item.status !== "completed" || kind !== "export" || sourceId !== item.id || !idPattern.test(sourceId)
      || !Number.isSafeInteger(revision) || revision < 1) return null;
    const action = button("Cambiar formato", () => void openFormat(id, sourceId, revision, action));
    action.dataset.changeFormat = item.id;
    return action;
  }

  async function openTranslationSource() {
    const state = view;
    const source = state?.draft?.translation_origin?.source;
    if (!source || state.draftBusy) return;
    if (source.kind === "draft") {
      await openDraft(state, source.id);
      if (state.draft.id === source.id && state.draft.revision !== source.revision) {
        status(state, "Abriste la revisión actual del borrador original.", "draft-status");
      }
      return;
    }
    const cards = source.kind === "automatic" ? document.getElementById("clip-list") : el("exports");
    if (source.kind === "export") await loadExports(state);
    if (!visible(state)) return;
    const card = [...cards.children].find(element => (element.dataset.exportId || element.dataset.clipFile) === source.id);
    if (card) {
      showProjectSection(state, source.kind === "automatic" ? "#project-clips" : "#editorial");
      card.scrollIntoView({block: "nearest"});
      card.querySelector("button[data-subtitle-translation]")?.focus({preventScroll: true});
    } else if (source.kind === "export") {
      window.ClipForgeMvp?.focusExport(state.id, source.id);
    }
  }

  async function focusSource(id, source, selector = "[data-pause-settings], [data-pause-review], a") {
    const state = view;
    if (!source) return;
    if (state?.id !== id) {
      if (source.kind === "export") window.ClipForgeMvp?.focusExport(id, source.id, selector);
      return;
    }
    if (source.kind === "draft") {
      try {
        if (await openTranslationDraft(id, source.id) && state.draft.revision !== source.revision) {
          status(state, "Abriste la revisión actual del borrador original.", "draft-status");
        }
      } catch {
        // The existing editor shows the error.
      }
      return;
    }
    if (source.kind === "export") {
      details.open = true;
      await loadExports(state);
      if (!visible(state)) return;
    }
    const group = source.kind === "automatic" ? document.getElementById("clip-list") : el("exports");
    const card = [...group.children].find(item => (item.dataset.exportId || item.dataset.clipFile) === source.id);
    if (card) {
      showProjectSection(state, source.kind === "automatic" ? "#project-clips" : "#editorial");
      card.scrollIntoView({block: "nearest"});
      (card.querySelector(selector) || card.querySelector("a"))?.focus({preventScroll: true});
    } else if (source.kind === "export") {
      window.ClipForgeMvp?.focusExport(state.id, source.id, selector);
    }
  }

  function draftOption(item) {
    return new Option(item.title + " · revisión " + item.revision + " · " + item.id.slice(0, 8), item.id);
  }

  async function loadDrafts(state, restore = false) {
    try {
      const result = await request(state, "/drafts?limit=100");
      if (!visible(state)) return;
      const drafts = result.drafts.filter(item => idPattern.test(item.id));
      if (state.draft && !drafts.some(item => item.id === state.draft.id)) drafts.push(state.draft);
      el("draft-empty").hidden = Boolean(drafts.length);
      el("draft-label").hidden = !drafts.length;
      el("drafts").hidden = !drafts.length;
      el("drafts").replaceChildren(new Option("Elegir un borrador", ""), ...drafts.map(draftOption));
      if (state.draft) el("drafts").value = state.draft.id;
      if (restore && !state.draft && drafts.length) await openDraft(state, drafts[0].id);
    } catch (error) {
      status(state, error.message, "draft-status");
    }
  }

  async function openDraft(state, id) {
    if (!idPattern.test(id) || state.draftBusy) return;
    if (state.draft && !formMatches(state.draft) && !window.confirm("¿Descartar los cambios sin guardar del borrador?")) {
      el("drafts").value = state.draft.id;
      return;
    }
    setDraftBusy(state, true);
    try {
      const item = await request(state, "/drafts/" + id);
      if (!visible(state)) return;
      mountDraft(state, item);
      status(state, "", "draft-status");
    } catch (error) {
      if (visible(state)) el("drafts").value = state.draft?.id ?? "";
      status(state, error.message, "draft-status");
    } finally {
      setDraftBusy(state, false);
    }
  }

  function cueInput(label, name, value, duration) {
    const container = node("label", label);
    const input = node(name === "text" ? "textarea" : "input");
    input.value = value;
    input.dataset.field = name;
    input.required = true;
    if (name === "text") {
      input.className = "caption-text";
      input.maxLength = 500;
      input.rows = 2;
    } else {
      input.type = "number";
      input.step = "0.001";
      input.min = name === "start" ? 0 : 0.001;
      input.max = duration;
    }
    container.append(input);
    return container;
  }

  function cueRow(cue, duration, onChange) {
    const row = node("div", undefined, "editorial-cue");
    const times = node("div", undefined, "mvp-range");
    times.append(cueInput("Inicio desde el recorte (s)", "start", cue.start, duration),
      cueInput("Fin desde el recorte (s)", "end", cue.end, duration));
    row.append(times, cueInput("Texto del subtítulo", "text", cue.text),
      button("Quitar subtítulo", () => {
        const neighbor = row.nextElementSibling ?? row.previousElementSibling;
        row.remove();
        neighbor?.querySelector(".caption-text")?.focus();
        onChange();
      }));
    return row;
  }

  function readCues(container = el("cues")) {
    return [...container.querySelectorAll(".editorial-cue")].map(row => ({
      start: row.querySelector('[data-field="start"]').valueAsNumber,
      end: row.querySelector('[data-field="end"]').valueAsNumber,
      text: row.querySelector('[data-field="text"]').value,
    }));
  }

  function addCue(container, duration, onChange) {
    const cues = readCues(container);
    if (cues.length >= 400) return false;
    const start = cues.at(-1)?.end || 0;
    const end = Math.min(duration, start + 2);
    if (end - start < .04) return false;
    const row = cueRow({start, end, text: ""}, duration, onChange);
    container.append(row);
    row.querySelector("textarea").focus();
    onChange();
    return true;
  }

  function trackCaptionCue(container, onChange) {
    container.addEventListener("focusin", event => {
      const row = event.target.closest(".editorial-cue");
      if (!row) return;
      container.querySelector("[data-preview]")?.removeAttribute("data-preview");
      row.dataset.preview = "";
      onChange();
    });
  }

  function replaceCueRows(container, rows, keepSelection) {
    const selected = [...container.children].findIndex(row => row.hasAttribute("data-preview"));
    if (keepSelection && rows[selected]) rows[selected].dataset.preview = "";
    container.replaceChildren(...rows);
  }

  function mountCaptionStyles(prefix, scope) {
    const panel = document.getElementById(prefix);
    const template = document.getElementById("caption-styles-controls");
    panel.append(template.content.cloneNode(true));
    const fields = Object.fromEntries([...panel.querySelectorAll("[data-style-field]")]
      .map(field => [field.dataset.styleField, field]));
    const actions = Object.fromEntries([...panel.querySelectorAll("[data-style-action]")]
      .map(button => [button.dataset.styleAction, button]));
    for (const [key, field] of Object.entries(fields)) field.id = prefix + "-" + key;
    actions["apply-all"].hidden = !scope.applyAll;

    const path = "/caption-styles";
    let styles = [];
    let version = 0;
    let loaded = false;
    let busy = false;
    let pendingRefresh = false;
    let creatingFromAppearance = false;

    const selected = () => styles.find(item => item.id === fields.select.value);
    const show = text => { fields.status.textContent = text; };

    function updateControls() {
      const item = selected();
      const enabled = loaded && !busy;
      scope.createButton.disabled = busy;
      for (const name of ["select", "name", "font"]) fields[name].disabled = !enabled;
      for (const [name, button] of Object.entries(actions)) {
        button.disabled = !enabled || (name !== "create" && !item);
      }
      actions["apply-all"].hidden = !scope.applyAll || !scope.canApplyAll();
      actions.default.textContent = item?.is_default ? "Quitar predeterminado" : "Usar en trabajos nuevos";
    }

    function selectStyle() {
      const item = selected();
      fields.name.value = item?.name ?? "";
      if (item) fields.font.value = item.font;
      updateControls();
    }

    function focusNewStyle() {
      fields.select.value = "";
      selectStyle();
      fields.name.focus();
    }

    async function refresh(expectedVersion, preferred = null, preserveDraft = false) {
      const data = await auth.json(path);
      if (expectedVersion !== version) return;
      if (!Array.isArray(data.styles) || !Array.isArray(data.fonts) || !data.fonts.length) {
        throw new Error("No se pudieron comprobar los estilos disponibles.");
      }
      const font = fields.font.value;
      styles = data.styles;
      fields.font.replaceChildren(...data.fonts.map(font => new Option(font.label, font.id)));
      fields.select.replaceChildren(new Option("Elegir un estilo", ""), ...styles.map(item =>
        new Option(item.name + (item.is_default ? " · predeterminado" : ""), item.id)));
      const snapshot = scope.snapshot();
      fields.select.value = preferred ?? (styles.find(item =>
        item.id === snapshot?.id && item.revision === snapshot.revision)?.id ?? "");
      loaded = true;
      if (preserveDraft && selected()?.id === preferred) {
        if (data.fonts.some(item => item.id === font)) fields.font.value = font;
        updateControls();
      } else selectStyle();
    }

    function stylePayload(value) {
      const keys = ["subtitle_font_size", "subtitle_color", "subtitle_position", "subtitle_outline",
        "subtitle_outline_color", "subtitle_margin_v", "subtitle_shadow",
        "subtitle_highlight_enabled", "subtitle_highlight_color"];
      return Object.fromEntries(keys.map(key => [key, value[key]]));
    }

    function write(url, method, data) {
      return auth.json(url, {...auth.payload(data), method});
    }

    async function changeCatalog(action, item, expectedVersion) {
      const itemPath = path + "/" + item?.id;
      if (action === "remove") {
        if (!window.confirm("¿Eliminar «" + item.name
          + "»? Los clips y las exportaciones anteriores conservarán su estilo.")) return;
        await auth.json(itemPath + "?revision=" + item.revision, {method: "DELETE"});
        await refresh(expectedVersion, "");
        if (expectedVersion === version) show("Estilo eliminado.");
        return;
      }
      if (action === "default") {
        await write(path + "/default", "PUT", item.is_default ? {id: null} : {id: item.id, revision: item.revision});
        await refresh(expectedVersion, item.id);
        if (expectedVersion === version) {
          show(item.is_default ? "Predeterminado quitado." : "Estilo predeterminado para trabajos nuevos.");
        }
        return;
      }
      const name = fields.name.value.trim();
      if (action !== "rename" && !scope.validateLogo()) return;
      const style = action === "rename" ? item.style : scope.style();
      if (!style) return;
      const body = {name, font: action === "rename" ? item.font : fields.font.value, style: stylePayload(style),
        logo: action === "rename" ? item.logo ?? null : scope.logo()};
      const creating = action === "create";
      const result = creating ? await write(path, "POST", body)
        : await write(itemPath, "PUT", {...body, revision: item.revision});
      await refresh(expectedVersion, creating ? result.id : item.id);
      if (expectedVersion === version) show(creating ? "Estilo guardado." : "Estilo actualizado.");
    }

    async function run(action, background = false) {
      if (busy || (!loaded && action !== "load")) return;
      const item = selected();
      if (!item && !["load", "create"].includes(action)) return;
      if (["create", "update", "rename"].includes(action) && !fields.name.value.trim()) {
        show("Escribe un nombre para el estilo.");
        fields.name.focus();
        return;
      }
      const expectedVersion = version;
      let focusName = false;
      busy = true;
      if (!background) show("");
      updateControls();
      try {
        if (action === "load") {
          const creating = creatingFromAppearance;
          await refresh(expectedVersion, creating ? "" : item?.id ?? null, background);
          if (creating && expectedVersion === version && panel.open) {
            creatingFromAppearance = false;
            focusName = true;
          }
        } else if (action === "apply" || action === "apply-all") {
          const applied = await (action === "apply" ? scope.apply(item) : scope.applyAll(item));
          if (applied && expectedVersion === version) show("Estilo aplicado.");
        } else {
          await changeCatalog(action, item, expectedVersion);
        }
      } catch (error) {
        if (expectedVersion === version && (!background || !fields.status.textContent)) show(error.message);
      } finally {
        if (expectedVersion === version) {
          busy = false;
          updateControls();
          if (focusName) focusNewStyle();
          if (pendingRefresh) {
            pendingRefresh = false;
            if (panel.open) void run("load", true);
          }
        }
      }
    }

    panel.addEventListener("toggle", () => {
      if (panel.open) void run("load");
    });
    scope.createButton.addEventListener("click", () => {
      if (panel.open && loaded) {
        focusNewStyle();
        return;
      }
      creatingFromAppearance = true;
      if (panel.open) void run("load");
      else panel.open = true;
    });
    document.addEventListener("clipforge-logo-retired", () => {
      if (!panel.open) return;
      if (busy) pendingRefresh = true;
      else void run("load", true);
    });
    fields.select.addEventListener("change", selectStyle);
    fields.name.addEventListener("keydown", event => {
      if (event.key === "Enter") event.preventDefault();
    });
    for (const [name, button] of Object.entries(actions)) button.addEventListener("click", () => run(name));
    updateControls();
    return {
      reset() {
        version += 1;
        panel.open = false;
        styles = [];
        loaded = false;
        busy = false;
        pendingRefresh = false;
        creatingFromAppearance = false;
        fields.select.replaceChildren();
        fields.font.replaceChildren();
        fields.name.value = "";
        show("");
        updateControls();
      },
    };
  }

  const hexColorPattern = /^#[0-9a-f]{6}$/i;
  const defaultHighlightColor = "#FFFF00";

  function showColorValidation(field, name = "color") {
    const hex = field(name + "-hex");
    const error = field(name + "-error");
    const valid = hexColorPattern.test(hex.value);
    hex.setCustomValidity(valid ? "" : error.textContent);
    if (valid) hex.removeAttribute("aria-invalid");
    else hex.setAttribute("aria-invalid", "true");
    error.hidden = valid;
    return valid;
  }

  function mountColorControls(field, onChange, name = "color") {
    const picker = field(name);
    const hex = field(name + "-hex");
    const fromPicker = () => {
      const color = picker.value.toUpperCase();
      const changed = color !== hex.value;
      hex.value = color;
      showColorValidation(field, name);
      return changed;
    };
    const fromHex = () => {
      if (!showColorValidation(field, name)) return false;
      const color = hex.value.toLowerCase();
      const changed = color !== picker.value;
      picker.value = color;
      return changed;
    };
    // Field listeners run before the form's input listener redraws. Some
    // native pickers commit a new value with only a change event.
    picker.addEventListener("input", fromPicker);
    picker.addEventListener("change", () => { if (fromPicker()) onChange(); });
    hex.addEventListener("input", fromHex);
    function commitHex() {
      const changed = fromHex();
      if (hex.validity.valid) hex.value = picker.value.toUpperCase();
      if (changed) onChange();
    }
    hex.addEventListener("change", commitHex);
    hex.addEventListener("keydown", event => {
      if (event.key !== "Enter") return;
      event.preventDefault();
      commitHex();
      hex.reportValidity();
    });
  }

  function highlightControls(field) {
    const enabled = field("highlight-enabled").checked;
    field("highlight-colors").hidden = !enabled;
    field("highlight-color").disabled = !enabled;
    field("highlight-color-hex").disabled = !enabled;
  }

  function mountHighlightControls(field, onChange) {
    mountColorControls(field, onChange, "highlight-color");
    field("highlight-enabled").addEventListener("input", () => highlightControls(field));
  }

  function styleControls(field, options) {
    return {...options, burn_subtitles: field("burn").checked,
      subtitle_font_size: field("size").valueAsNumber, subtitle_color: field("color").value.toUpperCase(),
      subtitle_position: field("position").value, subtitle_outline: field("edge").valueAsNumber,
      subtitle_highlight_enabled: field("highlight-enabled").checked,
      subtitle_highlight_color: field("highlight-color").value.toUpperCase()};
  }

  function fillStyleControls(field, style) {
    field("burn").checked = style.burn_subtitles === true;
    field("size").value = style.subtitle_font_size ?? 52;
    const color = style.subtitle_color ?? "#ffffff";
    field("color").value = color.toLowerCase();
    field("color-hex").value = field("color").value.toUpperCase();
    showColorValidation(field);
    field("position").value = style.subtitle_position ?? "bottom";
    field("edge").value = style.subtitle_outline ?? 3;
    field("highlight-enabled").checked = style.subtitle_highlight_enabled === true;
    field("highlight-color").value = (style.subtitle_highlight_color ?? defaultHighlightColor).toLowerCase();
    field("highlight-color-hex").value = field("highlight-color").value.toUpperCase();
    showColorValidation(field, "highlight-color");
    highlightControls(field);
  }

  function editorStyle(field, options) {
    if (!["size", "edge", "color-hex", "highlight-color-hex"].every(name => field(name).reportValidity())) return null;
    return styleControls(field, options);
  }

  function renderCaptionWords(span, text, cue, time) {
    if (span.highlightCue !== cue || span.textContent !== text) {
      span.highlightCue = cue;
      span.textContent = text;
      if (cue?.words.length) {
        const letters = Array.from(text);
        const children = document.createDocumentFragment();
        let cursor = 0;
        for (const word of cue.words) {
          children.append(letters.slice(cursor, word.offset_start).join(""));
          const marked = node("span", letters.slice(word.offset_start, word.offset_end).join(""));
          marked.dataset.captionWord = word.id;
          children.append(marked);
          cursor = word.offset_end;
        }
        children.append(letters.slice(cursor).join(""));
        span.replaceChildren(children);
      }
    }
    const activeWord = time === null ? null : cue?.words.find(word => word.start <= time && time < word.end);
    for (const word of span.querySelectorAll("[data-caption-word]")) {
      if (word.dataset.captionWord === activeWord?.id) word.dataset.active = "true";
      else delete word.dataset.active;
    }
  }

  function paintCaptionFrame(frame, style, profile, text, cue = null, time = null) {
    let span = frame.querySelector(":scope > span");
    if (Boolean(span.highlightCue?.words.length) !== Boolean(cue?.words.length)) {
      // Chromium can retain an empty layout box after replacing inline word spans with plain text.
      const replacement = node("span");
      replacement.className = span.className;
      span.replaceWith(replacement);
      span = replacement;
    }
    span.hidden = text === null;
    if (text === null) {
      renderCaptionWords(span, "", null, null);
      return;
    }
    const units = value => `calc(${value} / ${profile.width} * 100cqw)`;
    frame.dataset.position = style.subtitle_position;
    frame.style.setProperty("--caption-inset", units(95));
    renderCaptionWords(span, text, cue, time);
    span.style.color = style.subtitle_color;
    span.style.setProperty("--caption-highlight", style.subtitle_highlight_color ?? defaultHighlightColor);
    // ASS font size measures the font's ascent plus descent. CSS measures its em square.
    span.style.fontSize = units((style.subtitle_font_size || 52) * 2048 / 2384);
    span.style.setProperty("--caption-margin", units(Math.round((style.subtitle_margin_v ?? 230) * profile.height / 1920)));
    span.style.webkitTextStrokeWidth = units((style.subtitle_outline ?? 3) * 2);
    span.style.webkitTextStrokeColor = style.subtitle_outline_color ?? "#201510";
    const shadow = style.subtitle_shadow ?? 1;
    span.style.textShadow = shadow ? `${units(shadow)} ${units(shadow)} rgb(0 0 0 / 50%)` : "none";
  }

  function showCaptionSample(sample, container, style, logo = null, showUnburned = true, timing = null) {
    const row = timing?.index != null ? container.children[timing.index]
      : container.querySelector("[data-preview]") ?? container.firstElementChild;
    const frame = sample.querySelector(".caption-frame");
    const showText = Boolean(row && (style.burn_subtitles || showUnburned));
    const index = showText ? [...container.children].indexOf(row) : -1;
    const cue = timing?.rows[index] || null;
    const profile = Object.hasOwn(profiles, style.format) ? profiles[style.format] : profiles["9:16"];
    sample.hidden = !showText && !logo;
    sample.querySelector(".caption-export-note").hidden = !showText || style.burn_subtitles;
    sample.querySelector("h4").textContent = logo ? (showText ? "Vista previa del subtítulo y logo" : "Vista previa del logo")
      : "Vista previa del subtítulo";
    frame.style.setProperty("--caption-aspect", profile.width + " / " + profile.height);
    frame.style.setProperty("--caption-preview-width", profile.preview);
    logos.show(frame, logo, profile.width);
    const text = showText ? (cue?.text ?? row.querySelector(".caption-text").value) : null;
    paintCaptionFrame(frame, style, profile, text, cue, timing?.time ?? null);
  }

  function mountCaptionHighlight(field, player, redraw, {observeFrames = true} = {}) {
    const notice = field("highlight-status");
    const prepareButton = field("highlight-prepare");
    let context = null;
    let key = null;
    let result = null;
    let error = "";
    let requestController;
    let timer;
    let preparing = false;
    let mediaTime = null;
    let frameId = null;
    let lastPaint = null;
    const fallbackReasons = {
      not_prepared: "Este proyecto todavía no tiene marcas por palabra. Se usará el color base.",
      failed: "No se pudieron comprobar las marcas por palabra. Se usará el color base.",
      alignment_changed: "Las marcas de la versión guardada ya no están disponibles. Se usará el color base.",
      unmatched_cues: "No hay marcas que coincidan con estos subtítulos. Se usará el color base.",
    };

    function showStatus(frame) {
      const alignment = result?.alignment_status;
      const pending = alignment === "queued" || alignment === "running";
      const retry = alignment === "failed" && result.retryable;
      prepareButton.hidden = !context?.enabled || !(alignment === "not_prepared" || retry);
      prepareButton.textContent = retry ? "Reintentar preparación por palabra" : "Preparar marcas por palabra";
      prepareButton.disabled = preparing;
      notice.hidden = !context?.enabled;
      const version = result?.version;
      if (notice.dataset.timing !== (result?.timing || "")) notice.dataset.timing = result?.timing || "";
      if (notice.dataset.version !== (version || "")) notice.dataset.version = version || "";
      let message = error || context?.hint || "";
      if (context?.enabled && !message) {
        if (pending) message = "Se están preparando las marcas por palabra. Mientras tanto, se usa el color base.";
        else if (result?.status === "ready") message = "Marcas por palabra verificadas.";
        else if (result?.status === "partial") {
          message = frame?.index >= 0 && !frame.rows[frame.index]?.words.length
            ? "Este subtítulo se mostrará con su color base."
            : "Los subtítulos sin marcas que coincidan con el texto usarán su color base.";
        } else if (result?.status === "unavailable") {
          message = fallbackReasons[result.reason] || fallbackReasons.unmatched_cues;
        } else if (key) message = "Comprobando las marcas por palabra…";
      }
      if (notice.textContent !== message) notice.textContent = message;
    }

    function sample() {
      if (!context?.enabled) return null;
      const value = mediaTime === null ? null : context.clock ? context.clock(mediaTime) : mediaTime - context.offset;
      const time = value === null ? null : Math.round(value * 1e6) / 1e6;
      const rows = result?.cues || [];
      const intervals = rows.length ? rows : context.body?.cues || context.cues || [];
      const index = time === null ? null : intervals.findIndex(cue => cue.start <= time && time < cue.end);
      const frame = {index, rows, time};
      showStatus(frame);
      return frame;
    }

    function frame(time) {
      mediaTime = time;
      const view = sample();
      if (!view) return;
      const active = view.rows[view.index]?.words.find(word => word.start <= view.time && view.time < word.end);
      const paint = (view.index ?? "sample") + ":" + (active?.id || "");
      if (paint !== lastPaint) {
        lastPaint = paint;
        redraw();
      }
    }

    function queue(expected, delay) {
      clearTimeout(timer);
      timer = setTimeout(() => void evaluate(expected), delay);
    }

    async function evaluate(expected) {
      if (!expected || key !== expected) return;
      const controller = new AbortController();
      requestController = controller;
      try {
        const value = await auth.json("/jobs/" + context.id + "/caption-highlight", {
          ...auth.payload(context.body), signal: controller.signal,
        });
        if (controller.signal.aborted || key !== expected) return;
        result = value;
        error = "";
        if (["queued", "running"].includes(result.alignment_status)) queue(expected, 3000);
      } catch (failure) {
        if (controller.signal.aborted || key !== expected) return;
        error = failure.message;
      }
      showStatus();
      redraw();
    }

    function sync(next) {
      context = next;
      const signature = next?.snapshotKey ?? (next?.enabled && next.body ? JSON.stringify([next.id, next.body]) : null);
      if (signature !== key) {
        requestController?.abort();
        clearTimeout(timer);
        key = signature;
        result = next?.saved ?? null;
        error = "";
        if (key && next.body) queue(key, 200);
      }
      showStatus();
    }

    prepareButton.addEventListener("click", async () => {
      if (!key || preparing) return;
      const expected = key;
      const retry = result?.alignment_status === "failed";
      preparing = true;
      showStatus();
      try {
        await auth.json("/jobs/" + context.id + "/transcript-selection/prepare", auth.payload({retry}));
        if (key === expected) queue(expected, 0);
      } catch (failure) {
        if (key === expected) error = failure.message;
      } finally {
        preparing = false;
        showStatus();
      }
    });

    const usesFrames = typeof player.requestVideoFrameCallback === "function";
    function scheduleFrame() {
      if (!observeFrames || !usesFrames || frameId !== null || player.paused) return;
      frameId = player.requestVideoFrameCallback((_now, metadata) => {
        frameId = null;
        frame(metadata.mediaTime);
        scheduleFrame();
      });
    }
    const readPlayer = () => frame(player.currentTime);
    for (const event of ["seeking", "seeked", "pause", "ratechange", "loadeddata"]) {
      player.addEventListener(event, readPlayer);
    }
    player.addEventListener("play", () => {
      readPlayer();
      scheduleFrame();
    });
    player.addEventListener("timeupdate", () => {
      if (!usesFrames || player.paused || player.seeking) readPlayer();
    });
    player.addEventListener("emptied", () => frame(null));
    player.addEventListener("pause", () => {
      if (frameId === null) return;
      player.cancelVideoFrameCallback(frameId);
      frameId = null;
    });

    return {sync, sample, frame};
  }

  function highlightExportText(summary) {
    if (!summary?.enabled) return "";
    const base = summary.base_color ?? "#FFFFFF";
    if (!["ready", "partial"].includes(summary.status)) return "Subtítulos estáticos · color base " + base;
    const highlight = summary.active_color ?? defaultHighlightColor;
    const version = summary.version;
    const coverage = summary.status === "partial" ? " · parcial" : "";
    return "Resaltado " + base + " / " + highlight + coverage + (version ? " · marcas " + version.slice(0, 12) : "");
  }

  function captionStyle(options) {
    return styleControls(el, options);
  }

  function keptSegments(state) {
    const timeline = state.draft?.format_origin?.timeline;
    return timeline?.kind === "pauses" ? timeline.plan.kept : [];
  }

  function captionClock(state, time) {
    const segments = keptSegments(state);
    if (!segments.length) return time - state.range.start;
    const segment = segments.find(item => item.source_start <= time && time < item.source_end);
    return segment ? segment.output_start + time - segment.source_start : null;
  }

  function updateSample() {
    const draft = view?.draft;
    const style = captionStyle(draft?.options);
    const range = view?.range;
    let context = null;
    if (visible(view) && draft?.format_origin && style.subtitle_highlight_enabled) {
      const state = view;
      context = {enabled: true, snapshotKey: draft.id + ":" + draft.revision, cues: draft.cues,
        clock: time => captionClock(state, time), saved: draft.word_highlight,
        hint: !draft.word_highlight?.cues?.length ? "Esta fuente conserva subtítulos con color base." : ""};
    } else if (visible(view) && draft && style.subtitle_highlight_enabled) {
      const inputs = rangeFields();
      const origin = draft.selection_origin;
      const version = draft.word_highlight?.version
        || (origin?.method === "faster-whisper-word-timestamps" ? origin.transcript_version : null);
      const cues = readCues();
      const applied = range.start === inputs.start && range.end === inputs.end;
      context = {enabled: true, id: view.id, offset: range.start,
        body: applied && cues.length ? {...range, cues, ...(version ? {version} : {})} : null,
        hint: !applied ? "Aplicá el recorte para actualizar las marcas." : !cues.length ? "Agregá subtítulos para usar el resaltado." : ""};
    }
    draftHighlight.sync(context);
    paintCaptionSample();
  }

  function paintCaptionSample() {
    const logo = draftLogos.read();
    const style = captionStyle(view?.draft?.options);
    style.format = el("format").value;
    showCaptionSample(el("sample"), el("cues"), style, logo, true, draftHighlight.sample());
    if (!el("framing-result").hidden) paintFramingLayers(style, profiles[style.format], logo);
  }

  function setCues(cues, start, end, keepSelection) {
    const duration = Math.round((end - start) * 1000) / 1000;
    replaceCueRows(el("cues"), cues.map(cue => cueRow(cue, duration, draftStructureChanged)), keepSelection);
  }

  function translationDescription(origin) {
    if (!origin) return "";
    const names = window.ClipForgeTranslation?.language;
    return "Audio original · " + (names?.(origin.audio_language) || "Sin identificar")
      + " · Subtítulos traducidos · " + (names?.(origin.target_language) || origin.target_language)
      + " · Revisión fuente " + origin.source.revision;
  }

  function configureDraftSource(item) {
    const origin = item.translation_origin;
    const formatSource = item.format_origin;
    const note = el("translation-origin");
    note.hidden = !origin;
    note.textContent = translationDescription(origin);
    el("translation-source").hidden = !origin;
    el("highlight-limitation").hidden = !origin;
    el("highlight-enabled").disabled = Boolean(origin);
    if (origin) {
      el("highlight-enabled").checked = false;
      highlightControls(el);
    }
    const formatNote = el("format-origin");
    formatNote.hidden = !formatSource;
    formatNote.textContent = formatSource ? ["Esta variante conserva el recorte y los subtítulos de su fuente.",
      item.pause_origin && "Se mantienen los tramos de pausas aprobados.",
      item.audio_origin && "Se conserva el audio aprobado."].filter(Boolean).join(" ") : "";
    for (const name of ["start", "end", "apply-range"]) el(name).disabled = Boolean(origin || formatSource);
    el("add-cue").hidden = Boolean(origin || formatSource);
    el("translate").hidden = Boolean(formatSource) || !item.cues.length;
    el("pauses").hidden = Boolean(formatSource) || !window.ClipForgePauses?.eligible(item.start, item.end);
    for (const control of el("cues").querySelectorAll('input[data-field], .editorial-cue > button')) {
      control.disabled = Boolean(origin || formatSource);
    }
    for (const field of el("cues").querySelectorAll(".caption-text")) field.readOnly = Boolean(formatSource);
  }

  function framingOptions() {
    const mode = el("framing").value;
    return {
      format: el("format").value,
      framing: mode === "contain" && el("background").value === "blur" ? "blur" : mode,
      crop_x: Number((el("crop-x").valueAsNumber / 100).toFixed(6)),
      crop_y: Number((el("crop-y").valueAsNumber / 100).toFixed(6)),
      crop_zoom: Number(el("crop-zoom").valueAsNumber.toFixed(6)),
    };
  }

  function fillFramingControls(options) {
    el("format").value = Object.hasOwn(profiles, options.format) ? options.format : framingDefaults.format;
    el("framing").value = options.framing === "crop" ? "crop" : framingDefaults.framing;
    el("background").value = options.framing === "blur" ? "blur" : "solid";
    el("crop-x").value = 100 * (options.crop_x ?? framingDefaults.crop_x);
    el("crop-y").value = 100 * (options.crop_y ?? framingDefaults.crop_y);
    el("crop-zoom").value = options.crop_zoom ?? framingDefaults.crop_zoom;
    updateFramingPreview();
  }

  function cropRectangle(width, height, options, profile) {
    // Match the local preview and the FFmpeg graph's even source pixel boundaries.
    const even = value => Math.floor(value / 2) * 2;
    const ratio = profile.width / profile.height;
    const cropWidth = Math.max(2, even(Math.min(width, height * ratio) / options.crop_zoom));
    const cropHeight = Math.max(2, even(Math.min(height, width / ratio) / options.crop_zoom));
    return {width: cropWidth, height: cropHeight,
      x: even((width - cropWidth) * options.crop_x), y: even((height - cropHeight) * options.crop_y)};
  }

  function paintFramingLayers(style, profile, logo) {
    const frame = el("framing-composition");
    const time = captionClock(view, Number(el("framing-result").dataset.time));
    const cues = readCues();
    const index = time === null ? -1 : cues.findIndex(cue => cue.start <= time && time < cue.end);
    const row = draftHighlight.sample()?.rows[index];
    const caption = style.burn_subtitles && index >= 0 ? cues[index].text : null;
    logos.show(frame, logo, profile.width);
    paintCaptionFrame(frame, style, profile, caption, row, time);
  }

  function updateFramingPreview() {
    const options = framingOptions();
    const profile = profiles[options.format];
    el("crop-controls").hidden = options.framing !== "crop";
    el("background-controls").hidden = options.framing === "crop";
    el("crop-x-value").value = Math.round(100 * options.crop_x) + "%";
    el("crop-y-value").value = Math.round(100 * options.crop_y) + "%";
    el("crop-zoom-value").value = options.crop_zoom.toFixed(2) + "×";
    const result = el("framing-result");
    result.dataset.format = options.format;
    result.style.setProperty("--framing-preview-width", options.format === "9:16" ? "10rem" : profile.preview);
    el("format-resolution").textContent = profile.width + " × " + profile.height + " px";
    el("framing-caption").textContent = "Encuadre " + options.format;
    result.setAttribute("aria-label", "Vista previa del encuadre " + options.format);
    const canvas = el("framing-canvas");
    canvas.setAttribute("aria-label", "Resultado del encuadre " + options.format);
    canvas.width = profile.width / 4;
    canvas.height = profile.height / 4;
    if (result.hidden) return;

    const original = el("framing-original");
    const box = el("framing-box");
    const context = canvas.getContext("2d");
    const {width, height} = original;
    result.dataset.mode = options.framing;
    box.hidden = options.framing !== "crop";
    context.fillStyle = "#000";
    context.fillRect(0, 0, canvas.width, canvas.height);
    if (options.framing === "crop") {
      const rect = cropRectangle(width, height, options, profile);
      for (const [key, value] of Object.entries(rect)) box.dataset[key] = value;
      Object.assign(box.style, {
        left: 100 * rect.x / width + "%", top: 100 * rect.y / height + "%",
        width: 100 * rect.width / width + "%", height: 100 * rect.height / height + "%",
      });
      context.drawImage(original, rect.x, rect.y, rect.width, rect.height, 0, 0, canvas.width, canvas.height);
      paintFramingLayers(captionStyle(view?.draft?.options), profile, draftLogos.read());
      return;
    }
    for (const key of ["x", "y", "width", "height"]) delete box.dataset[key];
    if (options.framing === "blur") {
      const cover = Math.max(canvas.width / width, canvas.height / height);
      context.filter = "blur(8px)";
      context.drawImage(original, (canvas.width - width * cover) / 2 - 8,
        (canvas.height - height * cover) / 2 - 8, width * cover + 16, height * cover + 16);
      context.filter = "none";
    }
    const contain = Math.min(canvas.width / width, canvas.height / height);
    const fitWidth = Math.floor(width * contain / 2) * 2;
    const fitHeight = Math.floor(height * contain / 2) * 2;
    context.drawImage(original, (canvas.width - fitWidth) / 2, (canvas.height - fitHeight) / 2, fitWidth, fitHeight);
    paintFramingLayers(captionStyle(view?.draft?.options), profile, draftLogos.read());
  }

  function resetFramingPreview() {
    framingCapture?.abort();
    framingCapture = null;
    const result = el("framing-result");
    result.hidden = true;
    logos.show(el("framing-composition"), null);
    delete result.dataset.time;
    delete result.dataset.mode;
    el("framing-original").width = 0;
    el("framing-original").height = 0;
    activity.show(el("framing-status"), "");
    el("framing-preview").disabled = false;
  }

  function showFramingFrame(video, time) {
    const original = el("framing-original");
    original.width = video.videoWidth;
    original.height = video.videoHeight;
    original.getContext("2d").drawImage(video, 0, 0);
    const result = el("framing-result");
    result.dataset.time = time.toFixed(3);
    el("framing-time").textContent = "Fotograma del original · " + result.dataset.time + " s";
    result.hidden = false;
    updateFramingPreview();
  }

  function waitForFrame(video, url, time, signal) {
    return new Promise((resolve, reject) => {
      let sought = false;
      function loadedFrame() {
        if (sought && !video.seeking && video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA) {
          resolve();
        }
      }
      video.addEventListener("loadedmetadata", () => {
        const end = Number.isFinite(video.duration) ? Math.max(0, video.duration - 0.001) : time;
        video.currentTime = Math.min(time, end);
        sought = true;
        loadedFrame();
      }, {once: true, signal});
      video.addEventListener("loadeddata", loadedFrame, {signal});
      video.addEventListener("seeked", loadedFrame, {signal});
      video.addEventListener("error", () => reject(new Error("No se pudo cargar el fotograma del original.")),
        {once: true, signal});
      signal.addEventListener("abort", () => reject(signal.reason), {once: true});
      video.src = url;
    });
  }

  async function previewFraming() {
    const state = view;
    if (!state?.draft || state.draftBusy || !visible(state) || framingCapture) return;
    const range = rangeFields();
    const start = keptSegments(state)[0]?.source_start ?? range.start;
    if (!el("start").reportValidity()) return;
    const frame = state.frameTime;
    if (Number.isFinite(frame) && frame >= start && frame < range.end && captionClock(state, frame) !== null && !source.seeking
        && source.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA) {
      showFramingFrame(source, frame);
      activity.show(el("framing-status"), "");
      return;
    }

    const capture = new AbortController();
    framingCapture = capture;
    el("framing-preview").disabled = true;
    activity.show(el("framing-status"), "Cargando un fotograma del original.", "video");
    const video = node("video");
    video.preload = "auto";
    video.muted = true;
    const timer = setTimeout(() => capture.abort(new Error("No se pudo cargar el fotograma a tiempo.")), 20000);
    try {
      await waitForFrame(video, sourcePath(state), start, capture.signal);
      if (framingCapture === capture && visible(state)) {
        showFramingFrame(video, video.currentTime);
        activity.show(el("framing-status"), "");
      }
    } catch (error) {
      if (framingCapture === capture && visible(state)) activity.show(el("framing-status"), error.message);
    } finally {
      clearTimeout(timer);
      capture.abort();
      video.removeAttribute("src");
      video.load();
      if (framingCapture === capture) {
        framingCapture = null;
        el("framing-preview").disabled = false;
      }
    }
  }

  function mountDraft(state, item) {
    const keepSelection = state.draft?.id === item.id;
    if (!keepSelection) {
      draftTool(item.format_origin ? "format" : "trim");
      draftStyles.reset();
      draftLogos.reset();
      resetFramingPreview();
    }
    state.draft = item;
    const origin = item.selection_origin;
    const originNote = el("transcript-origin");
    originNote.hidden = origin?.mode !== "transcript";
    if (!originNote.hidden) {
      originNote.textContent = "Selección original de la transcripción · "
        + sourceTime(origin.start) + "–" + sourceTime(origin.end);
      originNote.dataset.version = origin.transcript_version;
      window.ClipForgeTranscript?.rememberSelection(state.id, origin);
    } else {
      originNote.replaceChildren();
      delete originNote.dataset.version;
    }
    el("transcript-return").hidden = origin?.mode !== "transcript";
    const fromSearch = origin?.mode === "llm" && idPattern.test(origin.analysis_id) && candidatePattern.test(origin.candidate_id);
    el("search-origin").hidden = !fromSearch;
    el("search-origin").textContent = fromSearch
      ? origin.search_topic ? "Propuesta de la búsqueda «" + origin.search_topic + "»." : "Propuesta guardada de búsqueda por tema."
      : "";
    el("search-return").hidden = !fromSearch;
    state.range = {start: item.start, end: item.end};
    el("draft-form").hidden = false;
    const draftMenu = el("drafts");
    if (![...draftMenu.options].some(option => option.value === item.id)) draftMenu.append(draftOption(item));
    draftMenu.value = item.id;
    draftMenu.hidden = false;
    el("draft-label").hidden = false;
    el("draft-empty").hidden = true;
    el("title").value = item.title;
    el("identity").textContent = (document.getElementById("job-title")?.textContent || "Proyecto") + " · " + item.title;
    el("start").max = state.duration;
    el("end").max = state.duration;
    el("start").value = item.start;
    el("end").value = item.end;
    fillStyleControls(el, item.options);
    fillFramingControls(item.options);
    draftLogos.fill(item.logo);
    setCues(item.cues, item.start, item.end, keepSelection);
    configureDraftSource(item);
    updateDraftRevision();
    updateSample();
    updateFrameControls();
  }

  function rangeFields() {
    return {start: el("start").valueAsNumber, end: el("end").valueAsNumber};
  }

  function reviewEdge(edge) {
    const state = view;
    if (!state?.draft || !visible(state) || state.draftBusy) return;
    const time = rangeFields()[edge];
    if (!Number.isFinite(time) || time < 0 || time > state.duration + 0.001) {
      el(edge).reportValidity();
      return;
    }
    const start = Math.max(0, time - 1.5);
    const end = Math.min(state.duration, time + 1.5);
    status(state, (edge === "start" ? "Revisando el inicio" : "Revisando el final")
      + " en " + time.toFixed(3) + " s del original.", "draft-status");
    void playRange(state, start, end).catch(error => status(state, error.message, "draft-status"));
  }

  function markEdge(edge) {
    const state = view;
    if (!state?.draft || !visible(state) || state.draftBusy || el("mark-" + edge).disabled) return;
    stopPreview();
    // The range API stores milliseconds. Round down so a cut from this frame
    // includes it, and an exclusive end at this frame leaves it out.
    const time = Math.floor(Math.max(0, state.frameTime) * 1000 + 1e-7) / 1000;
    el(edge).value = time.toFixed(3);
    updateSample();
    updateDraftRevision();
    status(state, (edge === "start" ? "Inicio" : "Fin") + " ajustado a " + time.toFixed(3)
      + " s del original.", "draft-status");
  }

  function draftPayload(item, range) {
    return {
      title: el("title").value.trim(),
      clip_file: item.clip_file ?? null,
      ...range,
      options: {...captionStyle(item.options), ...framingOptions()},
      cues: readCues(),
      logo: draftLogos.read(),
    };
  }

  function formMatches(item) {
    const value = draftPayload(item, rangeFields());
    return el("color-hex").validity.valid
      && value.title === item.title && value.start === item.start && value.end === item.end
      && logos.matches(value.logo, item.logo)
      && value.options.burn_subtitles === (item.options.burn_subtitles === true)
      && value.options.subtitle_font_size === (item.options.subtitle_font_size ?? 52)
      && value.options.subtitle_color === (item.options.subtitle_color ?? "#FFFFFF").toUpperCase()
      && (!value.options.subtitle_highlight_enabled || el("highlight-color-hex").validity.valid)
      && value.options.subtitle_highlight_enabled === (item.options.subtitle_highlight_enabled === true)
      && value.options.subtitle_highlight_color === (item.options.subtitle_highlight_color ?? defaultHighlightColor).toUpperCase()
      && value.options.subtitle_position === (item.options.subtitle_position ?? "bottom")
      && value.options.subtitle_outline === (item.options.subtitle_outline ?? 3)
      && Object.entries(framingDefaults).every(([key, fallback]) => {
        const saved = item.options[key] ?? fallback;
        return value.options[key] === (typeof saved === "number" ? Number(saved.toFixed(6)) : saved);
      })
      && value.cues.length === item.cues.length
      && value.cues.every((cue, index) => {
        const saved = item.cues[index];
        return cue.start === saved.start && cue.end === saved.end && cue.text === saved.text;
      });
  }

  function updateDraftRevision(message) {
    const item = view?.draft;
    if (!item) return;
    const clean = formMatches(item);
    const state = message || (clean ? "Sin cambios" : "Cambios sin guardar");
    el("revision").textContent = state + " · Revisión guardada " + item.revision;
    el("export-note").hidden = clean;
  }

  function draftStructureChanged() {
    updateSample();
    updateDraftRevision();
  }
  async function applyRange(state) {
    const range = rangeFields();
    const previous = state.range;
    if (range.start === previous.start && range.end === previous.end) return range;
    const origin = state.draft.selection_origin;
    const result = await request(state, "/editor/range", auth.payload({
      ...range, previous_start: previous.start, previous_end: previous.end, cues: readCues(),
      ...(origin?.mode === "transcript" ? {transcript_version: origin.transcript_version} : {}),
    }));
    if (!visible(state)) return range;
    state.range = {start: result.start, end: result.end};
    el("start").value = result.start;
    el("end").value = result.end;
    setCues(result.cues, result.start, result.end);
    updateSample();
    return state.range;
  }

  async function draftAction(action) {
    const state = view;
    if (!state?.draft || state.draftBusy || !draftLogos.reportValidity() || !el("draft-form").reportValidity()) return;
    setDraftBusy(state, true);
    const control = el(action === "preview" ? "range-preview" : action === "range" ? "apply-range" : action);
    activity.mark(control, "ring");
    status(state, action === "save" ? "Guardando cambios…" : "", "draft-status");
    if (action === "save" || action === "export") {
      updateDraftRevision(action === "export" && formMatches(state.draft)
        ? "Preparando exportación" : "Guardando borrador");
    }
    try {
      const range = await applyRange(state);
      if (!visible(state)) return;
      if (action === "preview") {
        const [first, ...remaining] = keptSegments(state);
        if (first) await playRange(state, first.source_start, first.source_end, remaining);
        else await playRange(state, range.start, range.end);
        return;
      }
      if (action === "range") {
        updateDraftRevision();
        status(state, "Recorte aplicado. Guarda el borrador para conservarlo.", "draft-status");
        return;
      }
      if (!formMatches(state.draft)) {
        status(state, "Guardando cambios…", "draft-status");
        const options = auth.payload({...draftPayload(state.draft, range), revision: state.draft.revision});
        options.method = "PUT";
        const item = await request(state, "/drafts/" + state.draft.id, options);
        if (!visible(state)) return;
        mountDraft(state, item);
        await loadDrafts(state);
      }
      if (!visible(state)) return;
      if (action === "save") {
        updateDraftRevision("Borrador guardado");
        status(state, "Borrador guardado.", "draft-status");
        return;
      }
      const item = state.draft;
      updateDraftRevision("Preparando exportación de la revisión " + item.revision);
      status(state, "Preparando tu exportación…", "draft-status", "video");
      const options = auth.payload({revision: item.revision});
      options.headers["Idempotency-Key"] = "approved-" + item.id + "-" + item.revision;
      const exported = await request(state, "/drafts/" + item.id + "/exports", options);
      if (!visible(state)) return;
      status(state, exported.status === "completed" ? "La exportación ya está disponible."
        : exported.status === "failed" ? (exported.error || "El render falló.")
        : exported.after_process === true ? "Exportación en cola · espera el turno de este trabajo."
        : "Exportación aprobada y en cola.", "draft-status");
      updateDraftRevision("Borrador guardado");
      await loadExports(state);
    } catch (error) {
      status(state, error.message, "draft-status");
      if (view === state && (action === "save" || action === "export")) updateDraftRevision(
        formMatches(state.draft) && action === "export" ? "Error al solicitar exportación" : "Error al guardar");
    } finally {
      activity.mark(control);
      setDraftBusy(state, false);
    }
  }

  async function applyDraftStyle(template) {
    const state = view;
    const item = state?.draft;
    if (!item || state.draftBusy || !visible(state)) return false;
    const burn = el("burn").checked;
    setDraftBusy(state, true);
    try {
      const {title, clip_file, start, end, options, cues, revision} = item;
      const body = auth.payload({title, clip_file: clip_file ?? null, start, end, cues, revision, options,
        logo: template.logo ?? null, style_template: {id: template.id, revision: template.revision}});
      body.method = "PUT";
      const result = await request(state, "/drafts/" + item.id, body);
      if (!visible(state)) return false;
      state.draft = result;
      fillStyleControls(el, result.options);
      configureDraftSource(result);
      draftLogos.fill(result.logo);
      el("burn").checked = burn;
      updateDraftRevision();
      updateSample();
      await loadDrafts(state);
      return visible(state);
    } finally {
      setDraftBusy(state, false);
    }
  }

  function exportCard(state, item) {
    const title = item.title || "Clip editado";
    const card = node("article", undefined, "beta-clip");
    card.dataset.exportId = item.id;
    card.dataset.exportStatus = item.status;
    card.dataset.format = item.options?.format ?? framingDefaults.format;
    const hasCues = Array.isArray(item.cues) ? item.cues.length > 0 : true;
    const revision = item.draft_revision ? " · Revisión " + item.draft_revision : "";
    card.append(node("h3", title), node("p", formatLabel(card.dataset.format) + revision
      + (item.logo ? " · Con logo" : "")
      + (item.status === "completed" && hasCues && item.options?.burn_subtitles ? " · Subtítulos incrustados" : ""), "muted"));
    if (item.status === "completed") {
      if (item.person_follow_origin) card.dataset.personFollowVariant = "";
      if (item.audio_origin) {
        card.dataset.audioVariant = "";
        card.append(node("p", "Variante con audio mejorado · revisión fuente " + item.audio_origin.source.revision, "muted"));
      }
      if (item.pause_origin) {
        card.dataset.pauseVariant = "";
        card.append(node("p", "Variante con pausas recortadas · revisión fuente " + item.pause_origin.source.revision, "muted"));
        if (item.pause_origin.translation_source) {
          card.append(node("p", translationDescription(item.pause_origin.translation_source), "muted translation-version"));
        }
      }
      if (item.translation_origin) card.append(node("p", translationDescription(item.translation_origin), "muted translation-version"));
      const timeline = item.word_highlight_rendered === true ? item.word_highlight : null;
      const highlight = highlightExportText({enabled: item.options?.burn_subtitles && item.options?.subtitle_highlight_enabled,
        base_color: item.options?.subtitle_color, active_color: item.options?.subtitle_highlight_color,
        version: timeline?.version, status: timeline?.status});
      if (highlight) {
        const note = node("p", highlight, "muted caption-highlight-version");
        if (timeline?.version) note.dataset.version = timeline.version;
        card.append(note);
      }
      const files = "/jobs/" + state.id + "/exports/" + item.id + "/files/";
      const player = node("video");
      player.src = files + "clip.mp4?inline=true";
      player.controls = true;
      player.playsInline = true;
      player.preload = "none";
      player.setAttribute("aria-label", title);
      const links = node("div", undefined, "actions");
      const available = Array.isArray(item.archive_files) ? item.archive_files : (hasCues ? ["mp4", "srt", "vtt"] : ["mp4"]);
      for (const [extension, label] of [["mp4", item.logo ? "Descargar MP4 con logo" : "Descargar MP4 editado"],
        ["srt", "Descargar SRT"], ["vtt", "Descargar VTT"]]) {
        if (!available.includes(extension)) continue;
        const link = node("a", label);
        link.href = files + "clip." + extension;
        links.append(link);
      }
      const publication = window.ClipForgePublication?.action(state.id, item.archive_selection, title);
      if (publication) links.append(publication);
      const audio = window.ClipForgeAudioReview?.button(state.id, item);
      if (audio) links.append(audio);
      const format = formatButton(state.id, item);
      if (format) links.append(format);
      const follow = window.ClipForgePersonFollow?.button(state.id, item.archive_selection,
        item.duration ?? item.pause_origin?.plan?.duration ?? (item.end - item.start), item.person_follow_origin, item.id);
      if (follow) links.append(follow);
      if (!item.format_origin && !item.audio_origin && !item.pause_origin && hasCues && item.archive_selection) {
        const translation = window.ClipForgeTranslation?.button(state.id, {
          kind: "export", id: item.id, revision: Number(item.archive_selection.split(":").at(-1)),
        });
        if (translation) links.append(translation);
      }
      if (!item.audio_origin && item.pause_origin) {
        const reopen = advanced.bind(button("Reabrir ajustes de pausas"), "pauses",
          () => window.ClipForgePauses.open(state.id, item.pause_origin.source, false, item.pause_origin));
        reopen.dataset.pauseSettings = item.id;
        links.append(reopen);
      } else if (!item.format_origin && !item.audio_origin && item.archive_selection) {
        const pause = window.ClipForgePauses?.button(state.id, {
          kind: "export", id: item.id, revision: Number(item.archive_selection.split(":").at(-1)),
          start: item.start, end: item.end,
        });
        if (pause) links.append(pause);
      }
      advanced.attach(card, {id: state.id, key: item.archive_selection || item.id, title,
        revision: Number(item.archive_selection?.split(":").at(-1)) || item.draft_revision, player, exported: true});
      advanced.group(links);
      card.append(player, links);
      const zipFormat = item.format_origin || card.dataset.format !== framingDefaults.format ? " · " + card.dataset.format : "";
      const zipLabel = item.draft_revision ? title + " · revisión " + item.draft_revision + zipFormat : title + zipFormat;
      const include = window.ClipForgeZip?.includeExport(state.id, "editorial", item.id, zipLabel);
      if (include) card.append(include);
    } else {
      const message = item.status === "failed" ? (item.error || "La exportación falló.")
        : item.status === "queued" && item.after_process === true ? "Exportación en cola · espera el turno de este trabajo."
        : item.status === "queued" ? "Exportación en cola." : "Generando clip.";
      const label = item.format_origin && active(item.status) ? "Cambio de formato · " + message : message;
      const progress = node("p", label, "status");
      activity.mark(progress, item.status === "queued" ? "clock" : active(item.status) ? "video" : undefined);
      card.append(progress);
    }
    return card;
  }

  async function loadExports(state) {
    clearTimeout(state.exportTimer);
    const observation = state.exportObservation = (state.exportObservation || 0) + 1;
    try {
      const result = await request(state, "/exports");
      if (!visible(state) || observation !== state.exportObservation) return;
      el("exports").removeAttribute("data-status-stale");
      const exports = result.exports.filter(item => idPattern.test(item.id)
        && (item.person_follow_origin || item.format_origin || (!window.ClipForgeAudioReview?.isManualVariant(item)
          && (idPattern.test(item.draft_id) || ((item.pause_origin || item.audio_origin) && item.status === "completed")))));
      window.ClipForgeZip?.syncExports(state.id, "editorial", exports);
      const key = JSON.stringify(exports.map(item => [item.id, item.status, item.options?.format, item.archive_selection, item.archive_files]));
      el("output").hidden = !exports.length;
      if (state.exportKey !== key) {
        el("exports").replaceChildren(...exports.map(item => exportCard(state, item)));
        state.exportKey = key;
      }
      if (exports.some(item => active(item.status))) {
        state.exportTimer = setTimeout(() => loadExports(state), 3000);
      }
    } catch (error) {
      if (!visible(state) || observation !== state.exportObservation) return;
      el("exports").setAttribute("data-status-stale", "");
      status(state, "No se pudieron actualizar las exportaciones. Se muestran los últimos estados conocidos. " + error.message, "draft-status");
    }
  }

  async function loadPanel(state, restoreDrafts) {
    if (restoreDrafts && visible(state)) await loadDrafts(state, true);
    if (visible(state)) await loadExports(state);
    if (visible(state)) await loadSearch(state);
  }

  async function loadSearch(state) {
    if (!state.canSearch) return;
    await loadAvailability(state);
    if (visible(state)) await loadRuns(state);
  }

  details.addEventListener("toggle", () => {
    const state = view;
    if (!state) return;
    if (!details.open) {
      state.draftTogglePending = false;
      clearTimers(state);
      stopPreview();
      resetFrameObservation();
      resetFramingPreview();
      resetConsent();
      draftHighlight.sync(null);
      return;
    }
    if (source.getAttribute("src") !== sourcePath(state)) source.src = sourcePath(state);
    observeSourceFrames(state);
    selectionControls(state);
    if (state.draft) updateSample();
    if (state.draftTogglePending) {
      state.draftTogglePending = false;
      return;
    }
    void loadPanel(state, true);
  });
  el("selection").addEventListener("submit", event => {
    event.preventDefault();
    void prepareSelection();
  });
  el("brief").addEventListener("input", resetConsent);
  el("guidance").addEventListener("input", resetConsent);
  el("max-clips").addEventListener("change", resetConsent);
  el("consent").addEventListener("change", () => selectionControls(view));
  el("run").addEventListener("click", beginSelection);
  el("retry").addEventListener("click", () => {
    const item = view?.run;
    if (!item?.spec?.topic || !item.retryable || item.id !== view.runId) return;
    el("brief").value = item.spec.topic;
    el("guidance").value = item.spec.instructions || "";
    el("max-clips").value = item.spec.max_clips || 5;
    void prepareSelection(item.id);
  });
  el("refresh").addEventListener("click", async () => {
    const state = view;
    if (!visible(state)) return;
    await loadSearch(state);
  });
  el("runs").addEventListener("change", event => {
    if (!view || !idPattern.test(event.target.value)) return;
    view.runId = event.target.value;
    void loadRuns(view);
  });
  el("transcript-return").addEventListener("click", event => {
    if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || !view?.draft) return;
    window.ClipForgeTranscript?.rememberSelection(view.id, view.draft.selection_origin, {restore: true});
  });
  el("search-return").addEventListener("click", async () => {
    const state = view;
    const origin = state?.draft?.selection_origin;
    if (!visible(state) || !origin || el("search-return").hidden) return;
    clearTimeout(state.runTimer);
    state.runId = origin.analysis_id;
    const sequence = (state.runSequence || 0) + 1;
    state.runSequence = sequence;
    const item = await loadRun(state, state.runId, sequence);
    if (!item || !visible(state) || state.runSequence !== sequence) return;
    const runs = el("runs");
    if (![...runs.options].some(option => option.value === item.id)) runs.append(new Option(runLabel(item), item.id));
    runs.value = item.id;
    el("history").hidden = false;
    const candidate = el("candidates").querySelector('[data-candidate-id="' + origin.candidate_id + '"]');
    candidate?.querySelector("button")?.focus();
  });
  el("older-runs").addEventListener("click", event => {
    if (!visible(view)) return;
    event.currentTarget.disabled = true;
    view.historyPages = (view.historyPages || 1) + 1;
    void loadRuns(view);
  });
  el("drafts").addEventListener("change", event => {
    if (view) void openDraft(view, event.target.value);
  });
  function draftAdvancedSource() {
    const draft = view?.draft;
    if (!draft || !visible(view)) return null;
    return {id: view.id, key: "draft:" + draft.id + ":" + draft.revision,
      title: draft.title, revision: draft.revision, draft: true, dirty: !formMatches(draft), editor: true,
      player: source, start: draft.format_origin ? 0 : draft.start};
  }

  advanced.attach(el("draft-form"), draftAdvancedSource);
  advanced.bind(el("translate"), "translation", () => {
    const draft = view.draft;
    return window.ClipForgeTranslation.open(view.id, {kind: "draft", id: draft.id, revision: draft.revision}, !formMatches(draft));
  });
  advanced.bind(el("pauses"), "pauses", () => {
    const draft = view.draft;
    return window.ClipForgePauses.open(view.id, {kind: "draft", id: draft.id, revision: draft.revision}, !formMatches(draft));
  });
  el("advanced-tools").addEventListener("click", event => {
    advanced.open(event.currentTarget, draftAdvancedSource(), [el("translate"), el("pauses")]);
  });
  el("translation-source").addEventListener("click", () => void openTranslationSource());
  const draftLogos = logos.mount("editorial-logos", updateSample);
  const draftStyles = mountCaptionStyles("editorial-styles", {
    createButton: el("save-style"),
    style: () => editorStyle(el, view?.draft?.options),
    snapshot: () => view?.draft?.style_template,
    validateLogo: draftLogos.reportValidity,
    logo: draftLogos.read,
    apply: applyDraftStyle,
  });
  mountColorControls(el, updateSample);
  mountHighlightControls(el, updateSample);
  const draftHighlight = mountCaptionHighlight(el, source, paintCaptionSample, {observeFrames: false});
  el("draft-form").addEventListener("submit", event => { event.preventDefault(); void draftAction("save"); });
  el("draft-form").addEventListener("input", event => {
    if (!event.target.closest(".caption-styles")) {
      updateSample();
      updateDraftRevision();
    }
  });
  trackCaptionCue(el("cues"), updateSample);
  el("apply-range").addEventListener("click", () => draftAction("range"));
  el("range-preview").addEventListener("click", () => draftAction("preview"));
  el("framing-preview").addEventListener("click", previewFraming);
  for (const control of ["format", "framing", "background", "crop-x", "crop-y", "crop-zoom"]) {
    el(control).addEventListener("input", updateFramingPreview);
  }
  for (const edge of ["start", "end"]) {
    el("preview-" + edge).addEventListener("click", () => reviewEdge(edge));
    el("mark-" + edge).addEventListener("click", () => markEdge(edge));
  }
  el("export").addEventListener("click", () => draftAction("export"));
  el("add-cue").addEventListener("click", () => {
    const range = view.range;
    const duration = Math.round((range.end - range.start) * 1000) / 1000;
    if (!addCue(el("cues"), duration, draftStructureChanged)) {
      status(view, "Ajusta el fin del último subtítulo para añadir otro.", "draft-status");
    }
  });
  source.addEventListener("seeking", () => {
    if (view) view.frameTime = null;
    updateFrameControls();
  });
  source.addEventListener("seeked", updateFrameControls);
  source.addEventListener("timeupdate", () => {
    if (!source.seeking && previewEnd !== null && source.currentTime >= previewEnd) advancePreview();
  });

  window.ClipForgeEditorial = {selectJob, createManualDraft, createClipDraft, createTranscriptDraft, openTranslationDraft,
    hasUnsavedChanges: () => Boolean(view?.draft && !el("draft-form").hidden && !formMatches(view.draft)),
    focusSource, formatButton, formatLabel, openFormat, cropRectangle,
    framingProfile: format => Object.hasOwn(profiles, format) ? profiles[format] : null};
  window.ClipForgeCaptionFields = {cueInput, cueRow, readCues, addCue, replaceCueRows, trackCaptionCue,
    showCaptionSample, styleControls, fillStyleControls, editorStyle, mountCaptionStyles, mountColorControls, sourceTime,
    mountHighlightControls, mountCaptionHighlight, highlightExportText, mountEditorTools};
})();
