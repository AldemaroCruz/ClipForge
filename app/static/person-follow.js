"use strict";

(() => {
  const el = id => document.getElementById("person-follow-" + id);
  const dialog = el("dialog");
  if (!dialog) return;

  const auth = window.ClipForgeAuth;
  const advanced = window.ClipForgeAdvanced;
  const editorial = window.ClipForgeEditorial;
  const original = el("original");
  const preview = el("preview");
  const sourceCanvas = el("source");
  const slider = el("time");
  const timeField = el("time-number");
  const idPattern = /^[a-f0-9]{32}$/;
  const selectionPattern = /^(?:clip_[0-9]{2}\.mp4:[1-9][0-9]*:(?:[a-f0-9]{32}|[a-f0-9]{64})|export:[a-f0-9]{32}:[1-9][0-9]*)$/;
  const seconds = new Intl.NumberFormat("es", {maximumFractionDigits: 3});
  const coordinates = ["x", "y", "width", "height"];
  const active = item => ["queued", "running"].includes(item?.status);
  let projectId = null;
  let enabled = false;
  let view = null;

  const current = state => view === state && dialog.open;
  const base = state => "/jobs/" + state.id + "/person-follow";
  const request = (state, suffix, body) => auth.json(base(state) + suffix,
    {...(body === undefined ? {} : auth.payload(body)), signal: state.controller.signal});

  const activity = window.ClipForgeActivity;

  function status(text, kind) {
    activity.show(el("status"), text, kind);
  }

  function clearMedia(video) {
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
    clearMedia(original);
    clearMedia(preview);
    advanced.close(dialog);
  }

  function selectProject(id) {
    if (id === projectId) return;
    close();
    projectId = id;
  }

  function configure(value) {
    enabled = value === true;
    if (!enabled) close();
    for (const control of document.querySelectorAll("[data-person-follow]")) control.hidden = !enabled;
  }

  function button(id, selection, duration, origin = null, exportId = null) {
    const source = origin?.source_selection || selection;
    if (!selectionPattern.test(source) || !(duration >= 1 && duration <= 60)) return null;
    if (origin && !idPattern.test(origin.preparation_id)) return null;
    const control = document.createElement("button");
    control.type = "button";
    control.className = "secondary";
    control.textContent = origin ? "Reabrir seguimiento" : "Seguir una persona";
    control.dataset.personFollow = exportId || source.split(":")[0];
    control.hidden = !enabled;
    return advanced.bind(control, "follow", () => open(id, source, origin?.preparation_id, selection));
  }

  function validSource(source, state) {
    if (source?.selection !== state.selection || !(source.duration >= 1 && source.duration <= 60)
        || source.original_url !== "/jobs/" + state.id + "/source"
        || !source.options || !Array.isArray(source.segments) || !source.segments.length) return false;
    return source.segments.every(part => [part.start, part.end, part.source_start, part.source_end].every(Number.isFinite)
      && part.start >= 0 && part.end > part.start && part.source_start >= 0 && part.source_end > part.source_start);
  }

  function fillOptions(options) {
    el("format").value = editorial.framingProfile(options.format) ? options.format : "9:16";
    el("framing").value = options.framing === "crop" ? "crop" : "contain";
    el("crop-x").value = 100 * (options.crop_x ?? 0.5);
    el("crop-y").value = 100 * (options.crop_y ?? 0.5);
    el("crop-zoom").value = options.crop_zoom ?? 1;
  }

  function options() {
    return {format: el("format").value, framing: el("framing").value,
      crop_x: el("crop-x").valueAsNumber / 100, crop_y: el("crop-y").valueAsNumber / 100,
      crop_zoom: el("crop-zoom").valueAsNumber};
  }

  function readRegion() {
    const [x, y, width, height] = coordinates.map(key => el("region-" + key).valueAsNumber / 100);
    if (!(x >= 0 && y >= 0 && width >= 0.025 && height >= 0.025 && x + width <= 1.0000001
        && y + height <= 1.0000001)) return null;
    return {x, y, width: Math.min(width, 1 - x), height: Math.min(height, 1 - y)};
  }

  function fillRegion(region = null) {
    for (const key of coordinates) el("region-" + key).value = region ? String(Number((region[key] * 100).toFixed(4))) : "";
  }

  function place(box, rectangle, width = 1, height = 1) {
    box.hidden = !rectangle;
    if (!rectangle) return;
    Object.assign(box.style, {left: 100 * rectangle.x / width + "%", top: 100 * rectangle.y / height + "%",
      width: 100 * rectangle.width / width + "%", height: 100 * rectangle.height / height + "%"});
  }

  function paintComposition(config, profile, rectangle) {
    const output = el("crop-preview");
    output.width = profile.width / 4;
    output.height = profile.height / 4;
    const context = output.getContext("2d");
    context.fillStyle = "#000";
    context.fillRect(0, 0, output.width, output.height);
    const {width, height} = sourceCanvas;
    if (config.framing === "crop") {
      const {x, y, width, height} = rectangle;
      context.drawImage(sourceCanvas, x, y, width, height, 0, 0, output.width, output.height);
      return;
    }
    const scale = Math.min(output.width / width, output.height / height);
    context.drawImage(sourceCanvas, (output.width - width * scale) / 2, (output.height - height * scale) / 2,
      width * scale, height * scale);
  }

  function updateControls(state) {
    if (!state.source || !current(state)) return;
    const config = options();
    const profile = editorial.framingProfile(config.format);
    const {videoWidth: actualWidth, videoHeight: actualHeight} = original;
    const width = actualWidth || state.source.width, height = actualHeight || state.source.height;
    const rectangle = width > 0 && height > 0 && editorial.cropRectangle(width, height, config, profile);
    const hasRoom = rectangle && (width - rectangle.width >= 2 || height - rectangle.height >= 2);
    const crop = config.framing === "crop";
    const locked = state.busy || active(state.preparation);
    const canSelect = state.reference !== null;
    for (const axis of ["x", "y"]) el("crop-" + axis + "-value").value = Math.round(config["crop_" + axis] * 100) + "%";
    el("crop-zoom-value").value = config.crop_zoom.toFixed(2) + "×";
    el("fields").disabled = locked;
    el("preparations").disabled = locked;
    el("frame").disabled = locked || !state.frameReady;
    el("region-fields").disabled = !canSelect;
    el("select-area").dataset.reference = String(canSelect && !locked);
    el("crop-fields").hidden = !crop;
    el("crop-caption").textContent = "Encuadre inicial " + config.format;
    el("margin").textContent = !crop ? "Con «Encajar completo» se ve toda la imagen. Elegí «Recortar para llenar» para seguir a la persona."
      : !hasRoom ? "El formato y el zoom actuales muestran toda la imagen. Cambiá el formato o aumentá el zoom para mover el encuadre." : "";
    const region = readRegion();
    el("prepare").disabled = locked || !canSelect || !state.frameReady || !region || !crop || !hasRoom;
    el("prepare").textContent = state.preparation?.status === "failed" && matches(state, state.preparation)
      ? "Reintentar seguimiento" : "Preparar seguimiento";
    place(el("region"), canSelect ? state.drag?.area || region : null);
    place(el("crop"), crop && rectangle ? rectangle : null, width, height);
    if (state.frameReady) {
      const scaleX = sourceCanvas.width / width;
      const scaleY = sourceCanvas.height / height;
      paintComposition(config, profile, {x: rectangle.x * scaleX, y: rectangle.y * scaleY,
        width: rectangle.width * scaleX, height: rectangle.height * scaleY});
    }
    updateReview(state);
  }

  function stamp(value) {
    return seconds.format(value) + " s";
  }

  function seek(state) {
    if (!state.source || !current(state) || original.readyState < HTMLMediaElement.HAVE_METADATA) return;
    const position = slider.valueAsNumber;
    const segment = state.source.segments.find(part => part.start <= position && position < part.end);
    if (!segment) return;
    const sourceEnd = Number.isFinite(original.duration) ? Math.min(segment.source_end, original.duration) : segment.source_end;
    const target = Math.min(Math.max(0.001, segment.source_start + position - segment.start), sourceEnd - 0.001);
    state.target = target;
    state.frameReady = false;
    slider.setAttribute("aria-valuetext", stamp(position));
    timeField.value = slider.value;
    el("time-label").textContent = stamp(position) + " en el clip · " + stamp(target) + " en el original";
    if (Math.abs(original.currentTime - target) < 0.0005 && !original.seeking) paintFrame(state);
    else original.currentTime = target;
    updateControls(state);
  }

  function paintFrame(state) {
    if (!state || !current(state) || state.target === null || original.seeking
        || original.readyState < HTMLMediaElement.HAVE_CURRENT_DATA
        || Math.abs(original.currentTime - state.target) > 0.02) return;
    const {videoWidth: width, videoHeight: height} = original;
    if (!width || !height) return;
    const scale = Math.min(1, 960 / Math.max(width, height));
    sourceCanvas.width = Math.max(1, Math.round(scale * width));
    sourceCanvas.height = Math.max(1, Math.round(scale * height));
    sourceCanvas.getContext("2d").drawImage(original, 0, 0, sourceCanvas.width, sourceCanvas.height);
    el("select-area").style.setProperty("--person-follow-source-width", Math.min(960, width / height * 320) + "px");
    el("frames").hidden = false;
    state.frameReady = true;
    updateControls(state);
  }

  function clearReference(state) {
    state.reference = null;
    state.drag = null;
    fillRegion();
    el("frame-status").textContent = "";
  }

  function setReference(state, time, region = null) {
    state.reference = time;
    fillRegion(region);
    el("frame-status").textContent = "Referencia elegida en " + stamp(time) + " del clip.";
    updateControls(state);
  }

  function position(event) {
    const bounds = sourceCanvas.getBoundingClientRect();
    const unit = value => Math.min(1, Math.max(0, value));
    return {x: unit((event.clientX - bounds.left) / bounds.width), y: unit((event.clientY - bounds.top) / bounds.height)};
  }

  function dragRegion(state, event) {
    const start = state.drag.start;
    const end = position(event);
    return {x: Math.min(start.x, end.x), y: Math.min(start.y, end.y),
      width: Math.abs(start.x - end.x), height: Math.abs(start.y - end.y)};
  }

  function body(state, retry = false) {
    return {selection: state.selection, reference_time: state.reference, region: readRegion(), ...options(), retry};
  }

  function matches(state, item) {
    if (!item?.settings || state.reference === null) return false;
    const current = body(state);
    const near = (a, b) => Number.isFinite(a) && Number.isFinite(b) && Math.abs(a - b) < 0.00001;
    return near(current.reference_time, item.settings.reference_time)
      && current.format === item.settings.format && current.framing === item.settings.framing
      && ["crop_x", "crop_y", "crop_zoom"].every(key => near(current[key], item.settings[key]))
      && current.region !== null && coordinates.every(key => near(current.region[key], item.settings.region?.[key]));
  }

  const reasons = {
    before_reference: "Tramo anterior al fotograma elegido", shot_change: "Cambio de plano",
    cut: "Empalme de tramos", segment_boundary: "Empalme de tramos", lost: "Se perdió la referencia",
    uncertain: "Referencia ambigua", occlusion: "Referencia oculta", out_of_frame: "Referencia fuera de cuadro",
  };

  function describeLosses(item) {
    const losses = Array.isArray(item.trajectory?.losses) ? item.trajectory.losses : [];
    const elements = losses.map(interval => {
      const row = document.createElement("li");
      const jump = document.createElement("button");
      jump.type = "button";
      jump.className = "secondary";
      jump.textContent = stamp(interval.start) + "–" + stamp(interval.end) + " · "
        + (reasons[interval.reason] || "Encuadre alternativo");
      jump.addEventListener("click", () => {
        if (Number.isFinite(preview.duration)) preview.currentTime = Math.min(interval.start, preview.duration);
        preview.focus();
      });
      row.append(jump);
      return row;
    });
    el("losses").replaceChildren(...elements);
    el("losses").hidden = !losses.length;
    el("loss-message").textContent = losses.length
      ? "En estos intervalos se usa un encuadre alternativo. Si querés volver a seguir a la persona, elegí otra referencia."
      : "Revisá la composición a lo largo del clip antes de guardar.";
  }

  function updateReview(state) {
    const item = state.preparation;
    const media = item?.id && base(state) + "/" + item.id + "/preview";
    const ready = item?.status === "completed" && item.preview_url === media && matches(state, item);
    const review = el("review");
    review.hidden = !ready;
    if (!ready) {
      clearMedia(preview);
      return;
    }
    if (preview.getAttribute("src") !== media) {
      el("accept").checked = false;
      preview.src = media;
      describeLosses(item);
    }
    const losses = Boolean(item.trajectory?.requires_selection || item.trajectory?.losses?.length);
    const saved = idPattern.test(item.saved_export?.id);
    el("accept-label").hidden = !losses || saved;
    el("reselect").hidden = !losses;
    el("approve").hidden = saved;
    el("approve").disabled = state.busy || (losses && !el("accept").checked);
    el("open").hidden = !saved;
  }

  function showPreparations(state) {
    const values = [...state.preparations.values()].map(item => new Option(
      (item.saved_export ? "Variante guardada" : item.status === "failed" ? "Seguimiento fallido"
        : active(item) ? "En preparación" : "Vista previa") + " · " + (item.settings?.format || "")
        + (Number.isFinite(item.settings?.reference_time) ? " · " + stamp(item.settings.reference_time) : ""),
      item.id,
    ));
    el("preparations").replaceChildren(new Option("Nuevo seguimiento", ""), ...values);
    el("preparations").value = state.preparation?.id || "";
    el("history").hidden = !values.length;
  }

  function showStatus(item) {
    if (item.status === "queued") status("Seguimiento en cola. Podés cerrar y volver a esta revisión.", "clock");
    else if (item.status === "running") {
      const stages = {analysis: "Analizando el movimiento.", tracking: "Analizando el movimiento.",
        render: "Generando la vista previa.", publish: "Publicando la vista previa."};
      status(stages[item.stage] || "Preparando el seguimiento.", "person");
    } else if (item.status === "failed") status(item.error || "No se pudo preparar el seguimiento.");
    else status(item.saved_export ? "Variante guardada." : "Vista previa lista para revisar.");
  }

  function showPreparation(state, item, restore = false) {
    if (!current(state) || !idPattern.test(item?.id) || item?.source?.selection !== state.selection) return;
    advanced.retry("follow", null);
    state.preparation = item;
    state.preparations.set(item.id, item);
    if (restore && item.settings) {
      fillOptions(item.settings);
      slider.value = item.settings.reference_time;
      setReference(state, item.settings.reference_time, item.settings.region);
      seek(state);
    }
    showPreparations(state);
    showStatus(item);
    updateControls(state);
    clearTimeout(state.timer);
    if (active(item)) state.timer = setTimeout(() => void refresh(state, item.id), 2500);
  }

  async function refresh(state, id, restore = false) {
    if (!current(state)) return;
    try {
      const item = await request(state, "/" + id);
      if (current(state) && (restore || state.preparation?.id === id)) showPreparation(state, item, restore);
    } catch (error) {
      if (current(state) && (restore || state.preparation?.id === id)) {
        advanced.retry("follow", () => refresh(state, id, restore));
        status("No se pudo actualizar el seguimiento. " + (state.preparation ? "Se muestra el último estado conocido. " : "") + error.message);
      }
    }
  }

  async function open(id, selection, preparationId, manualSelection) {
    if (!enabled || id !== projectId || !idPattern.test(id) || dialog.open) return;
    const state = {id, selection, manualSelection, controller: new AbortController(), source: null,
      reference: null, target: null, frameReady: false, preparation: null, preparations: new Map(), busy: false, drag: null};
    view = state;
    el("workspace").hidden = true;
    el("review").hidden = true;
    el("frames").hidden = true;
    el("accept").checked = false;
    status("Cargando la revisión guardada.");
    clearReference(state);
    dialog.show();
    try {
      const result = await request(state, "?" + new URLSearchParams({selection}));
      if (!current(state)) return;
      if (!validSource(result.source, state)) throw new Error("No se pudo comprobar la revisión fuente.");
      state.source = result.source;
      for (const preparation of result.preparations || []) {
        if (idPattern.test(preparation?.id)) state.preparations.set(preparation.id, preparation);
      }
      fillOptions(state.source.options);
      slider.max = (state.source.duration - 0.001).toFixed(3);
      timeField.max = slider.max;
      slider.value = 0;
      timeField.value = 0;
      el("source-detail").textContent = (state.source.title || "Clip guardado") + " · " + stamp(state.source.duration);
      el("time-label").textContent = "Cargando fotograma del original.";
      el("workspace").hidden = false;
      status("");
      showPreparations(state);
      updateControls(state);
      original.src = state.source.original_url;
      if (preparationId) await refresh(state, preparationId, true);
    } catch (error) {
      if (current(state)) status(error.message);
    }
  }

  async function mutate(state, suffix, payload) {
    if (!current(state) || state.busy) return;
    state.busy = true;
    updateControls(state);
    const approving = suffix.endsWith("/approve");
    status(approving ? "Guardando la variante…" : "Solicitando la preparación del seguimiento…", approving ? "ring" : "person");
    try {
      const result = await request(state, suffix, payload);
      if (current(state)) showPreparation(state, result);
    } catch (error) {
      if (current(state)) status(error.message);
    } finally {
      if (current(state)) {
        state.busy = false;
        updateControls(state);
      }
    }
  }

  function manual() {
    const state = view;
    if (!state?.source || state.busy) return;
    close();
    const [kind, sourceId, revision] = state.manualSelection.split(":");
    if (kind === "export") {
      void editorial.openFormat(state.id, sourceId, Number(revision));
      return;
    }
    const heading = document.getElementById("mvp-heading");
    if (heading) {
      heading.parentElement.open = true;
      heading.focus();
    }
  }

  el("close").addEventListener("click", close);
  el("manual").addEventListener("click", manual);
  dialog.addEventListener("cancel", event => {
    event.preventDefault();
    close();
  });
  original.addEventListener("loadedmetadata", () => { if (view) seek(view); });
  original.addEventListener("loadeddata", () => paintFrame(view));
  original.addEventListener("seeked", () => paintFrame(view));
  original.addEventListener("error", () => { if (view) status("No se pudo cargar el fotograma del original."); });
  slider.addEventListener("input", () => {
    timeField.value = slider.value;
    el("time-label").textContent = stamp(slider.valueAsNumber) + " en el clip";
    el("frame").disabled = true;
  });
  slider.addEventListener("change", () => {
    if (!view?.source) return;
    clearReference(view);
    if (view.preparation?.status === "completed") status("Elegí la nueva referencia y prepará el seguimiento para revisar los cambios.");
    seek(view);
  });
  timeField.addEventListener("change", () => {
    if (!timeField.reportValidity()) return;
    slider.value = timeField.value;
    slider.dispatchEvent(new Event("change"));
  });
  el("frame").addEventListener("click", () => {
    if (view?.frameReady) setReference(view, slider.valueAsNumber, readRegion());
  });
  el("fields").addEventListener("input", event => {
    if (!view || [slider, timeField].includes(event.target)) return;
    updateControls(view);
    if (view.preparation?.status === "completed") {
      if (matches(view, view.preparation)) showStatus(view.preparation);
      else status("Prepará el seguimiento para revisar los cambios.");
    }
  });
  const area = el("select-area");
  area.addEventListener("pointerdown", event => {
    if (!view || area.dataset.reference !== "true" || event.button !== 0 || !event.isPrimary) return;
    event.preventDefault();
    area.setPointerCapture(event.pointerId);
    view.drag = {pointer: event.pointerId, start: position(event)};
  });
  area.addEventListener("pointermove", event => {
    if (view?.drag?.pointer !== event.pointerId) return;
    view.drag.area = dragRegion(view, event);
    updateControls(view);
  });
  area.addEventListener("pointerup", event => {
    if (view?.drag?.pointer !== event.pointerId) return;
    const region = dragRegion(view, event);
    view.drag = null;
    if (region.width >= 0.025 && region.height >= 0.025) fillRegion(region);
    updateControls(view);
  });
  area.addEventListener("pointercancel", () => {
    if (!view?.drag) return;
    view.drag = null;
    updateControls(view);
  });
  el("preparations").addEventListener("change", () => {
    const state = view;
    if (!state) return;
    const id = el("preparations").value;
    if (state.preparations.has(id)) void refresh(state, id, true);
    else {
      state.preparation = null;
      clearReference(state);
      updateControls(state);
      status("");
    }
  });
  el("form").addEventListener("submit", event => {
    event.preventDefault();
    const state = view;
    if (!state || el("prepare").disabled) return;
    void mutate(state, "", body(state, state.preparation?.status === "failed" && matches(state, state.preparation)));
  });
  el("accept").addEventListener("change", () => { if (view) updateReview(view); });
  el("reselect").addEventListener("click", () => {
    if (!view) return;
    clearReference(view);
    updateControls(view);
    slider.focus();
  });
  el("approve").addEventListener("click", () => {
    if (!view || el("approve").disabled) return;
    void mutate(view, "/" + view.preparation.id + "/approve", {accept_losses: el("accept").checked});
  });
  el("open").addEventListener("click", () => {
    const state = view;
    const id = state?.preparation?.saved_export?.id;
    if (!idPattern.test(id)) return;
    close();
    void editorial.focusSource(state.id, {kind: "export", id}, "[data-person-follow]");
  });

  advanced.register("follow", dialog, close, () => Boolean(view?.reference && (!view.preparation?.saved_export
    || !matches(view, view.preparation))));
  window.ClipForgePersonFollow = {button, configure, selectProject};
})();
