"use strict";

const BETA_JOB_ID = /^[a-f0-9]{32}$/;
const BETA_CLIP = /^clip_[0-9]{2}\.mp4$/;
const BETA_CHUNK_BYTES = 8 * 1024 * 1024;
const BETA_PAGE_SIZE = 12;
const BETA_STATUS = {
  awaiting_upload: "Carga pendiente",
  queued: "Pendiente",
  validating: "Procesando · validando el video",
  transcribing: "Procesando · transcribiendo la voz",
  rendering: "Preparando clips",
  completed: "Completado",
  failed: "Fallido",
};
const BETA_CAPTION_STATUS = {
  unmodified: "Puedes generar subtítulos desde el original guardado.",
  draft: "Estilo guardado. Genera el clip para descargar esta versión.",
  queued: "Subtítulos en cola.",
  rendering: "Generando una nueva versión del clip.",
  failed: "Falló la generación de subtítulos.",
  no_speech: "No hay voz detectable en este recorte.",
};
const BETA_PROJECT_DELETED = "Proyecto eliminado de tu cuenta";
const BETA_PROJECT_UNAVAILABLE = "Trabajo no disponible.";

function betaUploadLocation(value) {
  let url;
  try {
    url = new URL(value);
  } catch (_) {
    throw new Error("No se pudo validar la autorización de carga.");
  }
  if (url.origin !== "https://storage.googleapis.com" || url.username || url.password || url.hash) {
    throw new Error("El destino de carga no está autorizado.");
  }
  return url.href;
}

function betaCommittedOffset(range, size) {
  if (!range) return 0;
  const match = /^bytes=0-([0-9]+)$/.exec(range);
  const next = match ? Number(match[1]) + 1 : NaN;
  if (!Number.isSafeInteger(next) || next <= 0 || next >= size) {
    throw new Error("El almacenamiento devolvió un avance de carga inválido.");
  }
  return next;
}

async function betaUploadFile(url, file, onProgress) {
  const location = betaUploadLocation(url);
  const maximumRequests = Math.ceil(file.size / BETA_CHUNK_BYTES) + 8;
  let offset = 0;
  let checkStatus = false;
  let failures = 0;
  let stalled = 0;
  for (let attempt = 0; attempt < maximumRequests; attempt += 1) {
    const end = Math.min(offset + BETA_CHUNK_BYTES, file.size);
    const headers = { "Content-Range": checkStatus
      ? "bytes */" + file.size
      : "bytes " + offset + "-" + (end - 1) + "/" + file.size };
    if (!checkStatus) headers["Content-Type"] = "video/mp4";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120_000);
    let response;
    try {
      response = await fetch(location, {
        method: "PUT",
        headers,
        body: checkStatus ? undefined : file.slice(offset, end),
        credentials: "omit",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        signal: controller.signal,
      });
    } catch (_) {
      // The upload URL is private. Do not display network diagnostics containing it.
    } finally {
      clearTimeout(timer);
    }
    if (response?.redirected) throw new Error("El almacenamiento cambió el destino de carga.");
    if (!response || response.status === 408 || response.status === 429 || response.status >= 500) {
      failures += 1;
      if (failures > 2) throw new Error("La carga se interrumpió. Mantén el archivo seleccionado y vuelve a pulsar «Subir y procesar».");
      checkStatus = true;
      await new Promise(resolve => setTimeout(resolve, 350 * failures));
      continue;
    }
    if (response.status === 200 || response.status === 201) {
      onProgress(file.size);
      return;
    }
    if (response.status === 412) {
      // Another response may have already completed the same create-only object.
      // The authenticated start endpoint verifies the object before enqueuing.
      return;
    }
    if (response.status !== 308) {
      throw new Error("La carga se rechazó o venció. Vuelve a pulsar «Subir y procesar» para continuar.");
    }
    const next = betaCommittedOffset(response.headers.get("Range"), file.size);
    if (!checkStatus && next <= offset) {
      checkStatus = true;
      continue;
    }
    if (next < offset || (!checkStatus && next > end)) {
      throw new Error("El almacenamiento devolvió un avance de carga inesperado.");
    }
    if (next === offset) {
      stalled += 1;
      if (stalled > 2) throw new Error("El almacenamiento no pudo confirmar el avance de la carga.");
    } else {
      failures = 0;
      stalled = 0;
    }
    offset = next;
    onProgress(offset);
    checkStatus = false;
  }
  throw new Error("La carga quedó incompleta. Vuelve a pulsar «Subir y procesar».");
}

function betaText(tag, content, className) {
  const node = document.createElement(tag);
  node.textContent = content;
  if (className) node.className = className;
  return node;
}

function betaStatus(status, leaseExpired = false) {
  if (leaseExpired === true) return "Verificando el intento de procesamiento…";
  return Object.hasOwn(BETA_STATUS, status) ? BETA_STATUS[status] : "Estado pendiente de confirmar";
}

function betaClipProgress(project) {
  const progress = project?.clip_progress;
  if (!Number.isSafeInteger(progress?.total) || progress.total < 1
      || !["available", "pending", "failed"].every(key => Number.isSafeInteger(progress[key]) && progress[key] >= 0)
      || progress.available + progress.pending + progress.failed !== progress.total) return "";
  const count = progress.available + " de " + progress.total + " clips disponibles";
  const errors = progress.failed ? " · " + progress.failed + (progress.failed === 1 ? " clip con error" : " clips con error") : "";
  if (["complete", "partial"].includes(progress.outcome)) {
    return "Procesamiento finalizado · " + count + errors;
  }
  if (project.lease_expired === true) return count + " · verificando el intento de procesamiento" + errors;
  if (project.status === "queued") return count + " · esperando turno para continuar" + errors;
  if (!progress.pending) return count + " · finalizando el procesamiento" + errors;
  return (progress.available ? count + "; preparando los restantes" : "Preparando clips · " + count) + errors;
}

function betaAvailableClips(job) {
  if (!(job?.status === "completed" || job?.clip_progress) || !Array.isArray(job.clips)) return [];
  return job.clips.filter(clip => BETA_CLIP.test(clip.file));
}

function betaFileSize(bytes) {
  const gib = 1024 ** 3;
  const unit = bytes >= gib ? gib : 1024 ** 2;
  return (bytes / unit).toLocaleString("es", { maximumFractionDigits: 2 }) + (unit === gib ? " GiB" : " MiB");
}

function betaLimitsAreValid(limits) {
  return limits && ["max_bytes", "min_duration_seconds", "max_duration_seconds", "max_dimension",
    "worker_concurrency", "active_jobs_per_user"].every(key => Number.isSafeInteger(limits[key]) && limits[key] > 0)
    && limits.max_duration_seconds >= limits.min_duration_seconds
    && Array.isArray(limits.formats) && limits.formats.length > 0
    && limits.formats.every(item => typeof item === "string" && item.length > 0)
    && limits.selection_mode === "heuristic_voice";
}

function betaValidateFile(file, limits) {
  if (!file || !/\.mp4$/i.test(file.name)) throw new Error("Selecciona un archivo MP4.");
  if (file.size === 0) throw new Error("El archivo está vacío.");
  if (file.size > limits.max_bytes) throw new Error("El video supera el máximo de " + betaFileSize(limits.max_bytes) + ".");
}

function betaSafeMessage(value, fallback) {
  return typeof value === "string" && value.length <= 200 && !value.includes("://") ? value : fallback;
}

function betaCaptionOutput(jobId, file, captions) {
  if (!["completed", "no_speech"].includes(captions?.status)
    || !BETA_CLIP.test(file) || !BETA_JOB_ID.test(jobId)) return null;
  const output = captions.output;
  const jobPath = "/jobs/" + jobId;
  const original = jobPath + "/clips/" + file;
  const variant = BETA_JOB_ID.test(output?.id) ? jobPath + "/exports/" + output.id + "/files/clip" : "";
  if (!output || (output.mp4 !== original && (!variant || output.mp4 !== variant + ".mp4"))) return null;
  const files = {mp4: output.mp4, burn_subtitles: output.burn_subtitles === true, logo: output.logo ?? null};
  for (const format of ["srt", "vtt"]) {
    const expected = output.mp4 === original ? original + "/subtitles/" + format : variant + "." + format;
    if (output[format] === expected) files[format] = expected;
  }
  return files;
}

function betaCaptionMessage(captions, output) {
  if (captions?.status === "queued" || captions?.status === "rendering") {
    if (captions.status === "queued" && captions.after_process === true) {
      return "Subtítulos en cola. Se generarán cuando se libere el turno de procesamiento de este trabajo.";
    }
    return BETA_CAPTION_STATUS[captions.status];
  }
  const fallback = output?.burn_subtitles ? "Subtítulos incrustados"
    : BETA_CAPTION_STATUS[captions?.status] || "";
  return betaSafeMessage(captions?.notice, fallback);
}

function betaCaptionSidecars(container, output, file) {
  for (const [format, name] of [["srt", "SRT"], ["vtt", "WebVTT"]]) {
    if (!output?.[format]) continue;
    const link = betaText("a", "Descargar " + name);
    link.href = output[format];
    link.download = file.replace(/mp4$/, format);
    container.append(link);
  }
}

async function betaJson(auth, path, options) {
  const response = await auth.fetch(path, options);
  let payload;
  try {
    payload = await response.json();
  } catch (_) {
    if (response.ok) throw new Error("No se pudo leer la respuesta. Inténtalo de nuevo en un momento.");
  }
  if (!response.ok) {
    const message = betaSafeMessage(payload?.detail, "No se pudo completar la solicitud. Inténtalo de nuevo en un momento.");
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return payload;
}

async function initBeta() {
  const auth = window.ClipForgeAuth;
  const element = id => document.getElementById(id);
  const workspace = element("beta-workspace");
  const user = await auth.ready;
  if (!workspace || !user) return;
  const json = (path, options) => betaJson(auth, path, options);
  const uploadForm = element("upload-form");
  const uploadInput = element("upload-video");
  const uploadSubmit = element("upload-submit");
  const uploadProgress = element("upload-progress");
  const uploadStatus = element("upload-status");
  const uploadBurnSubtitles = element("upload-burn-subtitles");
  const caption = suffix => element("clip-caption-" + suffix);
  const captionFields = window.ClipForgeCaptionFields;
  const captionHighlight = captionFields?.mountCaptionHighlight(caption, caption("preview"), paintCaptionSample);
  const logos = window.ClipForgeLogos;
  const deleteDialog = element("project-delete-dialog");
  const zipActions = element("clip-zip-actions");
  const zipButton = element("clip-zip-download");
  const zipStatus = element("clip-zip-status");
  const zipSelection = new Map();
  const zipCandidates = new Map();
  const zipPublicationSelection = new Map();
  let zipPublicationRevisions = new Map();
  let zipProject;
  let zipRequest;

  let limits;
  let uploadBusy = false;
  let pendingUpload;
  let job;
  let selectedId;
  let jobRequest;
  let pollTimer;
  let projects = [];
  let projectsRequest;
  let projectsOffset = 0;
  let captionView;
  let deleteTarget;
  let deleteBusy = false;
  const unavailableProjects = new Set();
  const projectEvents = typeof BroadcastChannel === "function" && BETA_JOB_ID.test(user.id)
    ? new BroadcastChannel("clipforge-beta-projects:" + user.id) : null;
  const clipLogos = logos.mount("clip-caption-logos", updateCaptionSample);
  const savedStyles = captionFields?.mountCaptionStyles("clip-caption-styles", {
    createButton: caption("save-style"),
    style: () => captionFields.editorStyle(caption, captionView?.data?.style),
    snapshot: () => captionView?.data?.style_template,
    validateLogo: clipLogos.reportValidity,
    logo: clipLogos.read,
    apply: item => saveCaptions(false, item),
    applyAll: item => saveCaptions(true, item),
    canApplyAll: () => !captionView?.quick,
  });

  function renderProjects() {
    const list = element("project-list");
    list.replaceChildren();
    for (const project of projects) {
      if (!BETA_JOB_ID.test(project.id)) continue;
      const item = document.createElement("li");
      item.dataset.projectId = project.id;
      const link = betaText("a", project.title || "Video " + project.id.slice(0, 8));
      link.href = "/?job=" + project.id;
      if (selectedId === project.id) link.setAttribute("aria-current", "true");
      link.addEventListener("click", event => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        void openJob(project.id);
      });
      const status = betaClipProgress(project) || betaStatus(project.status, project.lease_expired);
      item.append(link, betaText("p", status, "muted"));
      list.append(item);
    }
  }

  async function loadProjects(append = false) {
    if (append && projectsRequest) return;
    projectsRequest?.abort();
    const request = new AbortController();
    projectsRequest = request;
    const status = element("projects-status");
    const more = element("more-projects");
    more.disabled = true;
    try {
      const offset = append ? projectsOffset : 0;
      const data = await json("/projects?limit=" + BETA_PAGE_SIZE + "&offset=" + offset, {signal: request.signal});
      if (request.signal.aborted) return;
      const loaded = new Set(append ? projects.map(project => project.id) : []);
      const incoming = data.projects.filter(project => !unavailableProjects.has(project.id) && !loaded.has(project.id));
      projects = append ? [...projects, ...incoming] : incoming;
      projectsOffset = offset + data.projects.length;
      renderProjects();
      more.hidden = data.has_more !== true;
      status.textContent = projects.length ? "" : "Todavía no tienes trabajos. Sube un video para empezar.";
    } catch (error) {
      if (!request.signal.aborted) status.textContent = error.message;
    } finally {
      if (projectsRequest === request) {
        projectsRequest = undefined;
        more.disabled = false;
      }
    }
  }

  function zipToken(clip) {
    const data = clip.captions;
    if (!betaCaptionOutput(selectedId, clip.file, data) || !Number.isSafeInteger(data.revision)
        || data.revision < 1 || !/^(?:[a-f0-9]{32}|[a-f0-9]{64})$/.test(data.output.id)) return null;
    return [clip.file, data.revision, data.output.id].join(":");
  }

  function syncZipProject() {
    const id = job?.id === selectedId ? selectedId : undefined;
    if (zipProject !== id) {
      zipRequest?.abort();
      zipRequest = undefined;
      zipProject = id;
      zipSelection.clear();
      zipCandidates.clear();
      zipPublicationSelection.clear();
      zipPublicationRevisions = new Map();
      zipStatus.textContent = "";
      updateZipActions();
    }
  }

  function updateZipActions() {
    zipActions.hidden = ![...zipCandidates.values()].some(entries => entries.size);
    zipButton.disabled = !zipSelection.size || Boolean(zipRequest);
    for (const field of document.querySelectorAll("[data-publication-zip]")) updateZipPublication(field);
  }

  function updateZipPublication(field) {
    const token = field.dataset.publicationZip;
    const revision = zipPublicationRevisions.get(token);
    field.parentElement.hidden = !revision;
    field.disabled = zipSelection.get(field.dataset.zipKey) !== token;
    field.checked = zipPublicationSelection.get(token) === revision && Boolean(revision);
    field.nextElementSibling.textContent = revision ? "Incluir textos guardados · revisión " + revision + " en ZIP" : "";
  }

  function showZipSelection() {
    const count = zipSelection.size;
    const texts = zipPublicationSelection.size;
    zipStatus.textContent = count ? count + (count === 1 ? " clip seleccionado" : " clips seleccionados")
      + (texts ? " · " + texts + " con textos" : "") + "." : "";
  }

  function syncZipSource(id, source, entries) {
    if (id !== zipProject) return;
    const tokens = new Map(entries.filter(([, token]) => token));
    zipCandidates.set(source, tokens);
    const prefix = source + ":";
    for (const [key, token] of zipSelection) {
      if (!key.startsWith(prefix) || tokens.get(key.slice(prefix.length)) === token) continue;
      zipSelection.delete(key);
      zipPublicationSelection.delete(token);
      zipStatus.textContent = "Un clip cambió de versión. Selecciónalo de nuevo para incluirlo.";
    }
    updateZipActions();
  }

  function zipCheckbox(id, source, item, title) {
    const token = id === zipProject && zipCandidates.get(source)?.get(item);
    if (!token) return null;
    const key = source + ":" + item;
    const label = betaText("label", "Incluir " + title + " en ZIP", "beta-check");
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    if (source !== "automatic") checkbox.dataset.archiveId = item;
    checkbox.checked = zipSelection.get(key) === token;
    checkbox.addEventListener("change", () => {
      if (id !== zipProject || zipCandidates.get(source)?.get(item) !== token) return;
      if (checkbox.checked) zipSelection.set(key, token);
      else {
        zipSelection.delete(key);
        zipPublicationSelection.delete(token);
      }
      updateZipActions();
      showZipSelection();
    });
    label.prepend(checkbox);
    const publication = betaText("label", "", "beta-check");
    const publicationField = document.createElement("input");
    publicationField.type = "checkbox";
    publicationField.dataset.publicationZip = token;
    publicationField.dataset.zipKey = key;
    publicationField.addEventListener("change", () => {
      const revision = zipPublicationRevisions.get(token);
      if (id !== zipProject || zipSelection.get(key) !== token || !revision) return;
      if (publicationField.checked) zipPublicationSelection.set(token, revision);
      else zipPublicationSelection.delete(token);
      showZipSelection();
    });
    publication.append(publicationField, document.createElement("span"));
    updateZipPublication(publicationField);
    const container = document.createElement("div");
    container.append(label, publication);
    return container;
  }

  window.ClipForgeZip = {
    syncExports(id, source, exports) {
      syncZipSource(id, source, exports.map(item => {
        const token = typeof item.archive_selection === "string" ? item.archive_selection : "";
        const match = /^export:([a-f0-9]{32}):[1-9][0-9]{0,9}$/.exec(token);
        return [item.id, item.status === "completed" && match?.[1] === item.id ? token : null];
      }));
    },
    syncPublications(id, revisions) {
      if (id !== zipProject) return;
      zipPublicationRevisions = new Map(revisions);
      for (const [token, revision] of zipPublicationSelection) {
        if (zipPublicationRevisions.get(token) === revision) continue;
        zipPublicationSelection.delete(token);
        zipStatus.textContent = "Los textos de un clip cambiaron. Seleccioná la revisión que quieras incluir.";
      }
      updateZipActions();
    },
    includeExport: zipCheckbox,
  };

  async function downloadZip() {
    if (zipRequest || !zipSelection.size || !BETA_JOB_ID.test(zipProject)) return;
    const id = zipProject;
    const approved = new Map(zipSelection);
    const approvedTexts = new Map(zipPublicationSelection);
    const tokens = [...approved.values()];
    const params = new URLSearchParams(tokens.map(token => ["selection", token]));
    for (const [token, revision] of approvedTexts) params.append("publication", token + "~" + revision);
    const path = "/jobs/" + id + "/clips.zip?" + params.toString();
    const request = new AbortController();
    zipRequest = request;
    zipButton.disabled = true;
    zipStatus.textContent = "Comprobando los clips seleccionados…";
    try {
      const info = await json(path + "&inspect=1", {signal: request.signal});
      if (request.signal.aborted || zipProject !== id) return;
      if (approved.size !== zipSelection.size || [...approved].some(([key, token]) => zipSelection.get(key) !== token)
          || approvedTexts.size !== zipPublicationSelection.size
          || [...approvedTexts].some(([token, revision]) => zipPublicationSelection.get(token) !== revision)) {
        zipStatus.textContent = "La selección cambió. Vuelve a pulsar Descargar ZIP.";
        return;
      }
      if (info.clips !== tokens.length || !Number.isSafeInteger(info.bytes) || info.bytes <= 0 || info.bytes > info.max_bytes) {
        throw new Error("No se pudo comprobar el tamaño del ZIP.");
      }
      const link = document.createElement("a");
      link.href = path;
      link.download = "clipforge-clips.zip";
      document.body.append(link);
      link.click();
      link.remove();
      zipStatus.textContent = "Descarga iniciada para " + tokens.length + (tokens.length === 1 ? " clip." : " clips.");
    } catch (error) {
      if (!request.signal.aborted && zipProject === id) zipStatus.textContent = error.message;
    } finally {
      if (zipRequest === request) {
        zipRequest = undefined;
        updateZipActions();
      }
    }
  }

  function renderJob() {
    const clips = betaAvailableClips(job);
    syncZipProject();
    window.ClipForgePublication?.selectProject(zipProject || null);
    window.ClipForgeTranslation?.selectProject(zipProject || null);
    window.ClipForgePauses?.selectProject(zipProject || null);
    window.ClipForgeAudioReview?.selectProject(zipProject || null);
    window.ClipForgePersonFollow?.selectProject(zipProject || null);
    window.ClipForgeMvp?.selectJob(job, clips.length > 0);
    window.ClipForgeEditorial?.selectJob(job, clips.length > 0);
    window.ClipForgeTranscript?.selectJob(job);
    const title = projects.find(project => project.id === selectedId)?.title;
    element("job-title").textContent = title || job?.source_filename || "Revisar clips";
    const startExisting = element("start-existing");
    startExisting.hidden = !["awaiting_upload", "queued"].includes(job?.status);
    startExisting.textContent = job?.status === "queued" ? "Intentar activar el trabajo" : "Procesar video guardado";
    const retryJob = element("retry-job");
    const recoverClips = job?.clip_progress?.outcome === "partial";
    retryJob.hidden = !(job?.status === "failed" || recoverClips) || job.retryable !== true;
    retryJob.textContent = recoverClips ? "Recuperar clips pendientes" : "Reintentar procesamiento";
    const removeJob = element("delete-project");
    removeJob.hidden = !job;
    element("job-actions").hidden = startExisting.hidden && retryJob.hidden && removeJob.hidden;
    if (captionView?.id !== selectedId) closeCaptions();
    element("job-error").textContent = job?.status === "failed"
      ? betaSafeMessage(job.pilot === true ? job.error : null, "El procesamiento falló.")
      : "";
    const progress = betaClipProgress(job);
    element("heuristic-heading").hidden = !clips.length && !progress;
    const status = element("job-status");
    const message = progress || (!job ? "Consultando el trabajo…"
      : job.status === "awaiting_upload" ? "Carga pendiente. Si terminaste de transferir el video, puedes procesarlo desde aquí."
      : job.status === "completed" ? "Completado · " + clips.length + (clips.length === 1 ? " clip" : " clips")
      : job.status === "queued" && job.dispatch_status === "pending"
        ? "Pendiente. No se pudo activar el procesamiento. Se volverá a intentar."
      : betaStatus(job.status, job.lease_expired));
    if (status.textContent !== message) status.textContent = message;
    const limited = Boolean(job?.clip_progress && job.clip_progress.outcome !== "complete");
    const applyAll = caption("apply-all");
    const scope = !limited ? "Aplicar a todos los clips"
      : clips.length === 1 ? "Aplicar al clip disponible"
      : "Aplicar a los " + clips.length + " clips disponibles";
    if (applyAll.textContent !== scope) applyAll.textContent = scope;
    const templateApplyAll = caption("styles").querySelector('[data-style-action="apply-all"]');
    const templateScope = limited ? scope.replace("Aplicar", "Aplicar estilo") : "Aplicar estilo a todos";
    if (templateApplyAll && templateApplyAll.textContent !== templateScope) templateApplyAll.textContent = templateScope;
    syncCaptionRender();
    syncZipSource(selectedId, "automatic", clips.map(clip => [clip.file, zipToken(clip)]));
    renderClipCards(clips);
  }

  function renderClipCards(clips) {
    const planned = job?.clip_progress?.items;
    const available = new Map(clips.map(clip => [clip.file, clip]));
    const entries = Array.isArray(planned) ? planned.filter(item => BETA_CLIP.test(item.id)).map(item => {
      const clip = available.get(item.id);
      available.delete(item.id);
      return {file: item.id, clip, status: clip ? "available" : item.status === "failed" ? "failed" : "pending"};
    }) : [];
    for (const [file, clip] of available) entries.push({file, clip, status: "available"});
    const cards = element("clip-list");
    const currentCards = new Map([...cards.children].map(card => [card.dataset.clipFile, card]));
    const nextCards = [];
    for (const {file, clip, status} of entries) {
      const cardKey = selectedId + ":" + JSON.stringify([file, status, Array.isArray(planned), clip?.captions, clip?.start, clip?.end]);
      const current = currentCards.get(file);
      if (current?.dataset.renderKey === cardKey) {
        nextCards.push(current);
        continue;
      }
      const card = document.createElement("article");
      card.className = "beta-clip";
      card.dataset.clipFile = file;
      card.dataset.clipStatus = status;
      card.dataset.renderKey = cardKey;
      const label = "Clip " + Number(file.slice(5, 7));
      card.append(betaText("h3", label));
      if (!clip) {
        card.append(betaText("p", status === "failed" ? "No se pudo preparar este clip." : "Pendiente de publicación", "muted"));
        nextCards.push(card);
        continue;
      }
      if (Array.isArray(planned)) card.append(betaText("p", "Clip disponible", "muted"));
      const path = "/jobs/" + selectedId + "/clips/" + clip.file;
      const output = betaCaptionOutput(selectedId, clip.file, clip.captions);
      const filePath = output?.mp4 || path;
      const player = document.createElement("video");
      player.controls = true;
      player.playsInline = true;
      player.preload = "none";
      player.src = filePath + "?inline=true";
      player.setAttribute("aria-label", label);
      const actions = document.createElement("div");
      actions.className = "actions";
      const initial = ["draft", "queued", "rendering", "failed"].includes(clip.captions?.status) && !output;
      const download = betaText("a", output?.logo ? "Descargar MP4 con logo" : initial ? "Descargar MP4 inicial" : "Descargar MP4");
      download.href = filePath;
      download.download = clip.file;
      const variant = clip.captions?.status === "draft" ? " inicial" : "";
      download.setAttribute("aria-label", "Descargar " + label + variant + " en MP4" + (output?.logo ? " con logo" : ""));
      actions.append(download);
      const mediaSelection = zipToken(clip);
      const publication = window.ClipForgePublication?.action(selectedId, mediaSelection, label);
      if (publication) actions.append(publication);
      const translation = mediaSelection && output.srt && window.ClipForgeTranslation?.button(selectedId, {
        kind: "automatic", id: clip.file, revision: clip.captions.revision, selection: mediaSelection,
      });
      if (translation) actions.append(translation);
      const pause = mediaSelection && window.ClipForgePauses?.button(selectedId, {
        kind: "automatic", id: clip.file, revision: clip.captions.revision, selection: mediaSelection,
        start: clip.start, end: clip.end,
      });
      if (pause) actions.append(pause);
      const follow = window.ClipForgePersonFollow?.button(selectedId, mediaSelection, clip.end - clip.start);
      if (follow) actions.append(follow);
      if (output?.mp4 && output.mp4 !== path) {
        const original = betaText("a", "MP4 inicial");
        original.href = path;
        original.download = clip.file;
        actions.append(original);
      }
      betaCaptionSidecars(actions, output, clip.file);
      const correct = betaText("button", "Corregir texto", "secondary");
      correct.type = "button";
      correct.addEventListener("click", () => openCaptions(clip.file, {quick: true, time: player.currentTime}));
      actions.append(correct);
      const edit = betaText("button", "Editar subtítulos", "secondary");
      edit.type = "button";
      edit.addEventListener("click", () => openCaptions(clip.file));
      actions.append(edit);
      if (clip.captions?.retryable === true) {
        const retry = betaText("button", "Reintentar subtítulos", "secondary");
        retry.type = "button";
        retry.addEventListener("click", () => retryCaptions(clip.file, retry));
        actions.append(retry);
      }
      if (Number.isFinite(clip.start) && Number.isFinite(clip.end)) {
        card.append(betaText("p", clip.start.toFixed(1) + "–" + clip.end.toFixed(1) + " s del original", "muted"));
      }
      const captionsMessage = [betaCaptionMessage(clip.captions, output), output?.logo ? "Con logo" : ""].filter(Boolean).join(" · ");
      if (captionsMessage) {
        const state = betaText("p", captionsMessage, "muted");
        state.setAttribute("role", "status");
        card.append(state);
      }
      const timeline = output && clip.captions.output.highlight;
      const highlight = captionFields?.highlightExportText(timeline);
      if (highlight) {
        const note = betaText("p", highlight, "muted caption-highlight-version");
        if (timeline.version) note.dataset.version = timeline.version;
        card.append(note);
      }
      card.append(player, actions);
      const include = zipCheckbox(selectedId, "automatic", clip.file, label);
      if (include) card.append(include);
      nextCards.push(card);
    }
    for (const card of [...cards.children]) {
      if (!nextCards.includes(card)) {
        const player = card.querySelector("video");
        if (player) {
          player.pause();
          player.removeAttribute("src");
          player.load();
        }
        card.remove();
      }
    }
    nextCards.forEach((card, index) => {
      if (cards.children[index] !== card) cards.insertBefore(card, cards.children[index] ?? null);
    });
  }

  function captionPath(id, file) {
    return "/jobs/" + id + "/clips/" + file + "/captions";
  }

  function availableClip(file) {
    return BETA_CLIP.test(file) && betaAvailableClips(job).some(clip => clip.file === file);
  }

  function closeCaptions() {
    if (!captionView) return;
    captionView = undefined;
    captionHighlight?.sync(null);
    savedStyles?.reset();
    clipLogos.reset();
    logos.show(caption("sample").querySelector(".caption-frame"), null);
    caption("editor").hidden = true;
    caption("form").hidden = true;
    caption("fields").disabled = false;
    caption("cues").replaceChildren();
    caption("downloads").replaceChildren();
    caption("downloads").hidden = true;
    const player = caption("preview");
    player.pause();
    player.removeAttribute("src");
    player.load();
    player.hidden = true;
  }

  function captionStyle(view) {
    return captionFields.styleControls(caption, view.data.style);
  }

  function updateCaptionSample() {
    if (!captionView?.data) return;
    const style = captionView.quick ? captionView.data.style : captionStyle(captionView);
    let context = null;
    if (style.subtitle_highlight_enabled) {
      const data = captionView.data;
      const container = caption("cues");
      const quickInputs = captionView.quick ? container.querySelectorAll("textarea") : null;
      const cues = quickInputs ? data.cues.map((cue, index) => ({...cue, text: quickInputs[index]?.value ?? cue.text}))
        : captionFields.readCues(container);
      const version = data.word_highlight?.version;
      context = {enabled: true, id: captionView.id, offset: 0,
        body: cues.length ? {start: data.start, end: data.end, cues, ...(version ? {version} : {})} : null,
        hint: cues.length ? "" : "Agregá subtítulos para usar el resaltado."};
    }
    captionHighlight?.sync(context);
    paintCaptionSample();
  }

  function paintCaptionSample() {
    if (!captionView?.data) return;
    const style = captionView.quick ? captionView.data.style : captionStyle(captionView);
    const logo = captionView.quick ? captionView.data.logo : clipLogos.read();
    captionFields.showCaptionSample(caption("sample"), caption("cues"), style, logo, !captionView.quick, captionHighlight?.sample());
  }

  function quickCueRow(cue, index) {
    const row = betaText("div", "", "editorial-cue");
    const range = "Subtítulo " + (index + 1) + " · " + cue.start.toFixed(3) + "–" + cue.end.toFixed(3) + " s";
    const field = captionFields.cueInput("Texto del subtítulo", "text", cue.text);
    field.firstElementChild.setAttribute("aria-label", range + " — Texto del subtítulo");
    row.append(betaText("p", range, "muted"), field);
    return row;
  }

  function syncCaptionRender(state) {
    const view = captionView;
    if (!view || view.id !== selectedId) return;
    const current = state || job?.clips?.find(clip => clip.file === view.file)?.captions;
    if (view.data && (!Number.isSafeInteger(current?.revision) || current.revision < view.data.revision)) return;
    const downloads = caption("downloads");
    if (view.quick && current?.revision > view.data?.revision) {
      downloads.hidden = true;
      caption("status").textContent = "Hay otra revisión guardada. Vuelve a abrir el clip para continuar.";
      return;
    }
    const output = betaCaptionOutput(view.id, view.file, current);
    const base = "/jobs/" + view.id + "/clips/" + view.file;
    const mediaPath = (output?.mp4 || base) + "?inline=true";
    const player = caption("preview");
    const exportReady = output && current?.revision === view.data?.revision;
    downloads.hidden = !exportReady || view.dirty;
    const key = JSON.stringify([current?.status, current?.notice, current?.revision, current?.after_process, mediaPath,
      Boolean(exportReady), Boolean(output?.logo), output?.srt, output?.vtt]);
    if (key === view.renderKey) return;
    view.renderKey = key;
    if (player.getAttribute("src") !== mediaPath) player.src = mediaPath;
    player.hidden = false;
    const message = exportReady && (output.burn_subtitles || output.logo)
      ? "Versión lista para descargar." : betaCaptionMessage(current, output);
    caption("status").textContent = message;
    player.setAttribute("aria-label", output ? "Vista previa del MP4 disponible" : "Vista previa del clip inicial");
    downloads.replaceChildren();
    if (exportReady) {
      const mp4 = betaText("a", output.logo ? "Descargar MP4 con logo" : "Descargar MP4");
      mp4.href = output.mp4;
      mp4.download = view.file;
      downloads.append(mp4);
      betaCaptionSidecars(downloads, output, view.file);
    }
  }

  function mountCaptions(view, data, {preserveCues = false} = {}) {
    if (captionView !== view) return;
    if (!Number.isFinite(data.duration) || data.duration <= 0 || !data.style
      || !Array.isArray(data.cues) || !Number.isSafeInteger(data.revision)) {
      throw new Error("No se pudo verificar la versión del clip.");
    }
    const keepSelection = Boolean(view.data);
    view.data = data;
    if (!preserveCues) view.dirty = false;
    caption("range").textContent = view.quick ? "Tiempos dentro del clip."
      : data.start.toFixed(3) + "–" + data.end.toFixed(3)
        + " s del original. Los tiempos de los subtítulos empiezan en cero para este recorte.";
    captionFields.fillStyleControls(caption, data.style);
    clipLogos.fill(data.logo);
    if (!preserveCues) {
      const rows = view.quick ? data.cues.map(quickCueRow)
        : data.cues.map(cue => captionFields.cueRow(cue, data.duration, updateCaptionSample));
      captionFields.replaceCueRows(caption("cues"), rows, keepSelection);
    }
    const empty = view.quick && !data.cues.length;
    caption("empty").hidden = !empty;
    caption("save").disabled = empty;
    caption("form").hidden = false;
    syncCaptionRender(data);
    updateCaptionSample();
  }

  async function openCaptions(file, {quick = false, time = 0} = {}) {
    if (!availableClip(file) || !captionFields) return;
    if (captionView?.busy) return;
    closeCaptions();
    const view = {id: selectedId, file, quick, busy: true};
    captionView = view;
    const editor = caption("editor");
    editor.dataset.mode = quick ? "quick" : "full";
    editor.hidden = false;
    caption("heading").textContent = (quick ? "Corregir texto" : "Editar subtítulos") + " · Clip " + Number(file.slice(5, 7));
    caption("legend").textContent = quick ? "Subtítulos" : "Estilo y sincronización";
    caption("advanced").hidden = quick;
    caption("logos").hidden = quick;
    caption("add").hidden = quick;
    caption("apply-all").hidden = quick;
    caption("save").textContent = quick ? "Guardar y exportar" : "Guardar y generar clip";
    caption("range").textContent = "";
    caption("status").textContent = "Cargando subtítulos del recorte.";
    editor.scrollIntoView({block: "nearest"});
    try {
      const data = await json(captionPath(view.id, file));
      mountCaptions(view, data);
      if (captionView === view && quick) {
        const active = data.cues.findIndex(cue => cue.start <= time && time < cue.end);
        caption("cues").querySelectorAll("textarea")[Math.max(0, active)]?.focus();
      }
    } catch (error) {
      if (captionView === view) caption("status").textContent = error.message;
    } finally {
      view.busy = false;
    }
  }

  async function saveCaptions(applyAll = false, template = null) {
    const view = captionView;
    if (!view?.data || view.busy || !availableClip(view.file)) return false;
    if (view.quick && (applyAll || (!template && !view.data.cues.length))) return false;
    let style = view.data.style;
    if (!template && !view.quick && !clipLogos.reportValidity()) return false;
    if (!template && (!applyAll || view.quick) && !caption("form").reportValidity()) return false;
    if (!view.quick && !template) {
      style = applyAll ? captionFields.editorStyle(caption, style) : captionStyle(view);
    }
    if (!style) return false;
    const projectRevision = job.caption_style?.revision;
    const limited = Boolean(job.clip_progress && job.clip_progress.outcome !== "complete");
    let scope;
    if (applyAll) {
      if (!Number.isSafeInteger(projectRevision)) {
        caption("status").textContent = "Actualiza el proyecto para consultar el estilo guardado.";
        return false;
      }
      const available = betaAvailableClips(job);
      if (limited) {
        scope = available.map(clip => ({file: clip.file, revision: clip.captions?.revision}));
        if (scope.some(item => !Number.isSafeInteger(item.revision) || item.revision < 1)) {
          caption("status").textContent = "Actualiza el proyecto para comprobar las revisiones disponibles.";
          return false;
        }
      }
      const count = available.length;
      const affected = limited
        ? (count === 1 ? "el clip disponible" : "los " + count + " clips disponibles")
        : (count === 1 ? "el único clip de este proyecto" : "los " + count + " clips de este proyecto");
      const confirmed = window.confirm("El estilo se aplicará a " + affected + " y reemplazará sus ajustes de estilo "
        + "individuales. Se conservarán el original, los recortes y sus textos y tiempos. "
        + (limited ? "Los clips restantes conservarán sus ajustes iniciales. " : "") + "¿Continuar?");
      if (!confirmed) return false;
    }
    let cues = view.data.cues;
    if (!template && !applyAll) {
      cues = view.quick ? [...caption("cues").querySelectorAll("textarea")].map((input, index) => ({
        ...view.data.cues[index], text: input.value,
      })) : captionFields.readCues(caption("cues"));
    }
    const burn = caption("burn").checked;
    view.busy = true;
    caption("fields").disabled = true;
    caption("status").textContent = applyAll ? "Aplicando estilo al proyecto." : "Guardando los subtítulos.";
    try {
      const path = applyAll ? "/jobs/" + view.id + "/captions" : captionPath(view.id, view.file);
      const logo = template ? template.logo ?? null : view.quick ? view.data.logo ?? null : clipLogos.read();
      const body = applyAll ? {style, revision: projectRevision, apply_to_all: true}
        : {style, cues, revision: view.data.revision};
      if (scope) body.clips = scope;
      if (logo || view.data.logo || applyAll) body.logo = logo;
      if (template) {
        body.style_template = {id: template.id, revision: template.revision};
        body.render = false;
      }
      const options = auth.payload(body);
      options.method = "PUT";
      const result = await json(path, options);
      if (captionView !== view) return false;
      const data = applyAll ? await json(captionPath(view.id, view.file)) : result;
      mountCaptions(view, data, {preserveCues: applyAll || Boolean(template)});
      if (captionView === view) {
        if (template && !view.quick) {
          caption("burn").checked = burn;
          updateCaptionSample();
        }
        const action = applyAll ? (limited ? "Estilo guardado para los clips confirmados." : "Estilo del proyecto guardado.")
          : template ? "Estilo aplicado." : view.quick ? "Corrección guardada." : "Subtítulos guardados.";
        const state = betaCaptionMessage(data, betaCaptionOutput(view.id, view.file, data));
        caption("status").textContent = state ? action + " " + state : action;
        await openJob(view.id);
      }
      return captionView === view;
    } catch (error) {
      if (captionView === view) caption("status").textContent = error.status === 409
        ? betaSafeMessage(error.message, "Actualiza el clip y vuelve a intentarlo.") : error.message;
      if (template) throw error;
      return false;
    } finally {
      view.busy = false;
      if (captionView === view) caption("fields").disabled = false;
    }
  }

  async function retryCaptions(file, control) {
    const id = selectedId;
    if (!availableClip(file) || control.disabled) return;
    control.disabled = true;
    try {
      const result = await json(captionPath(id, file) + "/retry", auth.payload({}));
      if (selectedId !== id) return;
      if (captionView?.file === file) syncCaptionRender(result);
      await openJob(id);
    } catch (error) {
      if (selectedId === id) element("job-error").textContent = error.message;
    } finally {
      control.disabled = false;
    }
  }

  function updateJobQuery(id) {
    const url = new URL(location.href);
    if (id) url.searchParams.set("job", id);
    else url.searchParams.delete("job");
    history.replaceState(history.state, "", url);
  }

  function forgetProject(id, message) {
    const changed = !unavailableProjects.has(id);
    unavailableProjects.add(id);
    projects = projects.filter(project => project.id !== id);
    if (pendingUpload?.id === id) {
      pendingUpload = undefined;
      uploadForm.reset();
      uploadStatus.textContent = "";
      if (!uploadBusy) uploadBurnSubtitles.disabled = false;
    }
    try {
      for (const key of ["clipforge-last-job", auth.storageKey?.()]) {
        if (key && localStorage.getItem(key) === id) localStorage.removeItem(key);
      }
    } catch (_) {
      // Browser storage may be unavailable.
    }
    if (deleteDialog.open && deleteTarget === id) deleteDialog.close();
    const linked = new URLSearchParams(location.search).get("job") === id;
    if (linked) updateJobQuery();
    if (selectedId === id) {
      clearTimeout(pollTimer);
      jobRequest?.abort();
      selectedId = undefined;
      job = undefined;
      renderJob();
    }
    if (!selectedId && (linked || message === BETA_PROJECT_DELETED)) {
      element("job-status").textContent = message;
    }
    if (changed) {
      element("more-projects").hidden = true;
      renderProjects();
      void loadProjects();
    }
  }

  async function deleteProject(id) {
    if (deleteBusy || selectedId !== id || deleteTarget !== id || !BETA_JOB_ID.test(id)) return;
    deleteBusy = true;
    const confirm = element("project-delete-confirm");
    const cancel = element("project-delete-cancel");
    const status = element("project-delete-error");
    confirm.disabled = true;
    cancel.disabled = true;
    status.textContent = "";
    try {
      const result = await json("/jobs/" + id + "/deletion", auth.payload({}));
      if (result?.id !== id || result.status !== "deleted") {
        throw new Error("No se pudo confirmar la eliminación del proyecto.");
      }
      forgetProject(id, BETA_PROJECT_DELETED);
      projectEvents?.postMessage({type: "deleted", id});
    } catch (error) {
      if (error.status === 404) forgetProject(id, BETA_PROJECT_UNAVAILABLE);
      else if (selectedId === id) status.textContent = error.message;
    } finally {
      deleteBusy = false;
      confirm.disabled = false;
      cancel.disabled = false;
    }
  }

  async function openJob(id) {
    if (!BETA_JOB_ID.test(id) || unavailableProjects.has(id)) return;
    clearTimeout(pollTimer);
    jobRequest?.abort();
    const request = new AbortController();
    jobRequest = request;
    const originalSelection = selectedId;
    selectedId = id;
    if (id !== originalSelection) {
      job = undefined;
      updateJobQuery(id);
      renderProjects();
      renderJob();
    }
    let hasJob = Boolean(job);
    async function refresh() {
      try {
        const value = await json("/jobs/" + id, {signal: request.signal});
        if (request.signal.aborted) return;
        if (value.id !== id) throw new Error("No se pudo verificar el trabajo.");
        if (value.status === "deleted") {
          forgetProject(id, BETA_PROJECT_DELETED);
          return;
        }
        const project = projects.find(item => item.id === id);
        if (project) {
          Object.assign(project, {
            status: value.status,
            lease_expired: value.lease_expired,
            clip_progress: value.clip_progress,
          });
          const message = betaClipProgress(project) || betaStatus(project.status, project.lease_expired);
          const label = element("project-list").querySelector('[data-project-id="' + id + '"] p');
          if (label && label.textContent !== message) label.textContent = message;
        }
        job = value;
        hasJob = true;
        renderJob();
        const captionsPending = betaAvailableClips(job).some(clip => ["queued", "rendering"].includes(clip.captions?.status));
        if (["queued", "validating", "transcribing", "rendering"].includes(job.status) || captionsPending) {
          pollTimer = setTimeout(refresh, 3000);
        }
      } catch (error) {
        if (request.signal.aborted) return;
        if (error.status === 404) {
          forgetProject(id, BETA_PROJECT_UNAVAILABLE);
          return;
        }
        if (error.status === 403 || !hasJob) {
          job = undefined;
          renderJob();
          element("job-status").textContent = BETA_PROJECT_UNAVAILABLE;
        }
        element("job-error").textContent = error.message;
        if (hasJob && (!error.status || error.status >= 500)) pollTimer = setTimeout(refresh, 7000);
      }
    }
    await refresh();
  }

  async function startOrRetry(button, route) {
    const id = selectedId;
    if (!job || !BETA_JOB_ID.test(id) || button.disabled) return;
    button.disabled = true;
    try {
      const result = await json(route(id), auth.payload({}));
      if (result.id !== id) throw new Error("No se pudo verificar el trabajo.");
      if (selectedId === id) {
        await openJob(id);
        if (job?.status === "queued" && !job.clip_progress && result.dispatch_status === "pending") {
          element("job-status").textContent = "Pendiente. Puedes volver a intentar la activación sin subir el video otra vez.";
        }
      }
      await loadProjects();
    } catch (error) {
      if (selectedId === id) element("job-error").textContent = error.message;
    } finally {
      button.disabled = false;
    }
  }

  uploadInput.addEventListener("change", () => {
    pendingUpload = undefined;
    uploadBurnSubtitles.disabled = false;
    uploadProgress.hidden = true;
    uploadStatus.textContent = "";
    try {
      if (uploadInput.files.length) betaValidateFile(uploadInput.files[0], limits);
    } catch (error) {
      uploadStatus.textContent = error.message;
    }
  });

  uploadForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (!limits || uploadBusy) return;
    uploadBusy = true;
    uploadInput.disabled = true;
    uploadBurnSubtitles.disabled = true;
    uploadSubmit.disabled = true;
    uploadProgress.hidden = true;
    uploadStatus.textContent = "";
    let attempt;
    try {
      const file = uploadInput.files[0];
      betaValidateFile(file, limits);
      if (pendingUpload?.file !== file) {
        pendingUpload = {file, key: crypto.randomUUID(), burnSubtitles: uploadBurnSubtitles.checked};
      }
      attempt = pendingUpload;
      const request = auth.payload({filename: file.name, bytes: file.size,
        burn_subtitles: attempt.burnSubtitles});
      request.headers["Idempotency-Key"] = attempt.key;
      uploadStatus.textContent = "Solicitando una carga privada…";
      const reservation = await json("/beta/uploads", request);
      if (!BETA_JOB_ID.test(reservation.id) || (attempt.id && attempt.id !== reservation.id)) {
        throw new Error("No se pudo verificar la reserva del trabajo.");
      }
      attempt.id = reservation.id;
      if (unavailableProjects.has(attempt.id)) return;
      if (reservation.upload_url !== null) {
        uploadStatus.textContent = "Cargando el video. Mantén esta pestaña abierta hasta que termine.";
        uploadProgress.value = 0;
        uploadProgress.max = file.size;
        uploadProgress.hidden = false;
        await betaUploadFile(reservation.upload_url, file, bytes => { uploadProgress.value = bytes; });
      }
      if (unavailableProjects.has(attempt.id)) return;
      uploadProgress.hidden = true;
      uploadStatus.textContent = "Confirmando el video y solicitando el procesamiento…";
      const result = await json("/beta/uploads/" + reservation.id + "/start", auth.payload({}));
      if (result.id !== reservation.id) throw new Error("No se pudo confirmar el trabajo.");
      if (unavailableProjects.has(attempt.id)) return;
      uploadStatus.textContent = "Video guardado. Consulta el estado y los resultados en «Mis trabajos».";
      pendingUpload = undefined;
      uploadForm.reset();
      await loadProjects();
      await openJob(result.id);
    } catch (error) {
      if (!unavailableProjects.has(attempt?.id)) uploadStatus.textContent = error.message;
    } finally {
      uploadBusy = false;
      uploadInput.disabled = false;
      uploadBurnSubtitles.disabled = Boolean(pendingUpload);
      uploadSubmit.disabled = false;
      uploadProgress.hidden = true;
    }
  });

  element("refresh-projects").addEventListener("click", async () => {
    await loadProjects();
    if (selectedId) await openJob(selectedId);
  });
  element("more-projects").addEventListener("click", () => loadProjects(true));
  zipButton.addEventListener("click", downloadZip);
  element("start-existing").addEventListener("click", event => startOrRetry(event.currentTarget, id => "/beta/uploads/" + id + "/start"));
  element("retry-job").addEventListener("click", event => startOrRetry(event.currentTarget, id => "/beta/jobs/" + id + "/retry"));
  element("delete-project").addEventListener("click", () => {
    if (!job || deleteBusy) return;
    deleteTarget = selectedId;
    element("project-delete-title").textContent = element("job-title").textContent;
    element("project-delete-error").textContent = "";
    deleteDialog.showModal();
  });
  element("project-delete-cancel").addEventListener("click", () => deleteDialog.close());
  element("project-delete-confirm").addEventListener("click", () => deleteProject(deleteTarget));
  deleteDialog.addEventListener("cancel", event => {
    if (deleteBusy) event.preventDefault();
  });
  deleteDialog.addEventListener("close", () => { deleteTarget = undefined; });
  projectEvents?.addEventListener("message", event => {
    const {type, id} = event.data ?? {};
    if (type === "deleted" && typeof id === "string" && BETA_JOB_ID.test(id)) {
      forgetProject(id, BETA_PROJECT_DELETED);
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    if (selectedId) void openJob(selectedId);
    if (!projectEvents) void loadProjects();
  });
  window.addEventListener("pageshow", event => {
    if (!event.persisted) return;
    if (selectedId) void openJob(selectedId);
    void loadProjects();
  });
  caption("form").addEventListener("submit", event => {
    event.preventDefault();
    void saveCaptions();
  });
  function markCaptionEdited() {
    if (!captionView) return;
    captionView.dirty = true;
    caption("downloads").hidden = true;
  }
  captionFields?.mountColorControls(caption, () => {
    markCaptionEdited();
    updateCaptionSample();
  });
  captionFields?.mountHighlightControls(caption, () => {
    markCaptionEdited();
    updateCaptionSample();
  });
  caption("form").addEventListener("input", event => {
    if (event.target.closest("#clip-caption-styles")) return;
    markCaptionEdited();
    if (!event.target.closest(".creator-logo-controls")) updateCaptionSample();
  });
  captionFields?.trackCaptionCue(caption("cues"), updateCaptionSample);
  caption("apply-all").addEventListener("click", () => saveCaptions(true));
  caption("add").addEventListener("click", () => {
    if (!captionView?.data) return;
    if (!captionFields.addCue(caption("cues"), captionView.data.duration, updateCaptionSample)) {
      caption("status").textContent = "Ajusta el fin del último subtítulo para añadir otro.";
    }
  });
  caption("close").addEventListener("click", closeCaptions);
  workspace.hidden = false;
  const current = new URLSearchParams(location.search).get("job");
  void loadProjects().then(() => {
    if (BETA_JOB_ID.test(current) && !selectedId) void openJob(current);
  });
  try {
    limits = await json("/beta/limits");
    if (!betaLimitsAreValid(limits)) throw new Error("No se pudieron confirmar los límites de carga.");
    window.ClipForgePersonFollow?.configure(limits.person_follow_enabled);
    element("upload-limits").textContent = limits.formats.join(", ") + " con voz · hasta "
      + betaFileSize(limits.max_bytes) + " · entre " + limits.min_duration_seconds + " y "
      + limits.max_duration_seconds + " s · lado máximo " + limits.max_dimension + " px. "
      + limits.active_jobs_per_user + " trabajo activo por cuenta; el piloto procesa "
      + limits.worker_concurrency + " a la vez.";
    uploadInput.disabled = false;
    uploadSubmit.disabled = false;
  } catch (error) {
    element("upload-limits").textContent = error.message + " Recarga la página para comprobarlos.";
  }
}

if (document.getElementById("beta-workspace")) {
  void initBeta();
}
