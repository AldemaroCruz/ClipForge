"use strict";

const BETA_JOB_ID = /^[a-f0-9]{32}$/;
const BETA_CLIP = /^clip_[0-9]{2}\.mp4$/;
const BETA_CHUNK_BYTES = 8 * 1024 * 1024;
const BETA_PAGE_SIZE = 12;
const BETA_STATUS = {
  awaiting_upload: "Carga pendiente",
  queued: "Esperando para procesar…",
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

async function betaUploadFile(url, file, onProgress, {signal, resume, contentType, onStage}) {
  const location = betaUploadLocation(url);
  const maximumRequests = Math.ceil(file.size / BETA_CHUNK_BYTES) + 8;
  let offset = 0;
  let checkStatus = resume;
  let failures = 0;
  let stalled = 0;
  for (let attempt = 0; attempt < maximumRequests; attempt += 1) {
    signal.throwIfAborted();
    onStage(checkStatus ? "resume" : "transferring");
    const end = Math.min(offset + BETA_CHUNK_BYTES, file.size);
    const headers = { "Content-Range": checkStatus
      ? "bytes */" + file.size
      : "bytes " + offset + "-" + (end - 1) + "/" + file.size };
    if (!checkStatus) headers["Content-Type"] = contentType;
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
        signal: AbortSignal.any([signal, controller.signal]),
      });
    } catch (_) {
      // The upload URL is private. Do not display network diagnostics containing it.
    } finally {
      clearTimeout(timer);
    }
    signal.throwIfAborted();
    if (response?.redirected) throw new Error("El almacenamiento cambió el destino de carga.");
    if (!response || response.status === 408 || response.status === 429 || response.status >= 500) {
      failures += 1;
      if (failures > 2) throw new Error("La carga se interrumpió. Mantén el archivo seleccionado y vuelve a pulsar «Subir y procesar».");
      checkStatus = true;
      onStage("resume");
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
      const error = new Error("El almacenamiento rechazó la carga. Volvé a intentar con el mismo archivo.");
      error.expiredUpload = [401, 403, 404, 410].includes(response.status);
      throw error;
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

function betaJobActivity(project) {
  if (!project) return "ring";
  if (project.lease_expired || ["complete", "partial"].includes(project.clip_progress?.outcome)) return;
  return {queued: "clock", validating: "video", transcribing: "audio", rendering: "video"}[project.status];
}

function betaCaptionActivity(data) {
  return ["queued", "rendering"].includes(data?.status) ? "video" : undefined;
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
  if (project.status === "queued") return betaStatus(project.status) + " · " + count + errors;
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

function betaDuration(seconds) {
  return seconds >= 60 && seconds % 60 === 0 ? seconds / 60 + " min" : seconds + " s";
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
  if (!file) throw new Error("Selecciona un video MP4 o MOV.");
  const selection = /\.(mp4|mov)$/i.exec(file.name.trim());
  if (!selection || file.name.trim().length < 5) {
    throw new Error("Selecciona un MP4 o MOV con un nombre válido, video H.264 y audio AAC.");
  }
  if (file.name.trim().length > 255) throw new Error("El nombre es demasiado largo. Acórtalo y vuelve a seleccionar el archivo.");
  if (file.size === 0) throw new Error("El archivo está vacío. Selecciona otro video.");
  if (file.size > limits.max_bytes) throw new Error("El video supera el máximo de " + betaFileSize(limits.max_bytes) + ". Selecciona uno más pequeño.");
  return selection[1].toLowerCase() === "mov" ? "video/quicktime" : "video/mp4";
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
  const sessionStatus = element("workspace-session");
  let sessionError;
  document.addEventListener("clipforge-session-unavailable", event => { sessionError = event.detail; }, {once: true});
  const user = await auth.ready;
  if (!user) {
    sessionStatus.textContent = sessionError === 403 ? "Esta cuenta no tiene acceso a Proyectos." : "No se pudo comprobar la sesión.";
    const retry = betaText("a", "Volver a comprobar");
    retry.href = location.pathname + location.search;
    sessionStatus.after(retry);
    return;
  }
  const session = new AbortController();
  const json = async (path, options = {}) => {
    const signal = options.signal ? AbortSignal.any([session.signal, options.signal]) : session.signal;
    const result = await betaJson(auth, path, {...options, signal});
    signal.throwIfAborted();
    return result;
  };
  const activity = window.ClipForgeActivity;
  const jobConnection = element("job-connection");
  const uploadForm = element("upload-form");
  const uploadInput = element("upload-video");
  const uploadSubmit = element("upload-submit");
  const uploadProgress = element("upload-progress");
  const uploadPercent = element("upload-percent");
  const uploadStatus = element("upload-status");
  const uploadFileName = element("upload-file-name");
  const uploadPendingProject = element("upload-pending-project");
  const uploadBurnSubtitles = element("upload-burn-subtitles");
  const caption = suffix => element("clip-caption-" + suffix);
  const captionFields = window.ClipForgeCaptionFields;
  const captionTool = captionFields?.mountEditorTools(caption("form"), "captions");
  const advanced = window.ClipForgeAdvanced;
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
  let submittedUpload;
  let job;
  let selectedId;
  let jobRequest;
  let pollTimer;
  let projects = [];
  let projectsRequest;
  let projectsOffset = 0;
  let projectsLoaded = false;
  let detailObservation = 0;
  const detailStatuses = new Map();
  let captionView;
  let deleteTarget;
  let deleteBusy = false;
  let libraryFocus;
  let captionTrigger;
  let workspacePage;
  const context = element("workspace-context");
  const contextHeading = element("workspace-context-heading");
  const projectLinks = [...element("project-sections").querySelectorAll("a")];
  const projectPanels = [...element("workspace-detail").querySelectorAll("[data-project-section]")];
  const defaultProjectSection = "#project-clips";
  const narrowContext = matchMedia("(max-width: 720px)");
  narrowContext.addEventListener("change", () => {
    if (!narrowContext.matches) context.open = true;
  });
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

  function setPage(page, focus = false) {
    const panels = {projects: "workspace-library", project: "workspace-detail", styles: "workspace-styles"};
    for (const [name, id] of Object.entries(panels)) element(id).hidden = name !== page;
    for (const link of element("workspace-nav").querySelectorAll("[data-ux-page]")) {
      if (link.dataset.uxPage === (page === "project" ? "projects" : page)) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    if (workspacePage !== page) {
      workspacePage = page;
      context.open = true;
      contextHeading.textContent = "En esta área";
      for (const menu of context.querySelectorAll("[data-workspace-menu]")) menu.hidden = menu.dataset.workspaceMenu !== page;
      if (page === "project") selectProjectSection(location.hash);
      else markContext("");
    }
    if (focus) {
      const target = page === "project" ? element("job-title") : page === "styles" ? element("styles-title")
        : [...element("project-list").querySelectorAll("a")].find(link => link.parentElement.dataset.projectId === libraryFocus)
          || element("projects-title");
      target.focus();
    }
  }

  function markContext(hash) {
    for (const link of context.querySelectorAll("[data-context-section]")) {
      if (!link.closest("nav").hidden && !link.hidden && link.hash === hash) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }

  function selectProjectSection(hash) {
    const link = projectLinks.find(item => item.hash === hash && !item.hidden) || projectLinks[0];
    for (const panel of projectPanels) {
      const hidden = panel.dataset.projectSection !== link.hash;
      if (hidden === panel.hidden) continue;
      if (hidden) {
        for (const video of panel.querySelectorAll("video")) if (!video.paused) video.pause();
      }
      panel.hidden = hidden;
    }
    markContext(link.hash);
    contextHeading.textContent = link.textContent;
  }

  function visitContext(hash, {write = false, focus = false} = {}) {
    const menu = context.querySelector("nav:not([hidden])");
    const link = [...menu?.querySelectorAll("a:not([hidden])") ?? []].find(item => item.hash === hash);
    if (!link) return false;
    const target = element(hash.slice(1));
    if (!target || target.hidden) return false;
    if (workspacePage === "project") {
      if (focus || write) advanced.leave();
      selectProjectSection(hash);
    }
    else markContext(hash);
    if (write && location.hash !== hash) history.pushState(history.state, "", hash);
    if ((focus || write) && narrowContext.matches) context.open = false;
    if (!focus) return true;
    const details = element(link.dataset.projectTool) || (target.matches("details") ? target : null);
    if (details) details.open = true;
    const heading = details?.querySelector("summary") || (target.matches("h2") ? target
      : target.querySelector("h2[tabindex]"));
    heading?.focus();
    return true;
  }

  function canLeaveCaption() {
    if (captionView?.busy && captionView.data) return false;
    return !captionView?.dirty || window.confirm("Hay cambios sin guardar en los subtítulos. ¿Querés salir del editor?");
  }

  function canLeaveProject() {
    if (captionView?.busy && captionView.data) return false;
    return !(captionView?.dirty || window.ClipForgeEditorial?.hasUnsavedChanges() || advanced.hasUnsavedChanges())
      || window.confirm("Hay cambios sin guardar. ¿Querés salir del proyecto?");
  }

  function endSelection() {
    clearTimeout(pollTimer);
    jobRequest?.abort();
    selectedId = undefined;
    job = undefined;
    element("project-list").querySelector("a[aria-current]")?.removeAttribute("aria-current");
    renderJob();
    captionTrigger = undefined;
  }

  function updateRoute(page, id, mode) {
    const url = new URL(location.href);
    url.searchParams.delete("job");
    url.searchParams.delete("view");
    url.hash = "";
    if (page === "project") url.searchParams.set("job", id);
    if (page === "styles") url.searchParams.set("view", "styles");
    if (url.href !== location.href) history[mode + "State"](history.state, "", url);
  }

  function goWorkspace(page, {write = true, focus = true} = {}) {
    if (selectedId) {
      libraryFocus = selectedId;
      endSelection();
    }
    if (write) updateRoute(page, null, "push");
    setPage(page, focus);
  }

  function renderProjects() {
    const list = element("project-list");
    const current = new Map([...list.children].map(card => [card.dataset.projectId, card]));
    const next = [];
    for (const project of projects) {
      if (!BETA_JOB_ID.test(project.id)) continue;
      let item = current.get(project.id);
      current.delete(project.id);
      if (!item) {
        item = document.createElement("li");
        item.className = "ux-project-card";
        item.dataset.projectId = project.id;
        const link = betaText("a", "");
        link.href = "/?job=" + project.id;
        link.dataset.openProject = project.id;
        item.append(link, betaText("p", "", "ux-project-state"));
      }
      const link = item.firstElementChild;
      link.textContent = project.title || "Video " + project.id.slice(0, 8);
      if (selectedId === project.id) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
      activity.show(item.lastElementChild, betaClipProgress(project) || betaStatus(project.status, project.lease_expired), betaJobActivity(project));
      next.push(item);
    }
    for (const item of current.values()) item.remove();
    next.forEach((item, index) => {
      if (list.children[index] !== item) list.insertBefore(item, list.children[index] ?? null);
    });
  }

  async function loadProjects(append = false) {
    if (session.signal.aborted || (append && projectsRequest)) return;
    projectsRequest?.abort();
    const request = new AbortController();
    projectsRequest = request;
    const status = element("projects-status");
    const more = element("more-projects");
    const list = element("project-list");
    const placeholders = element("project-placeholders");
    const observation = detailObservation;
    placeholders.hidden = projectsLoaded || projects.length > 0;
    list.setAttribute("aria-busy", "true");
    status.textContent = append ? "Consultando más proyectos…" : "Consultando tus proyectos…";
    status.dataset.state = "loading";
    more.disabled = true;
    try {
      const offset = append ? projectsOffset : 0;
      const data = await json("/projects?limit=" + BETA_PAGE_SIZE + "&offset=" + offset, {signal: request.signal});
      if (request.signal.aborted) return;
      const loaded = new Set(append ? projects.map(project => project.id) : []);
      const incoming = data.projects.filter(project => !unavailableProjects.has(project.id) && !loaded.has(project.id));
      for (const row of incoming) {
        const detail = detailStatuses.get(row.id);
        if (detail?.observation > observation) syncProjectStatus(row, detail);
      }
      projectsLoaded = true;
      projects = append ? [...projects, ...incoming] : incoming;
      projectsOffset = offset + data.projects.length;
      renderProjects();
      if (job) renderJobTitle();
      more.hidden = data.has_more !== true;
      status.dataset.state = projects.length ? "ready" : "empty";
      status.textContent = projects.length ? "" : "Todavía no tenés proyectos. Cargá un video para empezar.";
    } catch (error) {
      if (!request.signal.aborted && !session.signal.aborted) {
        status.dataset.state = error.status === 403 ? "forbidden" : "error";
        if (error.status === 403) {
          projects = [];
          renderProjects();
          more.hidden = true;
        }
        status.textContent = error.status === 403 ? "Esta cuenta no tiene acceso a la biblioteca."
          : projects.length ? "No se pudo actualizar la biblioteca. Se muestran los últimos estados conocidos. Volvé a intentar con Actualizar."
            : "No se pudo consultar la biblioteca. Volvé a intentar con Actualizar.";
      }
    } finally {
      if (projectsRequest === request) {
        projectsRequest = undefined;
        placeholders.hidden = true;
        list.removeAttribute("aria-busy");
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
      activity.show(zipStatus, "");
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
    activity.show(zipStatus, "Preparando el ZIP. Comprobando los clips seleccionados…", "package");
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
        activity.mark(zipStatus);
        updateZipActions();
      }
    }
  }

  function renderJobTitle() {
    const title = job && projects.find(project => project.id === selectedId)?.title;
    element("job-title").textContent = title || job?.source_filename || "Proyecto";
  }

  function renderJob() {
    const clips = betaAvailableClips(job);
    syncZipProject();
    advanced.selectProject(zipProject || null);
    window.ClipForgePublication?.selectProject(zipProject || null);
    window.ClipForgeTranslation?.selectProject(zipProject || null);
    window.ClipForgePauses?.selectProject(zipProject || null);
    window.ClipForgeAudioReview?.selectProject(zipProject || null);
    window.ClipForgePersonFollow?.selectProject(zipProject || null);
    window.ClipForgeMvp?.selectJob(job, clips.length > 0);
    window.ClipForgeEditorial?.selectJob(job, clips.length > 0);
    window.ClipForgeTranscript?.selectJob(job);
    renderJobTitle();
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
    if (job?.status === "failed" && submittedUpload === job.id && !uploadBusy) {
      activity.show(uploadStatus, "Carga terminada con fallo de procesamiento. " + element("job-error").textContent);
    }
    const progress = betaClipProgress(job);
    element("project-clips").hidden = !job;
    element("project-clips-empty").hidden = Boolean(clips.length || progress);
    for (const link of projectLinks) link.hidden = link.hash !== defaultProjectSection && element(link.hash.slice(1)).hidden;
    if (workspacePage === "project") selectProjectSection(location.hash);
    element("refresh-job").hidden = !job;
    const status = element("job-status");
    const message = progress || (!job ? "Consultando el proyecto…"
      : job.status === "awaiting_upload" ? "Carga pendiente. Si terminaste de transferir el video, puedes procesarlo desde aquí."
      : job.status === "completed" ? "Completado · " + clips.length + (clips.length === 1 ? " clip" : " clips")
      : job.status === "queued" && job.dispatch_status === "pending"
        ? betaStatus(job.status) + " No se pudo activar el procesamiento. Se volverá a intentar."
      : betaStatus(job.status, job.lease_expired));
    activity.show(status, message, betaJobActivity(job));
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

  function automaticTools(id, clip, output, label) {
    const selection = zipToken(clip);
    if (!selection) return [];
    const source = {kind: "automatic", id: clip.file, revision: clip.captions.revision, selection};
    return [
      output.srt && window.ClipForgeTranslation.button(id, source),
      window.ClipForgePauses.button(id, {...source, start: clip.start, end: clip.end}),
      window.ClipForgePersonFollow.button(id, selection, clip.end - clip.start),
      window.ClipForgePublication.action(id, selection, label),
    ].filter(Boolean);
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
        if (status === "pending") activity.mark(current.querySelector("p"), betaJobActivity(job));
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
        const pending = betaText("p", status === "failed" ? "No se pudo preparar este clip." : "Pendiente de publicación", "muted");
        activity.mark(pending, status === "pending" ? betaJobActivity(job) : undefined);
        card.append(pending);
        nextCards.push(card);
        continue;
      }
      if (Array.isArray(planned)) card.append(betaText("p", "Clip disponible", "ux-project-state"));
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
      actions.className = "actions ux-clip-actions";
      const initial = ["draft", "queued", "rendering", "failed"].includes(clip.captions?.status) && !output;
      const download = betaText("a", output?.logo ? "Descargar MP4 con logo" : initial ? "Descargar MP4 inicial" : "Descargar MP4");
      download.href = filePath;
      download.download = clip.file;
      const variant = clip.captions?.status === "draft" ? " inicial" : "";
      download.setAttribute("aria-label", "Descargar " + label + variant + " en MP4" + (output?.logo ? " con logo" : ""));
      const edit = betaText("button", "Editar subtítulos");
      edit.type = "button";
      edit.addEventListener("click", () => openCaptions(clip.file, {trigger: edit}));
      actions.append(edit, download);
      actions.append(...automaticTools(selectedId, clip, output, label));
      if (output?.mp4 && output.mp4 !== path) {
        const original = betaText("a", "MP4 inicial");
        original.href = path;
        original.download = clip.file;
        actions.append(original);
      }
      betaCaptionSidecars(actions, output, clip.file);
      const correct = betaText("button", "Corregir texto", "secondary");
      correct.type = "button";
      correct.addEventListener("click", () => openCaptions(clip.file, {quick: true, time: player.currentTime, trigger: correct}));
      actions.append(correct);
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
        activity.mark(state, betaCaptionActivity(clip.captions));
        card.append(state);
      }
      const timeline = output && clip.captions.output.highlight;
      const highlight = captionFields?.highlightExportText(timeline);
      if (highlight) {
        const note = betaText("p", highlight, "muted caption-highlight-version");
        if (timeline.version) note.dataset.version = timeline.version;
        card.append(note);
      }
      advanced.attach(card, {id: selectedId, key: zipToken(clip), title: label, revision: clip.captions?.revision, player});
      advanced.group(actions);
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
    caption("history").hidden = true;
    caption("history").open = false;
    caption("history-items").replaceChildren();
    caption("history-status").textContent = "";
    caption("revision").textContent = "";
    caption("fields").disabled = false;
    caption("tool-brand").inert = false;
    caption("edit-range").disabled = caption("advanced-tools").disabled = caption("save-draft").disabled = false;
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
    activity.show(caption("status"), message, betaCaptionActivity(current));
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

  function showCaptionRevision(view, state) {
    if (captionView !== view || !view.data) return;
    caption("revision").textContent = (state || (view.dirty ? "Cambios sin guardar" : "Sin cambios"))
      + " · Revisión guardada " + view.data.revision;
    caption("export-note").hidden = view.quick || !view.dirty;
  }

  async function loadCaptionHistory(view) {
    if (!view?.data || view.quick) return;
    const status = caption("history-status");
    status.textContent = "Consultando las exportaciones…";
    try {
      const {exports} = await json("/jobs/" + view.id + "/exports");
      if (captionView !== view) return;
      const captionExports = exports.filter(item => item.clip_captions === true
        && item.status === "completed" && BETA_JOB_ID.test(item.id));
      window.ClipForgeZip.syncExports(view.id, "caption-history", captionExports);
      const earlier = captionExports.filter(item => item.source_clip === view.file);
      caption("history-items").replaceChildren(...earlier.map(item => {
        const revision = item.saved_caption_revision ?? item.caption_revision;
        const text = Number.isSafeInteger(revision) ? "Revisión " + revision : "Exportación " + item.id.slice(0, 8);
        const row = betaText("li", text);
        const links = betaText("div", "", "actions");
        const path = "/jobs/" + view.id + "/exports/" + item.id + "/files/clip";
        const formats = Array.isArray(item.archive_files) ? ["mp4", "srt", "vtt"].filter(kind => item.archive_files.includes(kind))
          : Array.isArray(item.cues) && item.cues.length ? ["mp4", "srt", "vtt"] : ["mp4"];
        for (const format of formats) {
          const link = betaText("a", "Descargar " + format.toUpperCase());
          link.href = path + "." + format;
          links.append(link);
        }
        row.append(links);
        const include = zipCheckbox(view.id, "caption-history", item.id, text);
        if (include) row.append(include);
        return row;
      }));
      status.textContent = earlier.length ? "" : "Todavía no hay exportaciones guardadas para este clip.";
    } catch (error) {
      if (captionView === view) status.textContent = error.message;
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
    view.dirty = false;
    if (preserveCues) {
      const current = view.quick ? [...caption("cues").querySelectorAll("textarea")].map((input, index) => ({
        ...data.cues[index], text: input.value,
      })) : captionFields.readCues(caption("cues"));
      view.dirty = current.length !== data.cues.length || current.some((cue, index) => {
        const saved = data.cues[index];
        return cue.start !== saved.start || cue.end !== saved.end || cue.text !== saved.text;
      });
    }
    caption("range").textContent = view.quick ? "Tiempos dentro del clip."
      : data.start.toFixed(3) + "–" + data.end.toFixed(3)
        + " s del original. Los tiempos de los subtítulos empiezan en cero para este recorte.";
    caption("original-range").textContent = data.start.toFixed(3) + "–" + data.end.toFixed(3) + " s del original";
    captionFields.fillStyleControls(caption, data.style);
    clipLogos.fill(data.logo);
    if (!preserveCues) {
      const rows = view.quick ? data.cues.map(quickCueRow)
        : data.cues.map(cue => captionFields.cueRow(cue, data.duration, captionStructureChanged));
      captionFields.replaceCueRows(caption("cues"), rows, keepSelection);
    }
    const empty = view.quick && !data.cues.length;
    caption("empty").hidden = !empty;
    caption("save").disabled = empty;
    caption("form").hidden = false;
    showCaptionRevision(view);
    syncCaptionRender(data);
    updateCaptionSample();
  }

  async function openCaptions(file, {quick = false, time = 0, trigger} = {}) {
    if (!availableClip(file) || !captionFields) return;
    if (captionView?.busy) return;
    if (captionView?.file === file && captionView.quick === quick) {
      caption("heading").focus();
      return;
    }
    if (!canLeaveCaption()) return;
    closeCaptions();
    captionTrigger = trigger;
    const view = {id: selectedId, file, quick, busy: true};
    captionView = view;
    const editor = caption("editor");
    editor.dataset.mode = quick ? "quick" : "full";
    editor.hidden = false;
    caption("heading").textContent = (quick ? "Corregir texto" : "Editar subtítulos") + " · Clip " + Number(file.slice(5, 7));
    caption("project").textContent = element("job-title").textContent;
    captionTool?.("captions");
    caption("legend").textContent = quick ? "Subtítulos" : "Estilo y sincronización";
    caption("advanced").hidden = quick;
    caption("logos").hidden = quick;
    caption("add").hidden = quick;
    caption("apply-all").hidden = quick;
    caption("save").textContent = quick ? "Guardar y exportar" : "Exportar";
    caption("save-draft").hidden = quick;
    caption("history").hidden = quick;
    caption("range").textContent = "";
    caption("status").textContent = "Cargando subtítulos del recorte.";
    caption("heading").focus();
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

  async function saveCaptions(applyAll = false, template = null, draftOnly = false) {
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
    setCaptionBusy(view, true);
    showCaptionRevision(view, draftOnly ? "Guardando borrador" : "Guardando ajustes");
    const saveButton = caption(draftOnly ? "save-draft" : applyAll ? "apply-all" : "save");
    activity.mark(saveButton, "ring");
    activity.show(caption("status"), applyAll ? "Aplicando estilo al proyecto…"
      : draftOnly || template || view.quick ? "Guardando los subtítulos…" : "Preparando tu exportación…");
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
      if (draftOnly) body.render = false;
      const options = auth.payload(body);
      options.method = "PUT";
      const result = await json(path, options);
      if (captionView !== view) return false;
      const data = applyAll ? await json(captionPath(view.id, view.file)) : result;
      mountCaptions(view, data, {preserveCues: applyAll || Boolean(template)});
      if (captionView === view) {
        if (template && !view.quick) {
          caption("burn").checked = burn;
          view.dirty ||= burn !== data.style.burn_subtitles;
          updateCaptionSample();
        }
        const action = draftOnly ? "Borrador guardado." : applyAll ? (limited ? "Estilo guardado para los clips confirmados." : "Estilo del proyecto guardado.")
          : template ? "Estilo aplicado." : view.quick ? "Corrección guardada." : "Subtítulos guardados.";
        const state = betaCaptionMessage(data, betaCaptionOutput(view.id, view.file, data));
        activity.show(caption("status"), state ? action + " " + state : action, betaCaptionActivity(data));
        showCaptionRevision(view, draftOnly ? "Borrador guardado" : undefined);
        await openJob(view.id);
      }
      return captionView === view;
    } catch (error) {
      showCaptionRevision(view, "Error al guardar");
      if (captionView === view) caption("status").textContent = error.status === 409
        ? betaSafeMessage(error.message, "Actualiza el clip y vuelve a intentarlo.") : error.message;
      if (template) throw error;
      return false;
    } finally {
      activity.mark(saveButton);
      setCaptionBusy(view, false);
    }
  }

  function setCaptionBusy(view, busy) {
    view.busy = busy;
    if (captionView !== view) return;
    caption("fields").disabled = busy;
    caption("tool-brand").inert = busy;
    caption("edit-range").disabled = busy;
    caption("advanced-tools").disabled = busy;
    caption("save-draft").disabled = busy;
    caption("save").disabled = busy || (view.quick && !view.data.cues.length);
  }

  async function exportCaptions() {
    const view = captionView;
    if (!view?.data || view.busy) return;
    if (!view.quick && view.dirty) {
      if (!await saveCaptions(false, null, true) || captionView !== view) return;
    }
    await saveCaptions();
  }

  async function retryCaptions(file, control) {
    const id = selectedId;
    if (!availableClip(file) || control.disabled) return;
    control.disabled = true;
    activity.mark(control, "ring");
    try {
      const result = await json(captionPath(id, file) + "/retry", auth.payload({}));
      if (selectedId !== id) return;
      if (captionView?.file === file) syncCaptionRender(result);
      await openJob(id);
    } catch (error) {
      if (selectedId === id) element("job-error").textContent = error.message;
    } finally {
      activity.mark(control);
      control.disabled = false;
    }
  }

  function forgetProject(id, message) {
    const changed = !unavailableProjects.has(id);
    unavailableProjects.add(id);
    detailStatuses.delete(id);
    projects = projects.filter(project => project.id !== id);
    if (pendingUpload?.id === id) {
      pendingUpload = undefined;
      uploadForm.reset();
      uploadFileName.hidden = true;
      activity.show(uploadStatus, "");
      uploadProgress.hidden = true;
      uploadPercent.hidden = true;
      if (!uploadBusy) uploadBurnSubtitles.disabled = false;
    }
    if (uploadPendingProject.dataset.openProject === id) uploadPendingProject.hidden = true;
    if (submittedUpload === id) submittedUpload = undefined;
    try {
      for (const key of ["clipforge-last-job", auth.storageKey?.()]) {
        if (key && localStorage.getItem(key) === id) localStorage.removeItem(key);
      }
    } catch (_) {
      // Browser storage may be unavailable.
    }
    if (deleteDialog.open && deleteTarget === id) deleteDialog.close();
    const linked = new URLSearchParams(location.search).get("job") === id;
    if (linked) updateRoute("projects", null, "replace");
    if (selectedId === id) {
      libraryFocus = undefined;
      endSelection();
      setPage("projects", true);
    }
    if (!selectedId && (linked || message === BETA_PROJECT_DELETED)) element("workspace-notice").textContent = message;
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

  function syncProjectStatus(project, value) {
    Object.assign(project, {
      status: value.status,
      lease_expired: value.lease_expired,
      clip_progress: value.clip_progress,
    });
  }

  function showJobConnection(message) {
    activity.show(jobConnection, message);
    element("workspace-detail").toggleAttribute("data-job-stale", Boolean(message));
  }

  async function openJob(id, {write = false, focus = false} = {}) {
    if (session.signal.aborted || !BETA_JOB_ID.test(id)) return;
    if (unavailableProjects.has(id)) {
      updateRoute("projects", null, "replace");
      goWorkspace("projects", {write: false, focus});
      element("workspace-notice").textContent = BETA_PROJECT_UNAVAILABLE;
      return;
    }
    clearTimeout(pollTimer);
    jobRequest?.abort();
    const request = new AbortController();
    jobRequest = request;
    const originalSelection = selectedId;
    selectedId = id;
    if (write) updateRoute("project", id, "push");
    if (id !== originalSelection) {
      job = undefined;
      showJobConnection("");
      element("project-list").querySelector("a[aria-current]")?.removeAttribute("aria-current");
      element("project-list").querySelector('[data-open-project="' + id + '"]')?.setAttribute("aria-current", "true");
      element("workspace-notice").textContent = "";
      renderJob();
    }
    setPage("project", focus);
    let hasJob = Boolean(job);
    let anchor = focus || id !== originalSelection ? location.hash : "";
    async function refresh() {
      try {
        const value = await json("/jobs/" + id, {signal: request.signal});
        if (request.signal.aborted || session.signal.aborted) return;
        if (value.id !== id) throw new Error("No se pudo verificar el trabajo.");
        if (value.status === "deleted") {
          forgetProject(id, BETA_PROJECT_DELETED);
          return;
        }
        const project = projects.find(item => item.id === id);
        const detail = {observation: ++detailObservation};
        syncProjectStatus(detail, value);
        detailStatuses.set(id, detail);
        if (project) {
          syncProjectStatus(project, value);
          const message = betaClipProgress(project) || betaStatus(project.status, project.lease_expired);
          const label = element("project-list").querySelector('[data-project-id="' + id + '"] p');
          if (label) activity.show(label, message, betaJobActivity(project));
        }
        job = value;
        showJobConnection("");
        hasJob = true;
        renderJob();
        if (anchor && (anchor !== location.hash || visitContext(anchor, {focus: true}))) anchor = "";
        const captionsPending = betaAvailableClips(job).some(clip => ["queued", "rendering"].includes(clip.captions?.status));
        if (["queued", "validating", "transcribing", "rendering"].includes(job.status) || captionsPending) {
          pollTimer = setTimeout(refresh, 3000);
        }
      } catch (error) {
        if (request.signal.aborted || session.signal.aborted) return;
        if (error.status === 404) {
          forgetProject(id, BETA_PROJECT_UNAVAILABLE);
          return;
        }
        if (error.status === 403 || !hasJob) {
          job = undefined;
          renderJob();
          activity.show(element("job-status"), error.status === 403 ? "Acceso al proyecto rechazado."
            : "No se pudo consultar el proyecto.");
        }
        if (error.status === 403) {
          showJobConnection("");
          element("job-error").textContent = "Abrí un proyecto de tu propia biblioteca.";
        } else {
          showJobConnection(hasJob
            ? "No se pudo actualizar el estado. Se muestra el último estado conocido. Podés volver a consultar."
            : "Podés volver a consultar el estado del proyecto.");
        }
        element("refresh-job").hidden = error.status === 403;
        if (hasJob && (!error.status || error.status >= 500)) pollTimer = setTimeout(refresh, 7000);
      }
    }
    await refresh();
  }

  async function startOrRetry(button, route) {
    const id = selectedId;
    if (!job || !BETA_JOB_ID.test(id) || button.disabled) return;
    button.disabled = true;
    activity.mark(button, "ring");
    try {
      const result = await json(route(id), auth.payload({}));
      if (result.id !== id) throw new Error("No se pudo verificar el trabajo.");
      if (selectedId === id) {
        await openJob(id);
        if (job?.status === "queued" && !job.clip_progress && result.dispatch_status === "pending") {
          activity.show(element("job-status"), betaStatus(job.status) + " Puedes volver a intentar la activación sin subir el video otra vez.", betaJobActivity(job));
        }
      }
      await loadProjects();
    } catch (error) {
      if (selectedId === id) element("job-error").textContent = error.message;
    } finally {
      activity.mark(button);
      button.disabled = false;
    }
  }

  uploadInput.addEventListener("change", () => {
    submittedUpload = undefined;
    pendingUpload = undefined;
    uploadBurnSubtitles.disabled = false;
    uploadProgress.hidden = true;
    uploadPercent.hidden = true;
    uploadSubmit.textContent = "Subir y procesar";
    const file = uploadInput.files[0];
    uploadFileName.hidden = !file;
    uploadFileName.textContent = file ? "Archivo seleccionado: " + file.name : "";
    uploadStatus.textContent = "";
    try {
      if (file) {
        betaValidateFile(file, limits);
        uploadStatus.textContent = "Listo para subir. El servidor verifica el contenido al procesarlo.";
      }
    } catch (error) {
      uploadStatus.textContent = error.message;
    }
  });

  async function uploadRequest(path, options) {
    const timeout = AbortSignal.timeout(45_000);
    try {
      return await json(path, {...options, signal: AbortSignal.any([timeout, session.signal])});
    } catch (error) {
      if (timeout.aborted && !session.signal.aborted) {
        throw new Error("La respuesta tardó demasiado. Volvé a intentar con el mismo archivo.");
      }
      throw error;
    }
  }

  uploadForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (!limits || uploadBusy) return;
    uploadBusy = true;
    uploadInput.disabled = true;
    uploadBurnSubtitles.disabled = true;
    uploadSubmit.disabled = true;
    uploadProgress.hidden = true;
    uploadPercent.hidden = true;
    uploadStatus.textContent = "";
    let attempt;
    let failurePrefix = "";
    try {
      const file = uploadInput.files[0];
      const contentType = betaValidateFile(file, limits);
      if (pendingUpload?.file !== file) {
        pendingUpload = {file, key: crypto.randomUUID(), burnSubtitles: uploadBurnSubtitles.checked};
      }
      attempt = pendingUpload;
      if (!attempt.transferred && !attempt.uploadUrl) {
        const request = auth.payload({filename: file.name, bytes: file.size,
          burn_subtitles: attempt.burnSubtitles});
        request.headers["Idempotency-Key"] = attempt.key;
        activity.show(uploadStatus, "Solicitando una carga privada…", "ring");
        failurePrefix = "No se pudo iniciar la carga. ";
        const reservation = await uploadRequest("/beta/uploads", request);
        if (!BETA_JOB_ID.test(reservation.id) || (attempt.id && attempt.id !== reservation.id)) {
          throw new Error("No se pudo verificar la reserva del proyecto.");
        }
        attempt.id = reservation.id;
        attempt.uploadUrl = reservation.upload_url === null ? null : betaUploadLocation(reservation.upload_url);
        attempt.transferred = attempt.uploadUrl === null;
        attempt.started = false;
      }
      if (unavailableProjects.has(attempt.id)) return;
      if (!attempt.transferred) {
        const resume = attempt.started;
        attempt.started = true;
        uploadProgress.max = file.size;
        failurePrefix = "Error durante la transferencia. ";
        function showBytes(bytes) {
          uploadProgress.value = bytes;
          uploadProgress.hidden = false;
          uploadPercent.hidden = false;
          uploadPercent.textContent = Math.floor(bytes * 100 / file.size) + " % transferido · "
            + new Intl.NumberFormat("es", {style: "unit", unit: "byte"}).format(bytes) + " confirmados";
        }
        function onStage(stage) {
          if (unavailableProjects.has(attempt.id)) return;
          const checking = stage === "resume";
          activity.show(uploadStatus, checking ? "Comprobando los bytes guardados para reanudar la carga…"
            : "Cargando el video. Mantené esta pestaña abierta hasta que termine.", checking ? "ring" : undefined);
          if (!checking || attempt.confirmed !== undefined) showBytes(attempt.confirmed ?? 0);
        }
        await betaUploadFile(attempt.uploadUrl, file, bytes => {
          if (unavailableProjects.has(attempt.id)) return;
          attempt.confirmed = bytes;
          showBytes(bytes);
        }, {signal: session.signal, resume, contentType, onStage});
        attempt.transferred = true;
        attempt.uploadUrl = undefined;
      }
      if (unavailableProjects.has(attempt.id)) return;
      uploadProgress.hidden = true;
      uploadPercent.hidden = true;
      activity.show(uploadStatus, "Confirmando el video y solicitando el procesamiento…", "ring");
      failurePrefix = "No se pudo confirmar la carga. ";
      const result = await uploadRequest("/beta/uploads/" + attempt.id + "/start", auth.payload({}));
      if (result.id !== attempt.id) throw new Error("No se pudo confirmar el proyecto.");
      if (unavailableProjects.has(attempt.id)) return;
      if (result.status === "failed") throw new Error(betaSafeMessage(result.error, "Selecciona otro archivo."));
      activity.show(uploadStatus, "Video guardado. El estado del procesamiento figura en el proyecto.");
      submittedUpload = result.id;
      pendingUpload = undefined;
      uploadPendingProject.hidden = true;
      uploadSubmit.textContent = "Subir y procesar";
      uploadForm.reset();
      uploadFileName.hidden = true;
      void loadProjects();
      if (!element("workspace-library").hidden) void openJob(result.id, {write: true, focus: true});
    } catch (error) {
      if (!session.signal.aborted && !unavailableProjects.has(attempt?.id)) {
        if (error.expiredUpload && attempt) attempt.uploadUrl = undefined;
        uploadStatus.textContent = failurePrefix + betaSafeMessage(error.message, "Vuelve a intentarlo.");
        if (attempt?.id) {
          uploadSubmit.textContent = attempt.transferred ? "Reintentar confirmación" : "Reanudar carga";
          uploadPendingProject.dataset.openProject = attempt.id;
          uploadPendingProject.href = "/?job=" + attempt.id;
          uploadPendingProject.hidden = false;
        }
      }
    } finally {
      activity.mark(uploadStatus);
      uploadBusy = false;
      uploadInput.disabled = false;
      uploadBurnSubtitles.disabled = Boolean(pendingUpload);
      uploadSubmit.disabled = false;
      uploadProgress.hidden = true;
      uploadPercent.hidden = true;
    }
  });

  document.addEventListener("click", event => {
    const link = event.target.closest("[data-ux-page], [data-open-project]");
    if (!link || event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (session.signal.aborted) return;
    event.preventDefault();
    const id = link.dataset.openProject;
    if (id !== selectedId && !canLeaveProject()) return;
    if (id) void openJob(id, {write: true, focus: true});
    else {
      element("workspace-notice").textContent = "";
      goWorkspace(link.dataset.uxPage);
    }
  });
  function readRoute(focus = false) {
    const route = new URLSearchParams(location.search);
    const id = route.get("job");
    if ((id ?? undefined) !== selectedId && !canLeaveProject()) {
      updateRoute("project", selectedId, "push");
      return;
    }
    if (BETA_JOB_ID.test(id)) {
      if (id === selectedId && job) {
        if (!visitContext(location.hash, {focus})) visitContext(defaultProjectSection, {focus});
      } else void openJob(id, {focus});
    }
    else {
      goWorkspace(route.get("view") === "styles" ? "styles" : "projects", {write: false, focus});
      if (location.hash) visitContext(location.hash, {focus});
      if (id !== null) {
        updateRoute("projects", null, "replace");
        element("workspace-notice").textContent = BETA_PROJECT_UNAVAILABLE;
      }
    }
  }
  window.addEventListener("popstate", () => requestAnimationFrame(() => readRoute(true)));
  window.addEventListener("beforeunload", event => {
    if (session.signal.aborted || !(captionView?.dirty || window.ClipForgeEditorial?.hasUnsavedChanges()
        || advanced.hasUnsavedChanges())) return;
    event.preventDefault();
    event.returnValue = "";
  });
  element("new-project-link").addEventListener("click", event => {
    event.preventDefault();
    element("upload-heading").focus();
  });
  document.querySelector(".ux-skip").addEventListener("click", event => {
    event.preventDefault();
    element("workspace-content").focus();
  });
  document.addEventListener("click", event => {
    const link = event.target.closest("a[data-context-section]");
    if (!link || event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (visitContext(link.hash, {write: true, focus: true})) event.preventDefault();
  });
  document.addEventListener("clipforge-project-section", event => {
    const {id, hash} = event.detail;
    if (id === selectedId) visitContext(hash, {write: true});
  });
  element("refresh-projects").addEventListener("click", () => loadProjects());
  element("refresh-job").addEventListener("click", () => { if (selectedId) void openJob(selectedId); });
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
  deleteDialog.addEventListener("close", () => {
    if (deleteDialog.open) return;
    if (deleteTarget && selectedId === deleteTarget) element("delete-project").focus();
    deleteTarget = undefined;
  });
  projectEvents?.addEventListener("message", event => {
    const {type, id} = event.data ?? {};
    if (type === "deleted" && typeof id === "string" && BETA_JOB_ID.test(id)) {
      forgetProject(id, BETA_PROJECT_DELETED);
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || session.signal.aborted) return;
    if (selectedId) void openJob(selectedId);
    if (!projectEvents) void loadProjects();
  });
  document.addEventListener("clipforge-session-ended", () => {
    session.abort();
    advanced.selectProject(null);
    workspace.hidden = true;
    element("workspace-nav").hidden = true;
    for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
    projectEvents?.close();
    projects = [];
    renderProjects();
    endSelection();
    pendingUpload = undefined;
    submittedUpload = undefined;
    uploadForm.reset();
    uploadFileName.hidden = true;
    uploadPendingProject.hidden = true;
    sessionStatus.hidden = false;
    sessionStatus.textContent = "Comprobando acceso…";
  });
  window.addEventListener("pagehide", () => {
    workspace.hidden = true;
    element("workspace-nav").hidden = true;
    for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
  });
  window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });
  caption("form").addEventListener("submit", event => {
    event.preventDefault();
    void exportCaptions();
  });
  caption("advanced-tools").addEventListener("click", event => {
    const view = captionView;
    const saved = view?.data;
    if (!saved) return;
    const clip = {file: view.file, start: saved.start, end: saved.end, captions: saved};
    const output = betaCaptionOutput(view.id, view.file, saved);
    const selection = zipToken(clip);
    const label = "Clip " + Number(view.file.slice(5, 7));
    const path = (output?.mp4 || "/jobs/" + view.id + "/clips/" + view.file) + "?inline=true";
    advanced.open(event.currentTarget, {id: view.id, key: selection || "captions:" + view.file + ":" + saved.revision,
      title: label, revision: saved.revision, draft: !selection, dirty: view.dirty, editor: true, player: caption("preview"), path},
    automaticTools(view.id, clip, output, label));
  });
  caption("save-draft").addEventListener("click", () => void saveCaptions(false, null, true));
  caption("history").addEventListener("toggle", () => {
    if (caption("history").open) void loadCaptionHistory(captionView);
  });
  caption("edit-range").addEventListener("click", async () => {
    const view = captionView;
    const clip = betaAvailableClips(job).find(item => item.file === view?.file);
    if (!view?.data || !clip || view.busy) return;
    if (view.dirty) {
      if (!window.confirm("Se guardarán los subtítulos antes de abrir el borrador del fragmento. ¿Continuar?")) return;
      if (!await saveCaptions(false, null, true)) return;
    }
    if (captionView !== view) return;
    setCaptionBusy(view, true);
    try {
      if (await window.ClipForgeEditorial?.createClipDraft(
        view.id, view.file, clip, view.data, "Clip " + Number(view.file.slice(5, 7)))) closeCaptions();
    } catch (error) {
      if (captionView === view) caption("status").textContent = error.message;
    } finally {
      setCaptionBusy(view, false);
    }
  });
  function markCaptionEdited() {
    if (!captionView) return;
    captionView.dirty = true;
    showCaptionRevision(captionView);
    caption("downloads").hidden = true;
  }
  function captionStructureChanged() {
    markCaptionEdited();
    updateCaptionSample();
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
    if (!captionFields.addCue(caption("cues"), captionView.data.duration, captionStructureChanged)) {
      caption("status").textContent = "Ajusta el fin del último subtítulo para añadir otro.";
    }
  });
  caption("close").addEventListener("click", () => {
    if (!canLeaveCaption()) return;
    closeCaptions();
    if (captionTrigger?.isConnected) captionTrigger.focus();
    else element("heuristic-heading").focus();
    captionTrigger = undefined;
  });
  sessionStatus.hidden = true;
  element("workspace-nav").hidden = false;
  element("workspace-admin").hidden = user.is_admin !== true;
  workspace.hidden = false;
  readRoute();
  void loadProjects();
  try {
    limits = await uploadRequest("/beta/limits");
    if (!betaLimitsAreValid(limits)) throw new Error("No se pudieron confirmar los límites de carga.");
    window.ClipForgePersonFollow?.configure(limits.person_follow_enabled);
    element("upload-limits").textContent = limits.formats.join(", ") + " con voz · hasta "
      + betaFileSize(limits.max_bytes) + " · entre " + betaDuration(limits.min_duration_seconds) + " y "
      + betaDuration(limits.max_duration_seconds) + " · lado máximo " + limits.max_dimension + " px. "
      + limits.active_jobs_per_user + (limits.active_jobs_per_user === 1 ? " proyecto activo por cuenta." : " proyectos activos por cuenta.");
    uploadInput.disabled = false;
    uploadSubmit.disabled = false;
  } catch (error) {
    element("upload-limits").textContent = error.message + " Recarga la página para comprobarlos.";
  }
}

if (document.getElementById("beta-workspace")) {
  void initBeta();
}
