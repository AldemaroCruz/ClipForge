"use strict";

const STORAGE_NAMESPACE = "clipforge-ux01-v1";
const models = {
  bridge: { title: "Conversación en el puente", duration: 7.7, cue: "Un momento de la conversación." },
  street: { title: "Cruce de la ciudad", duration: 1.7, cue: "La escena empieza en la calle." },
  pair: { title: "Dos personas en cuadro", duration: 3.1, cue: "La conversación continúa." },
};
const samples = window.ClipForgeUxSamples || models;
const examples = [
  { id: "puente", title: "Conversación en el puente", cover: "bridge", state: "ready", available: 3, updated: "Hoy" },
  { id: "ciudad", title: "Cruce de la ciudad", cover: "street", state: "processing", available: 1, updated: "Hoy" },
  { id: "encuadre", title: "Pruebas de encuadre", cover: "pair", state: "error", available: 1, updated: "Ayer" },
];
const projectTabs = [["clips","Clips"],["transcripcion","Transcripción"],["original","Original"],["tema","Buscar por tema"]];
const editorTabs = [["subtitulos","Subtítulos"],["encuadre","Encuadre"],["audio","Audio"]];
const labels = {
  ready: ["Listo", "ok"],
  processing: ["Procesando", ""],
  error: ["Error recuperable", "error"],
};
const view = document.querySelector("#view");
const dialog = document.querySelector("#dialog");
const notice = document.querySelector("#notice");
const drafts = new Map();
const selections = new Map();
let selectedFilter = "all";
let currentTool = "subtitulos";
let model = load();
let toastTimer;
let previousFocus;
let delayed;

function load() {
  try {
    const data = JSON.parse(localStorage.getItem(STORAGE_NAMESPACE));
    if (data && Array.isArray(data.projects) && data.versions && data.exports && data.style) return data;
  } catch {}
  return fresh();
}

function fresh() {
  return { projects: structuredClone(examples), versions: {}, exports: {}, style: { hex: "#FFFFFF", logo: false } };
}

function store(candidate) {
  try {
    localStorage.setItem(STORAGE_NAMESPACE, JSON.stringify(candidate));
  } catch {
    tell("No se pudo guardar en este navegador. Los cambios siguen en el editor.");
    return false;
  }
  model = candidate;
  return true;
}

function tell(message) {
  notice.textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { notice.textContent = ""; }, 4500);
}

function esc(value) {
  return String(value).replace(/[&<>"']/g, mark => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" })[mark]);
}

function clock(seconds) {
  const safe = Math.max(0, Number(seconds) || 0);
  return String(Math.floor(safe / 60)).padStart(2, "0") + ":" + String(Math.floor(safe % 60)).padStart(2, "0");
}

function route() {
  const [section, project, value] = location.hash.slice(1).split("/");
  return { section: section || "proyectos", project, value };
}

function projectById(id) {
  return model.projects.find(project => project.id === id);
}

function sample(id) {
  return samples[id] || models[id];
}

function projectClips(project) {
  return [project.cover, ...Object.keys(models).filter(id => id !== project.cover)].slice(0, project.available);
}

function badge(project) {
  const [label, kind] = labels[project.state];
  return '<span class="badge '+kind+'">'+label+'</span>';
}

function image(id, cssClass = "") {
  return '<img class="'+cssClass+'" src="assets/'+id+'-cover.jpg" alt="" width="640" height="360">';
}

function crumb(project, editor) {
  let text = '<a href="#proyectos">Proyectos</a> <span aria-hidden="true">/</span> ';
  text += editor ? '<a href="#proyecto/'+project.id+'/clips">'+esc(project.title)+'</a> <span aria-hidden="true">/</span> <span>Editor</span>' :
    '<span>'+esc(project.title)+'</span>';
  return '<nav class="crumb" aria-label="Ruta">'+text+'</nav>';
}

function tabMarkup(entries, selected, scope) {
  return '<div class="tabs" role="tablist" aria-label="'+(scope === "tool" ? "Herramientas del editor" : "Contenido del proyecto")+'">' +
    entries.map(([id,label]) => '<button type="button" id="'+scope+'-'+id+'" role="tab" aria-controls="'+scope+
      '-panel" aria-selected="'+(id===selected)+'" tabindex="'+(id===selected ? 0 : -1)+'" data-tab="'+id+'" data-scope="'+scope+'">'+label+'</button>').join("")+
    '</div>';
}

function paint() {
  const current = route();
  const project = projectById(current.project);
  document.querySelectorAll("[data-nav]").forEach(link => {
    const section = ["proyecto","editor"].includes(current.section) ? "proyectos" : current.section;
    if (link.dataset.nav === section) link.setAttribute("aria-current","page");
    else link.removeAttribute("aria-current");
  });
  if (current.section === "proyecto" && project) {
    renderProject(project, current.value || "clips");
  } else if (current.section === "editor" && project && projectClips(project).includes(current.value)) {
    renderEditor(project,current.value);
  } else if (current.section === "estilos") {
    renderStyles();
  } else if (current.section === "cuenta") {
    view.innerHTML = '<header class="page-head"><div><h1>Cuenta</h1><p class="subtitle">Perfil local del prototipo</p></div></header>'+
      '<section class="panel stack"><h2>Rol de creador</h2><p>En ClipForge, el acceso a administrar cuentas requiere el rol de administrador.</p>'+
      '<a class="button" href="#proyectos">Volver a proyectos</a></section>';
  } else {
    renderLibrary();
  }
}

function renderLibrary() {
  view.innerHTML = '<header class="page-head"><div><h1>Proyectos</h1><p class="subtitle">Encontrá tus videos y seguí editando sus clips.</p></div>'+
    '<div class="actions"><button type="button" class="primary" data-action="upload"><span aria-hidden="true">+</span> Nuevo proyecto</button></div></header>'+
    '<div class="library-bar"><label class="search"><input id="query" type="search" aria-label="Buscar proyectos" placeholder="Buscar proyectos"></label>'+
    '<div class="filters" aria-label="Filtrar proyectos">'+[['all','Todos'],['processing','Procesando'],['ready','Listos']].map(([id,label]) =>
      '<button type="button" data-filter="'+id+'" aria-pressed="'+(id===selectedFilter)+'">'+label+'</button>').join("")+
    '</div></div><div id="projects-results"></div>';
  showProjects("");
}

function showProjects(query) {
  const container = document.querySelector("#projects-results");
  if (!container) return;
  const matches = model.projects.filter(project => (selectedFilter === "all" || project.state === selectedFilter) &&
    project.title.toLowerCase().includes(query.toLowerCase().trim()));
  if (matches.length === 0) {
    const empty = model.projects.length === 0;
    container.innerHTML = '<section class="panel empty"><h2>'+(empty ? "Todavía no tenés proyectos" : "No hay proyectos que coincidan")+'</h2><p class="muted">'+
      (empty ? "Elegí un video para empezar." : "Probá otro nombre o cambiá el filtro.")+'</p>'+
      (empty ? '<button class="primary" type="button" data-action="upload">Nuevo proyecto</button>' : "")+'</section>';
    return;
  }
  container.innerHTML = '<div class="grid">'+matches.map(project => '<article class="card"><a class="card-link" href="#proyecto/'+project.id+'/clips">'+
    '<div class="cover">'+image(project.cover)+'<span class="duration">'+(project.id.startsWith("local-") ? "MP4" : "00:45")+'</span></div>'+
    '<div class="card-copy"><div class="card-bottom">'+badge(project)+'<span class="muted">'+project.updated+'</span></div>'+
    '<h2>'+esc(project.title)+'</h2><p class="muted">'+project.available+(project.available === 1 ? " clip disponible" : " clips disponibles")+
    '</p></div></a></article>').join("")+'</div>';
}

function renderProject(project, active) {
  const tab = projectTabs.find(([id]) => id === active)?.[0] || "clips";
  view.innerHTML = crumb(project,false)+'<section class="project-hero panel"><div>'+badge(project)+'<h1>'+esc(project.title)+'</h1>'+
    '<p class="muted">'+project.available+' de 3 clips disponibles</p>'+
    '<button class="small ghost danger" type="button" data-action="delete">Eliminar proyecto</button></div>'+image(project.cover)+'</section>'+
    tabMarkup(projectTabs,tab,"project")+'<div id="project-panel" role="tabpanel" aria-labelledby="project-'+tab+'"></div>';
  projectPanel(project,tab);
}

function projectPanel(project,tab) {
  const container = document.querySelector("#project-panel");
  if (tab === "transcripcion") {
    container.innerHTML = '<section class="panel stack"><h2>Transcripción de muestra</h2>'+
      projectClips(project).map(id => '<p><a href="#editor/'+project.id+'/'+id+'">'+esc(sample(id).title)+'</a> · '+esc(sample(id).cue)+'</p>').join("")+'</section>';
  } else if (tab === "original") {
    container.innerHTML = '<section class="panel player"><div class="section-head tools"><h2>Original de muestra</h2></div>'+
      '<div class="screen"><video controls preload="metadata" playsinline poster="assets/'+project.cover+'-cover.jpg" src="assets/original.mp4" aria-label="Original procedente de las muestras de QA"></video></div></section>';
  } else if (tab === "tema") {
    container.innerHTML = '<section class="panel stack"><h2>Buscar por tema</h2><label>Tema<input id="topic" maxlength="150" placeholder="Por ejemplo, un cambio de turno"></label>'+
      '<div><button class="button" type="button" data-action="consent">Revisar texto y destino</button></div></section>';
  } else {
    const alert = project.state === "processing" ? '<div class="callout stack"><strong>Ya podés abrir el primer clip</strong>'+
      '<progress aria-label="Clips disponibles" value="'+project.available+'" max="3"></progress>'+
      '<div><button class="small" type="button" data-action="arrive">Simular llegada de otro clip</button></div></div>' :
      project.state === "error" ? '<div class="callout error"><strong>Un clip quedó pendiente</strong><p>Podés seguir usando los clips disponibles.</p>'+
      '<div class="actions"><button class="small" data-action="retry" type="button">Reintentar clips pendientes</button></div></div>' : "";
    container.innerHTML = alert+'<div class="section-head"><h2>Clips disponibles</h2><span class="muted">'+project.available+' clips</span></div>'+
      '<div class="grid">'+projectClips(project).map((id,index) => '<article class="card"><a class="card-link" href="#editor/'+project.id+'/'+id+'">'+
        '<div class="cover">'+image(id)+'<span class="duration">'+clock(sample(id).duration)+'</span></div><div class="card-copy">'+
        '<p class="eyebrow">Clip '+(index+1)+'</p><h2>'+esc(sample(id).title)+'</h2><p class="muted">Abrir en el editor ↗</p></div></a></article>').join("")+'</div>';
  }
}

function activeKey() {
  const current = route();
  return current.project+"/"+current.value;
}

function draftFor(project, id) {
  const key = project.id+"/"+id;
  if (!drafts.has(key)) {
    const saved = model.versions[key]?.at(-1);
    const seed = { text: sample(id).cue, start: "0.00", end: sample(id).duration.toFixed(2),
      hex: model.style.hex, format: "9:16", sound: "original" };
    drafts.set(key,{ data: structuredClone(saved?.data || seed), dirty:false, selection:null });
  }
  return drafts.get(key);
}

function editorClipOptions(project,selected) {
  return projectClips(project).map(id=>'<option value="'+id+'"'+(id===selected?" selected":"")+'>'+esc(sample(id).title)+'</option>').join("");
}

function renderEditor(project,id) {
  const item = sample(id);
  const draft = draftFor(project,id);
  view.innerHTML = crumb(project,true)+'<header class="page-head editor-head"><div><h1>'+esc(item.title)+'</h1>'+
    '</div><div class="actions">'+(project.state === "processing" ?
      '<button class="small ghost" type="button" data-action="arrive">Simular llegada de otro clip</button>' : "")+
    '<label class="mini-heading">Clip del proyecto<select id="clip-switch">'+editorClipOptions(project,id)+'</select></label></div></header>'+
    '<div class="player-grid"><section class="panel player" aria-label="Video y límites del fragmento"><div class="screen">'+
      '<video id="player" playsinline preload="metadata" poster="assets/'+id+'-poster.jpg" src="assets/'+id+'.mp4" aria-label="Video del clip de referencia">'+
      '<track kind="subtitles" srclang="es" label="Español" src="assets/'+id+'.vtt"></video></div>'+
      '<div class="player-bar"><button type="button" id="play" aria-label="Reproducir"><span class="playicon" aria-hidden="true">▶</span></button>'+
      '<time id="cursor">00:00</time><input id="seek" type="range" aria-label="Posición de reproducción" min="0" max="'+item.duration+'" value="0" step=".02">'+
      '<time>'+clock(item.duration)+'</time></div><div class="tools row2">'+
      '<label>Inicio (s)<input data-field="start" type="number" min="0" max="'+item.duration+'" step=".01" value="'+esc(draft.data.start)+'"></label>'+
      '<label>Fin (s)<input data-field="end" type="number" min="0" max="'+item.duration+'" step=".01" value="'+esc(draft.data.end)+'"></label></div></section>'+
    '<section class="panel tools" aria-label="Herramienta contextual">'+tabMarkup(editorTabs,currentTool,"tool")+
      '<div id="tool-panel" class="tab-panel" role="tabpanel" aria-labelledby="tool-'+currentTool+'"></div></section></div>'+
    '<div class="editor-actions"><p id="save-state" class="badge" role="status"></p><div class="actions">'+
      '<button class="ghost" type="button" data-action="save">Guardar borrador</button><button class="primary" type="button" data-action="export">Exportar</button></div></div>'+
    '<section id="exports" class="panel exports" aria-label="Versiones y descargas"></section>';
  toolPanel(draft,currentTool);
  refreshEditorState();
  refreshExports(project,id);
  const player = document.querySelector("#player");
  player.addEventListener("timeupdate", () => {
    document.querySelector("#cursor").textContent = clock(player.currentTime);
    document.querySelector("#seek").value = player.currentTime;
    const end = Number(draft.data.end);
    if (!player.paused && end > Number(draft.data.start) && player.currentTime >= end) player.pause();
  });
  player.addEventListener("play", () => playback(true));
  player.addEventListener("pause", () => playback(false));
  player.addEventListener("error", () => tell("La muestra de video se incluye en el paquete del prototipo."));
}

function playback(playing) {
  const button = document.querySelector("#play");
  if (!button) return;
  button.setAttribute("aria-label",playing ? "Pausar" : "Reproducir");
  button.firstElementChild.textContent = playing ? "Ⅱ" : "▶";
}

function toolPanel(draft,tab) {
  const parent = document.querySelector("#tool-panel");
  parent.setAttribute("aria-labelledby","tool-"+tab);
  if (tab === "subtitulos") {
    parent.innerHTML = '<h2>Subtítulos</h2><label>Texto del subtítulo<textarea id="caption-text" rows="3" maxlength="400" data-field="text">'+esc(draft.data.text)+'</textarea></label>'+
      '<label>Color HEX<input maxlength="7" data-field="hex" value="'+esc(draft.data.hex)+'" aria-describedby="hex-help"></label>'+
      '<p id="hex-help" class="muted">Usá # seguido de seis dígitos.</p>'+
      '<p id="caption-sample" class="caption-show" aria-label="Muestra tipográfica de la edición"></p>'+
      '<p class="muted">La muestra tipográfica cambia con el texto. El reproductor conserva el MP4 de referencia.</p>';
    updateCaption(draft);
    if (draft.selection) document.querySelector("#caption-text").setSelectionRange(...draft.selection);
  } else if (tab === "encuadre") {
    parent.innerHTML = '<h2>Encuadre</h2><label>Formato<select data-field="format">'+["16:9","9:16","1:1"].map(value =>
      '<option'+(value === draft.data.format ? " selected" : "")+'>'+value+'</option>').join("")+
      '</select></label><p class="muted">Se guarda la elección para el borrador local. El fotograma del MP4 de muestra conserva su formato.</p>';
  } else {
    parent.innerHTML = '<h2>Audio</h2><label>Tratamiento<select data-field="sound"><option value="original">Conservar original</option>'+
      '<option value="comparison"'+(draft.data.sound==="comparison" ? " selected" : "")+'>Preparar comparación</option></select></label>'+
      '<p class="muted">El tratamiento queda registrado como preferencia local del borrador.</p>';
  }
}

function updateCaption(draft) {
  const mug = document.querySelector("#caption-sample");
  if (!mug) return;
  const field = document.querySelector("[data-field=hex]");
  const valid = /^#[0-9a-f]{6}$/i.test(draft.data.hex);
  mug.textContent = draft.data.text;
  mug.style.color = valid ? draft.data.hex : "var(--ink)";
  field.setAttribute("aria-invalid",String(!valid));
  document.querySelector("#hex-help").textContent = valid ? "Usá # seguido de seis dígitos." : "Ingresá un color como #AFD5FF.";
}

function refreshEditorState() {
  const current = route();
  const project = projectById(current.project);
  if (!project || current.section!=="editor") return;
  const key = activeKey();
  const draft = draftFor(project,current.value);
  const saved = model.versions[key]?.at(-1);
  const label = document.querySelector("#save-state");
  label.className = "badge "+(draft.dirty ? "warn" : saved ? "ok" : "");
  label.textContent = draft.dirty ? "Cambios sin guardar" : saved ? "Borrador guardado · v"+saved.number : "Clip de muestra";
  view.querySelector('[data-action="save"]').disabled = !draft.dirty;
  view.querySelector('[data-action="export"]').disabled = draft.dirty || !saved;
}

function refreshExports(project,id) {
  const key = project.id+"/"+id;
  const parent = document.querySelector("#exports");
  if (!parent) return;
  const items = model.exports[key] || [];
  const selected = selections.get(key) || "sample";
  const hadFocus = document.activeElement?.id === "output-choice";
  parent.innerHTML = '<div class="versions"><div><h2>Versiones y descargas</h2><p class="muted">Elegí qué salida querés descargar.</p></div>'+
    '<label>Salida<select id="output-choice"><option value="sample">MP4 de muestra</option>'+items.map(row =>
      '<option value="'+row.id+'">Exportación simulada · v'+row.number+(row.ready?"":" · en preparación")+'</option>').join("")+'</select></label></div>'+
    '<div id="download-actions" class="actions"></div>';
  const select = document.querySelector("#output-choice");
  select.value = [...select.options].some(option=>option.value===selected) ? selected : "sample";
  displayDownload(project,id,select.value);
  if (hadFocus) select.focus();
}

function displayDownload(project,id,chosen) {
  const slot = document.querySelector("#download-actions");
  if (chosen === "sample") {
    slot.innerHTML = '<a class="button" href="assets/'+id+'.mp4" download>Descargar MP4 de muestra</a>'+
      '<a class="button ghost" href="assets/'+id+'.zip" download>ZIP de muestra</a><a class="button ghost" href="assets/'+id+'.vtt" download>VTT</a>';
    return;
  }
  const record = (model.exports[project.id+"/"+id] || []).find(row => row.id === chosen);
  if (!record) return;
  slot.innerHTML = record.ready ? '<button type="button" data-action="download">Descargar ficha de v'+record.number+
    '</button><p class="muted">Exportación simulada. La ficha identifica la revisión guardada.</p>' :
    '<progress aria-label="Exportación simulada en preparación"></progress>';
}

function saveDraft() {
  const current=route();
  const project=projectById(current.project);
  const draft=draftFor(project,current.value);
  const data=draft.data;
  const start=Number(data.start);
  const end=Number(data.end);
  if (!/^#[0-9a-f]{6}$/i.test(data.hex) || data.start === "" || data.end === "" ||
      !(start>=0 && end-start>=1 && end-start<=60 && end<=sample(current.value).duration)) {
    tell("Revisá el HEX y elegí un fragmento de 1 a 60 segundos dentro del video.");
    return;
  }
  const next=structuredClone(model);
  const versions=next.versions[activeKey()] ||= [];
  versions.push({ number:versions.length+1,data:structuredClone(data) });
  if (store(next)) {
    draft.dirty=false;
    refreshEditorState();
    tell("El borrador se guardó en este navegador.");
  }
}

function modal(title,body,buttonLabel,action) {
  previousFocus = document.activeElement;
  dialog.innerHTML = '<h2 id="dialog-title">'+title+'</h2>'+body+
    '<div class="actions"><button type="button" data-action="close">Cancelar</button><button type="button" data-action="'+action+'" class="primary">'+buttonLabel+'</button></div>';
  dialog.showModal();
}

dialog.addEventListener("close", () => {
  if (previousFocus?.isConnected) previousFocus.focus();
});

function openUpload() {
  modal("Nuevo proyecto",'<p>Elegí un MP4. El prototipo usa el nombre para crear un proyecto local con clips de muestra.</p>'+
    '<label>Video MP4<input id="project-file" type="file" accept=".mp4,video/mp4"></label><div id="upload-status" role="status" class="muted"></div>',
    "Simular carga","do-upload");
}

function upload() {
  const file = dialog.querySelector("#project-file").files[0];
  if (!file || !file.name.toLowerCase().endsWith(".mp4")) {
    dialog.querySelector("#upload-status").textContent = "Elegí un archivo .mp4.";
    return;
  }
  dialog.querySelector('[data-action="do-upload"]').disabled=true;
  const status = dialog.querySelector("#upload-status");
  status.innerHTML='<label>Carga simulada<progress id="upload-progress" aria-label="Carga simulada" value="0" max="100"></progress></label>';
  const bar=status.firstElementChild.firstElementChild;
  const interval=setInterval(() => {
    if (!dialog.open || !bar.isConnected) {
      clearInterval(interval);
      return;
    }
    bar.value+=16;
    if (bar.value >=100) {
      clearInterval(interval);
      const next=structuredClone(model);
      const project={id:"local-"+Date.now(),title:file.name.slice(0,-4),cover:"bridge",state:"processing",available:1,updated:"Hoy"};
      next.projects.push(project);
      if (store(next)) {
        dialog.close();
        location.hash="proyecto/"+project.id+"/clips";
      }
    }
  },135);
}

function changeProgress(mode) {
  const current=route();
  const project=projectById(current.project);
  if (!project) return;
  const next=structuredClone(model);
  const changed=next.projects.find(item=>item.id===project.id);
  if (mode==="retry" && changed.state==="error") {
    changed.state="processing";
  } else if (mode==="arrive" && changed.state==="processing") {
    changed.available=Math.min(3,changed.available+1);
    if (changed.available===3) changed.state="ready";
  } else {
    return;
  }
  if (!store(next)) return;
  if (current.section==="editor") {
    const select=document.querySelector("#clip-switch");
    select.innerHTML=editorClipOptions(changed,current.value);
    const action=view.querySelector('[data-action="arrive"]');
    if (changed.state==="ready" && action) {
      if (action===document.activeElement) select.focus();
      action.disabled=true;
    }
  } else {
    renderProject(changed,current.value || "clips");
    (view.querySelector('[data-action="arrive"]') || view.querySelector('[role="tab"][aria-selected="true"]'))?.focus();
  }
  tell(mode==="retry" ? "El reintento simulado quedó en procesamiento." : "Hay otro clip disponible.");
}

function settleExport() {
  const now=Date.now();
  const due=Object.entries(model.exports).flatMap(([key,items]) => items.filter(item=>!item.ready).map(item=>({key,id:item.id,due:item.due})));
  clearTimeout(delayed);
  if (!due.length) return;
  const first=Math.min(...due.map(item=>item.due));
  if (first>now) {
    delayed=setTimeout(settleExport,first-now);
    return;
  }
  const next=structuredClone(model);
  for (const item of due.filter(item=>item.due<=now)) next.exports[item.key].find(row=>row.id===item.id).ready=true;
  if (store(next)) {
    const current=route();
    const project=projectById(current.project);
    if (current.section==="editor" && project) {
      refreshExports(project,current.value);
      tell("La ficha de la versión guardada está disponible.");
    }
    settleExport();
  }
}

function addExport() {
  const current=route();
  const project=projectById(current.project);
  const key=activeKey();
  const revision=model.versions[key]?.at(-1);
  if (!project || !revision || draftFor(project,current.value).dirty) return;
  const next=structuredClone(model);
  const items=next.exports[key] ||= [];
  const id="out-"+Date.now();
  items.push({ id, number:revision.number, data:structuredClone(revision.data), due:Date.now()+1100, ready:false });
  if (!store(next)) return;
  selections.set(key,id);
  dialog.close();
  refreshExports(project,current.value);
  settleExport();
}

function download() {
  const key=activeKey();
  const item=model.exports[key]?.find(row=>row.id===selections.get(key) && row.ready);
  if (!item) return;
  const output={type:"exportación simulada",clip:route().value,version:item.number,borrador:item.data};
  const url=URL.createObjectURL(new Blob([JSON.stringify(output,null,2)],{type:"application/json"}));
  const link=document.createElement("a");
  link.href=url;
  link.download="clipforge-version-"+item.number+".json";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

function erase() {
  const project=projectById(route().project);
  if (!project) return;
  const next=structuredClone(model);
  next.projects=next.projects.filter(item=>item.id!==project.id);
  for (const key of [...Object.keys(next.versions),...Object.keys(next.exports)]) {
    if (key.startsWith(project.id+"/")) {
      delete next.versions[key];
      delete next.exports[key];
      drafts.delete(key);
      selections.delete(key);
    }
  }
  if (store(next)) {
    dialog.close();
    location.hash="proyectos";
    settleExport();
  }
}

function renderStyles() {
  view.innerHTML = '<header class="page-head"><div><h1>Estilos y logos</h1><p class="subtitle">Preferencias locales para borradores nuevos.</p></div></header>'+
    '<section class="panel stack"><h2>Subtítulos</h2><label>Color HEX<input id="preset-hex" maxlength="7" value="'+esc(model.style.hex)+'"></label>'+
    '<div><button type="button" class="primary" data-action="save-style">Guardar estilo local</button></div>'+
    '<h2>Logos</h2><p class="muted">En ClipForge, esta sección reúne los logos de tu cuenta.</p></section>';
}

document.addEventListener("click",event=>{
  const tab=event.target.closest("[data-tab]");
  if (tab) {
    const current=route();
    const project=projectById(current.project);
    if (tab.dataset.scope==="project") {
      history.replaceState(null,"","#proyecto/"+project.id+"/"+tab.dataset.tab);
      projectPanel(project,tab.dataset.tab);
      document.querySelector("#project-panel").setAttribute("aria-labelledby",tab.id);
    } else {
      const draft=draftFor(project,current.value);
      const text=document.querySelector("#caption-text");
      if (text) draft.selection=[text.selectionStart,text.selectionEnd];
      currentTool=tab.dataset.tab;
      toolPanel(draft,currentTool);
    }
    tab.parentElement.querySelectorAll("[data-tab]").forEach(button=>{
      const on=button===tab;
      button.setAttribute("aria-selected",String(on));
      button.tabIndex=on ? 0 : -1;
    });
    return;
  }
  const filter=event.target.closest("[data-filter]");
  if(filter){
    selectedFilter=filter.dataset.filter;
    view.querySelectorAll("[data-filter]").forEach(button=>button.setAttribute("aria-pressed",String(button===filter)));
    showProjects(document.querySelector("#query").value);
    return;
  }
  const button=event.target.closest("[data-action]");
  if (!button) return;
  const action=button.dataset.action;
  if(action==="upload") openUpload();
  else if(action==="do-upload") upload();
  else if(action==="close") dialog.close();
  else if(action==="save") saveDraft();
  else if(action==="arrive" || action==="retry") changeProgress(action);
  else if(action==="export") modal("Exportar borrador",'<p>Se simula el render de la revisión guardada. El resultado será una ficha de versión.</p>',"Simular exportación","do-export");
  else if(action==="do-export") addExport();
  else if(action==="download") download();
  else if(action==="delete") modal("Eliminar proyecto",'<p>Se retirarán el proyecto, los borradores y las exportaciones locales de este ejemplo.</p>',"Eliminar proyecto local","do-delete");
  else if(action==="do-delete") erase();
  else if(action==="consent") modal("Revisar texto y destino",'<p>En INT se revisa el texto y el destino antes de autorizar el envío a OpenAI. Esta pantalla usa datos de muestra locales.</p>',"Listo","close");
  else if(action==="empty" || action==="reset"){
    const next=fresh();
    if(action==="empty") next.projects=[];
    if(store(next)){
      drafts.clear();
      selections.clear();
      location.hash="proyectos";
      paint();
    }
  } else if(action==="save-style"){
    const field=document.querySelector("#preset-hex");
    if(!/^#[0-9a-f]{6}$/i.test(field.value)) { tell("Ingresá un color como #AFD5FF.");return; }
    const next=structuredClone(model);
    next.style.hex=field.value;
    if(store(next)) tell("El estilo local quedó guardado.");
  }
});

view.addEventListener("click",event=>{
  if(!event.target.closest("#play")) return;
  const video=document.querySelector("#player");
  if (!video.paused) {
    video.pause();
    return;
  }
  const current=route();
  const draft=draftFor(projectById(current.project),current.value);
  const start=Number(draft.data.start);
  const end=Number(draft.data.end);
  if (video.readyState && end>start && (video.currentTime<start || video.currentTime>=end)) video.currentTime=start;
  video.play().catch(()=>tell("No se pudo reproducir la muestra."));
});

view.addEventListener("input",event=>{
  const target=event.target;
  if(target.id==="query") showProjects(target.value);
  if(target.id==="seek"){
    const video=document.querySelector("#player");
    if(video.readyState) video.currentTime=Number(target.value);
  }
  const field=target.dataset.field;
  if(!field || route().section!=="editor") return;
  const current=route();
  const draft=draftFor(projectById(current.project),current.value);
  draft.data[field]=target.value;
  draft.dirty=true;
  updateCaption(draft);
  refreshEditorState();
});

view.addEventListener("change",event=>{
  const target=event.target;
  const current=route();
  if(target.id==="clip-switch") location.hash="editor/"+current.project+"/"+target.value;
  if(target.id==="output-choice"){
    selections.set(activeKey(),target.value);
    displayDownload(projectById(current.project),current.value,target.value);
  }
});

view.addEventListener("keydown",event=>{
  const current=event.target.closest("[role=tab]");
  if(!current || !["ArrowLeft","ArrowRight","Home","End"].includes(event.key)) return;
  event.preventDefault();
  const tabs=[...current.parentElement.querySelectorAll("[role=tab]")];
  const index=tabs.indexOf(current);
  const next=event.key==="Home" ? tabs[0] : event.key==="End" ? tabs.at(-1) :
    tabs[(index+(event.key==="ArrowLeft" ? -1 : 1)+tabs.length)%tabs.length];
  next.click();
  next.focus();
});

document.querySelector(".skip").addEventListener("click",event=>{
  event.preventDefault();
  document.querySelector("main").focus();
});

window.addEventListener("hashchange",()=>{
  paint();
  document.querySelector("main").focus({preventScroll:true});
});
paint();
settleExport();
