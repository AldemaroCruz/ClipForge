(() => {
  "use strict";

  function mark(node, kind) {
    if (!node) return;
    if (kind) {
      if (node.dataset.activity !== kind) node.dataset.activity = kind;
    } else {
      delete node.dataset.activity;
    }
  }

  function show(node, text, kind) {
    if (node.textContent !== text) node.textContent = text;
    mark(node, kind);
  }

  const players = new WeakMap();

  function mountPlayer(video) {
    if (!video.isConnected || players.has(video)) return;
    const frame = document.createElement("div");
    frame.className = "activity-player";
    const status = document.createElement("p");
    status.className = "activity-player-status";
    status.setAttribute("role", "status");
    status.hidden = true;
    video.before(frame);
    frame.append(video, status);
    players.set(video, status);

    function ready() {
      status.hidden = true;
      show(status, "");
    }

    function waiting() {
      if (!video.getClientRects().length) return;
      status.hidden = false;
      show(status, "Cargando video…", "ring");
    }

    video.addEventListener("loadstart", () => {
      if (video.preload !== "none" || !video.paused) waiting();
    });
    video.addEventListener("waiting", waiting);
    video.addEventListener("seeking", waiting);
    for (const event of ["canplay", "playing", "seeked", "pause", "emptied", "error", "ended", "abort"]) {
      video.addEventListener(event, ready);
    }
  }

  function mountPlayers(root) {
    if (root instanceof HTMLVideoElement) mountPlayer(root);
    else if (root instanceof Element) root.querySelectorAll("video").forEach(mountPlayer);
  }

  mountPlayers(document.body);
  new MutationObserver(records => {
    for (const {addedNodes} of records) addedNodes.forEach(mountPlayers);
  }).observe(document.body, {childList: true, subtree: true});

  window.ClipForgeActivity = {mark, show};
})();
