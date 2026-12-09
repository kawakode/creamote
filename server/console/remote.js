// Connexion à une machine depuis la console : terminal, fichiers, bureau.
//
// Chaque vue ouvre sa propre session (RemoteSession), chiffrée de bout en
// bout avec le host. Le ticket émis par le serveur est limité au mode choisi.

import { RemoteSession } from "./session.js";
import { HID_USAGE } from "./keymap.js";

export const MODES = [
  ["terminal", "Terminal", "terminal"],
  ["files", "Fichiers", "file_explorer"],
  ["desktop", "Bureau à distance", "view_screen"],
];

const utf8 = new TextEncoder();

function fmtSize(n) {
  if (n < 1024) return `${n} o`;
  const units = ["Kio", "Mio", "Gio", "Tio"];
  let v = n;
  let u = -1;
  do { v /= 1024; u++; } while (v >= 1024 && u < units.length - 1);
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u]}`;
}

function fmtTime(ms) {
  if (!ms) return "—";
  return new Date(ms).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
}

/// Vue plein écran d'une session. `ui` fournit h, post, dangerButton.
/// Retourne { element, mount, dispose }.
export function remoteView(ui, { eid, did, mode, device }) {
  const { h } = ui;
  const status = h("span", { class: "muted" }, "Connexion…");
  const code = h("span", { class: "code", title: "Code de vérification, affiché aussi au poste si l'utilisateur doit consentir" });
  const body = h("div", { class: "remote-body" });
  const tabs = MODES.filter(([, , perm]) => device.permissions.includes(perm)).map(([m, label]) =>
    h("a", { href: `#/e/${encodeURIComponent(eid)}/connect/${encodeURIComponent(did)}/${m}`, class: m === mode ? "active" : "" }, label));
  const element = h("div", { class: "remote" },
    h("header", { class: "remote-bar" },
      h("a", { class: "back", href: `#/e/${encodeURIComponent(eid)}/devices`, title: "Retour aux machines" }, "←"),
      h("strong", {}, device.name),
      h("code", { class: "muted" }, device.device_id),
      h("nav", { class: "tabs compact" }, tabs),
      h("span", { class: "spacer" }),
      code, status),
    body);

  const views = { terminal: TerminalView, files: FilesView, desktop: DesktopView };
  const View = views[mode] || TerminalView;
  let view = null;
  const session = new RemoteSession(mode,
    (ev) => {
      if (ev.type === "handshake") {
        code.textContent = `Code ${ev.verification_code}`;
        status.textContent = "Attente du poste…";
      } else if (ev.type === "hello_ack") {
        status.textContent = "Connecté, chiffré de bout en bout";
        status.className = "ok";
      }
      view?.event(ev);
    },
    (message, error) => {
      status.textContent = message;
      status.className = error ? "error" : "muted";
      view?.closed(message, error);
    });

  return {
    element,
    async mount() {
      view = new View(ui, session, body);
      try {
        const g = await session.open(ui.post, eid, did, `${ui.me.user.display_name} (console)`);
        status.textContent = g.permissions?.includes("unattended") ? "Ouverture…" : "En attente du consentement de l'utilisateur du poste…";
      } catch (e) {
        status.textContent = e.message;
        status.className = "error";
        view.closed(e.message, true);
      }
    },
    dispose() {
      view?.dispose?.();
      session.close();
    },
  };
}

function notice(h, message, error, action) {
  return h("div", { class: `remote-notice ${error ? "error" : ""}` }, h("p", {}, message), action || null);
}

// --------------------------------------------------------------- terminal

class TerminalView {
  constructor(ui, session, root) {
    this.ui = ui;
    this.session = session;
    this.root = root;
    this.id = 0;
    this.box = ui.h("div", { class: "term" });
    this.overlay = ui.h("div", { class: "term-overlay", hidden: true });
    root.replaceChildren(this.box, this.overlay);
    this.init();
  }

  async init() {
    const [{ Terminal }, { FitAddon }] = await Promise.all([
      import("./vendor/xterm.mjs"), import("./vendor/addon-fit.mjs"),
    ]);
    this.term = new Terminal({
      cursorBlink: true,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace",
      fontSize: 14,
      scrollback: 5000,
      theme: { background: "#101418", foreground: "#e6e6e6" },
    });
    this.fit = new FitAddon();
    this.term.loadAddon(this.fit);
    this.term.open(this.box);
    this.fit.fit();
    this.term.onData((s) => this.input(utf8.encode(s)));
    this.term.onBinary((s) => this.input(Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff)));
    this.term.onResize(({ cols, rows }) => {
      if (this.open) this.session.command({ type: "terminal_resize", id: this.id, cols, rows });
    });
    this.observer = new ResizeObserver(() => { try { this.fit.fit(); } catch { /* masqué */ } });
    this.observer.observe(this.box);
    this.term.writeln("\x1b[2mConnexion chiffrée au poste…\x1b[0m");
    if (this.pendingStart) this.start();
  }

  input(bytes) {
    if (this.open) this.session.command({ type: "terminal_data", id: this.id }, bytes);
  }

  start() {
    if (!this.term) { this.pendingStart = true; return; }
    this.pendingStart = false;
    this.id += 1;
    this.overlay.hidden = true;
    this.session.command({ type: "terminal_open", id: this.id, cols: this.term.cols, rows: this.term.rows });
  }

  event(ev) {
    switch (ev.type) {
      case "hello_ack":
        this.start();
        break;
      case "terminal_opened":
        if (ev.id !== this.id) return;
        this.open = true;
        this.term.reset();
        this.term.focus();
        break;
      case "terminal_data":
        if (ev.id === this.id) this.term.write(ev.data);
        break;
      case "terminal_close": {
        if (ev.id !== this.id) return;
        this.open = false;
        const { h } = this.ui;
        const msg = ev.error ? `Terminal indisponible : ${ev.error}` : `Shell terminé (code ${ev.exit_code}).`;
        this.overlay.replaceChildren(notice(h, msg, !!ev.error,
          this.session.closed ? null : h("button", { class: "primary", type: "button", onclick: () => this.start() }, "Nouveau terminal")));
        this.overlay.hidden = false;
        break;
      }
    }
  }

  closed(message, error) {
    this.open = false;
    this.overlay.replaceChildren(notice(this.ui.h, message, error));
    this.overlay.hidden = false;
  }

  dispose() {
    this.observer?.disconnect();
    this.term?.dispose();
  }
}

// ------------------------------------------------------------- fichiers

/// Taille des lectures et écritures (limite du protocole : 60 000 octets).
const CHUNK = 60000;
/// Requêtes en vol pendant un transfert.
const WINDOW = 8;

class FilesView {
  constructor(ui, session, root) {
    this.ui = ui;
    this.session = session;
    this.root = root;
    this.next = 1;
    this.pending = new Map();
    this.path = "";
    this.showHidden = false;
    this.overwrite = false;
    const { h } = ui;
    this.pathInput = h("input", { class: "path", "aria-label": "Chemin", spellcheck: "false", onkeydown: (e) => {
      if (e.key === "Enter") this.list(this.pathInput.value.trim());
    } });
    this.fileInput = h("input", { type: "file", multiple: true, hidden: true, onchange: () => this.upload([...this.fileInput.files]) });
    this.listing = h("div", { class: "files-list" }, h("p", { class: "muted" }, "Connexion…"));
    this.transfers = h("div", { class: "transfers" });
    this.toolbar = h("div", { class: "files-bar" },
      h("button", { type: "button", title: "Dossier parent", onclick: () => this.list(this.parent ?? "") }, "↑"),
      h("button", { type: "button", title: "Racines", onclick: () => this.list("") }, "⌂"),
      this.pathInput,
      h("button", { type: "button", onclick: () => this.list(this.path) }, "Actualiser"),
      h("button", { type: "button", onclick: () => this.mkdir() }, "Nouveau dossier"),
      h("button", { type: "button", class: "primary", onclick: () => this.fileInput.click() }, "Envoyer des fichiers…"),
      h("label", { class: "check" }, h("input", { type: "checkbox", onchange: (e) => { this.showHidden = e.target.checked; this.render(); } }), "Fichiers cachés"),
      h("label", { class: "check" }, h("input", { type: "checkbox", onchange: (e) => { this.overwrite = e.target.checked; } }), "Remplacer"),
      this.fileInput);
    this.box = h("div", { class: "files", ondragover: (e) => { e.preventDefault(); this.box.classList.add("drop"); },
      ondragleave: () => this.box.classList.remove("drop"),
      ondrop: (e) => {
        e.preventDefault();
        this.box.classList.remove("drop");
        this.upload([...e.dataTransfer.files]);
      } }, this.toolbar, this.transfers, this.listing);
    root.replaceChildren(this.box);
    this.toolbar.querySelectorAll("button, input").forEach((el) => { el.disabled = true; });
  }

  request(op, fields = {}, data) {
    const request_id = this.next++;
    return new Promise((resolve, reject) => {
      this.pending.set(request_id, { resolve, reject, entries: [] });
      this.session.command({ type: "fs", request_id, op, ...fields }, data);
    });
  }

  event(ev) {
    if (ev.type === "hello_ack") {
      this.toolbar.querySelectorAll("button, input").forEach((el) => { el.disabled = false; });
      this.list("");
      return;
    }
    if (ev.type !== "fs") return;
    const p = this.pending.get(ev.request_id);
    if (!p) return;
    if (ev.error) {
      this.pending.delete(ev.request_id);
      p.reject(new Error(ev.error));
      return;
    }
    p.entries.push(...ev.entries);
    if (ev.partial) return;
    this.pending.delete(ev.request_id);
    p.resolve({ ...ev, entries: p.entries });
  }

  closed(message, error) {
    for (const p of this.pending.values()) p.reject(new Error(message));
    this.pending.clear();
    this.toolbar.querySelectorAll("button, input").forEach((el) => { el.disabled = true; });
    this.listing.prepend(notice(this.ui.h, message, error));
  }

  join(name) {
    const sep = this.separator || "/";
    return this.path.endsWith(sep) ? this.path + name : this.path + sep + name;
  }

  async list(path) {
    try {
      const r = await this.request("list", { path });
      this.path = r.path;
      this.parent = r.path ? r.parent : "";
      this.separator = r.separator || this.separator;
      this.entries = r.entries;
      this.pathInput.value = r.path;
      this.render();
    } catch (e) {
      this.ui.flash(`${path} : ${e.message}`, "error");
    }
  }

  render() {
    const { h } = this.ui;
    const rows = (this.entries || []).filter((e) => this.showHidden || !e.hidden).map((e) => {
      const name = h("td", { class: "name" },
        e.dir
          ? h("a", { href: "#", onclick: (ev) => { ev.preventDefault(); this.list(e.path); } }, h("span", { class: "icon" }, "📁"), e.name)
          : h("a", { href: "#", onclick: (ev) => { ev.preventDefault(); this.download(e); } }, h("span", { class: "icon" }, "📄"), e.name),
        e.symlink ? h("span", { class: "muted small" }, " (lien)") : null);
      const actions = h("td", { class: "actions" });
      if (this.path) {
        if (!e.dir) actions.append(h("button", { type: "button", onclick: () => this.download(e) }, "Télécharger"), " ");
        actions.append(
          h("button", { type: "button", onclick: () => this.rename(e, name) }, "Renommer"), " ",
          this.ui.dangerButton("Supprimer", async () => {
            await this.request("remove", { path: e.path, recursive: e.dir });
            await this.list(this.path);
          }, { reload: false }));
      }
      return h("tr", {}, name,
        h("td", { class: "nowrap num" }, e.dir ? "" : fmtSize(e.size)),
        h("td", { class: "nowrap" }, fmtTime(e.modified)),
        actions);
    });
    this.listing.replaceChildren(rows.length
      ? h("div", { class: "table-wrap" }, h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, "Nom"), h("th", {}, "Taille"), h("th", {}, "Modifié"), h("th", {}, ""))),
        h("tbody", {}, rows)))
      : h("p", { class: "empty" }, "Dossier vide."));
  }

  rename(e, cell) {
    const { h } = this.ui;
    const input = h("input", { value: e.name, required: true, "aria-label": "Nouveau nom" });
    cell.replaceChildren(h("form", { class: "inline", onsubmit: async (ev) => {
      ev.preventDefault();
      const to = input.value.trim();
      if (!to || to === e.name) { this.render(); return; }
      try {
        await this.request("rename", { path: e.path, to: this.join(to) });
        await this.list(this.path);
      } catch (err) {
        this.ui.flash(`${e.name} : ${err.message}`, "error");
      }
    } }, input, h("button", { class: "primary", type: "submit" }, "OK"),
    h("button", { type: "button", onclick: () => this.render() }, "Annuler")));
    input.focus();
    input.select();
  }

  async mkdir() {
    const { h } = this.ui;
    if (!this.path) return;
    const input = h("input", { placeholder: "Nom du dossier", required: true, "aria-label": "Nom du dossier" });
    const form = h("form", { class: "inline card", onsubmit: async (ev) => {
      ev.preventDefault();
      try {
        await this.request("mkdir", { path: this.join(input.value.trim()) });
        form.remove();
        await this.list(this.path);
      } catch (err) {
        this.ui.flash(err.message, "error");
      }
    } }, input, h("button", { class: "primary", type: "submit" }, "Créer"),
    h("button", { type: "button", onclick: () => form.remove() }, "Annuler"));
    this.transfers.prepend(form);
    input.focus();
  }

  progress(label) {
    const { h } = this.ui;
    const bar = h("progress", { max: 1, value: 0 });
    const text = h("span", { class: "muted small" }, "");
    const row = h("div", { class: "transfer" }, h("span", {}, label), bar, text);
    this.transfers.append(row);
    return {
      set: (done, total) => { bar.max = total || 1; bar.value = done; text.textContent = `${fmtSize(done)} / ${fmtSize(total)}`; },
      done: (msg, error) => {
        text.textContent = msg;
        text.className = error ? "error small" : "muted small";
        bar.remove();
        setTimeout(() => row.remove(), error ? 15000 : 4000);
      },
    };
  }

  async download(e) {
    const p = this.progress(`↓ ${e.name}`);
    try {
      const parts = [];
      let size = e.size;
      let offset = 0;
      let received = 0;
      let eof = false;
      const inflight = new Set();
      const fetchAt = (at) => {
        const req = this.request("read", { path: e.path, offset: at, length: CHUNK }).then((r) => {
          parts.push([at, r.data.slice()]);
          received += r.data.length;
          size = r.size;
          if (r.eof || r.data.length < CHUNK) eof = true;
          p.set(received, size);
        });
        inflight.add(req);
        req.finally(() => inflight.delete(req));
        return req;
      };
      // Premier morceau seul : il donne la taille réelle.
      await fetchAt(0);
      offset = CHUNK;
      while (!eof && offset < size) {
        while (inflight.size < WINDOW && offset < size) {
          fetchAt(offset);
          offset += CHUNK;
        }
        await Promise.race(inflight);
      }
      await Promise.all(inflight);
      parts.sort((a, b) => a[0] - b[0]);
      const blob = new Blob(parts.map(([, d]) => d), { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const a = this.ui.h("a", { href: url, download: e.name, hidden: true });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      p.done(`${fmtSize(blob.size)} téléchargés`);
    } catch (err) {
      p.done(err.message, true);
    }
  }

  async upload(files) {
    if (!this.path) {
      this.ui.flash("Ouvrez d'abord un dossier du poste.", "error");
      return;
    }
    const dir = this.path;
    for (const f of files) {
      const p = this.progress(`↑ ${f.name}`);
      const path = this.join(f.name);
      try {
        const first = new Uint8Array(await f.slice(0, CHUNK).arrayBuffer());
        await this.request("write", { path, offset: 0, create: true, overwrite: this.overwrite }, first);
        let offset = first.length;
        let sent = first.length;
        p.set(sent, f.size);
        const inflight = new Set();
        while (offset < f.size) {
          while (inflight.size < WINDOW && offset < f.size) {
            const at = offset;
            const end = Math.min(at + CHUNK, f.size);
            offset = end;
            const req = f.slice(at, end).arrayBuffer().then((buf) =>
              this.request("write", { path, offset: at }, new Uint8Array(buf))).then(() => {
              sent += end - at;
              p.set(sent, f.size);
            });
            inflight.add(req);
            req.finally(() => inflight.delete(req)).catch(() => {});
          }
          await Promise.race(inflight);
        }
        await Promise.all(inflight);
        p.done(`${fmtSize(f.size)} envoyés`);
      } catch (err) {
        p.done(err.message === "existe déjà" ? "existe déjà (cochez « Remplacer »)" : err.message, true);
      }
    }
    if (this.path === dir) await this.list(dir);
  }
}

// --------------------------------------------------------------- bureau

function codecFromSps(data) {
  for (let i = 0; i + 4 < data.length; i++) {
    if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 1 && (data[i + 3] & 0x1f) === 7) {
      const hex = (b) => b.toString(16).padStart(2, "0");
      return `avc1.${hex(data[i + 4])}${hex(data[i + 5])}${hex(data[i + 6])}`;
    }
  }
  return null;
}

class DesktopView {
  constructor(ui, session, root) {
    this.ui = ui;
    this.session = session;
    const { h } = ui;
    this.canvas = h("canvas", { class: "screen", tabindex: 0, "aria-label": "Écran du poste distant" });
    this.ctx = this.canvas.getContext("2d");
    this.displays = h("select", { "aria-label": "Écran", hidden: true, onchange: () => this.selectDisplay(Number(this.displays.value)) });
    this.stats = h("span", { class: "muted small" });
    this.waiting = notice(h, "Connexion…");
    this.box = h("div", { class: "desktop" },
      h("div", { class: "files-bar" },
        this.displays,
        h("button", { type: "button", onclick: () => this.combo([0xe0, 0xe2, 0x4c]) }, "Ctrl+Alt+Suppr"),
        h("button", { type: "button", onclick: () => this.box.requestFullscreen?.() }, "Plein écran"),
        h("span", { class: "spacer" }), this.stats),
      h("div", { class: "screen-wrap" }, this.canvas, this.waiting));
    root.replaceChildren(this.box);
    this.pressed = new Set();
    this.frames = 0;
    this.lastStats = performance.now();
    this.displayId = 0;
    this.control = false;
    this.input();
    if (typeof VideoDecoder === "undefined") {
      this.waiting.replaceChildren(h("p", {}, "Ce navigateur ne décode pas la vidéo (WebCodecs). Ouvrez la console en HTTPS avec un navigateur récent (Chrome, Edge, Firefox 130+, Safari 17+)."));
      this.waiting.classList.add("error");
    }
  }

  event(ev) {
    const { h } = this.ui;
    switch (ev.type) {
      case "hello_ack": {
        this.control = ev.granted.includes("control");
        this.showDisplays(ev.displays);
        const primary = ev.displays.find((d) => d.primary) || ev.displays[0];
        if (!primary) {
          this.waiting.replaceChildren(h("p", {}, "Aucun écran sur ce poste."));
          return;
        }
        this.waiting.replaceChildren(h("p", {}, "Attente de la première image…"));
        this.selectDisplay(primary.id);
        this.canvas.focus();
        break;
      }
      case "display_list":
        this.showDisplays(ev.displays);
        break;
      case "video_config":
        this.displayId = ev.display_id;
        this.displays.value = String(ev.display_id);
        this.encoder = ev.encoder;
        break;
      case "frame":
        this.decode(ev);
        break;
    }
  }

  showDisplays(list) {
    const { h } = this.ui;
    this.displays.replaceChildren(...list.map((d) => h("option", { value: d.id }, `${d.name} (${d.width}×${d.height})`)));
    this.displays.value = String(this.displayId);
    this.displays.hidden = list.length < 2;
  }

  selectDisplay(id) {
    this.displayId = id;
    this.session.command({ type: "video_config", display_id: id, max_fps: 30, bitrate: 0 });
  }

  decode(ev) {
    if (typeof VideoDecoder === "undefined") {
      this.ack(ev.frame_id);
      return;
    }
    if (ev.keyframe) {
      const codec = codecFromSps(ev.data);
      if (codec && (!this.decoder || this.codec !== codec || this.decoder.state !== "configured")) {
        this.resetDecoder();
        this.codec = codec;
        this.decoder = new VideoDecoder({
          output: (frame) => this.draw(frame),
          error: () => { this.resetDecoder(); this.askKeyframe(); },
        });
        this.decoder.configure({ codec, optimizeForLatency: true });
      }
      this.keyframeAsked = false;
    }
    if (!this.decoder || this.decoder.state !== "configured") {
      this.ack(ev.frame_id);
      this.askKeyframe();
      return;
    }
    this.decoder.decode(new EncodedVideoChunk({ type: ev.keyframe ? "key" : "delta", timestamp: ev.frame_id * 1000, data: ev.data }));
  }

  draw(frame) {
    if (this.canvas.width !== frame.displayWidth || this.canvas.height !== frame.displayHeight) {
      this.canvas.width = frame.displayWidth;
      this.canvas.height = frame.displayHeight;
    }
    this.ctx.drawImage(frame, 0, 0);
    this.ack(Math.round(frame.timestamp / 1000));
    frame.close();
    this.waiting.hidden = true;
    this.frames++;
    const now = performance.now();
    if (now - this.lastStats > 1000) {
      this.stats.textContent = `${((this.frames * 1000) / (now - this.lastStats)).toFixed(0)} i/s · ${this.encoder || "H.264"}${this.control ? "" : " · vue seule"}`;
      this.frames = 0;
      this.lastStats = now;
    }
  }

  ack(id) { this.session.command({ type: "frame_ack", frame_id: id }); }

  askKeyframe() {
    if (this.keyframeAsked) return;
    this.keyframeAsked = true;
    this.session.command({ type: "keyframe_request" });
  }

  resetDecoder() {
    if (this.decoder && this.decoder.state !== "closed") this.decoder.close();
    this.decoder = null;
  }

  normalized(ev) {
    const c = this.canvas;
    const r = c.getBoundingClientRect();
    if (!c.width || !c.height) return null;
    const scale = Math.min(r.width / c.width, r.height / c.height);
    const w = c.width * scale;
    const hh = c.height * scale;
    const x = (ev.clientX - r.left - (r.width - w) / 2) / w;
    const y = (ev.clientY - r.top - (r.height - hh) / 2) / hh;
    return { x: Math.min(Math.max(x, 0), 1), y: Math.min(Math.max(y, 0), 1) };
  }

  pointer(ev, wheelDx = 0, wheelDy = 0) {
    if (!this.control) return;
    const p = this.normalized(ev);
    if (!p) return;
    this.session.command({ type: "pointer", display_id: this.displayId, x: p.x, y: p.y, buttons: ev.buttons, wheel_dx: wheelDx, wheel_dy: wheelDy });
  }

  key(hid, down) {
    if (down) this.pressed.add(hid); else this.pressed.delete(hid);
    this.session.command({ type: "key", hid, pressed: down });
  }

  combo(keys) {
    if (!this.control) return;
    for (const k of keys) this.key(k, true);
    for (const k of [...keys].reverse()) this.key(k, false);
    this.canvas.focus();
  }

  releaseKeys() {
    for (const hid of this.pressed) this.session.command({ type: "key", hid, pressed: false });
    this.pressed.clear();
  }

  input() {
    const c = this.canvas;
    let pendingMove = null;
    let wheel = { dx: 0, dy: 0 };
    c.addEventListener("pointermove", (ev) => {
      if (!pendingMove) requestAnimationFrame(() => { this.pointer(pendingMove); pendingMove = null; });
      pendingMove = ev;
    });
    c.addEventListener("pointerdown", (ev) => { c.focus(); c.setPointerCapture(ev.pointerId); this.pointer(ev); });
    c.addEventListener("pointerup", (ev) => this.pointer(ev));
    c.addEventListener("contextmenu", (ev) => ev.preventDefault());
    c.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const unit = ev.deltaMode === 0 ? 100 : ev.deltaMode === 1 ? 3 : 1;
      wheel.dx += ev.deltaX / unit;
      wheel.dy += ev.deltaY / unit;
      if (Math.abs(wheel.dx) >= 0.1 || Math.abs(wheel.dy) >= 0.1) {
        this.pointer(ev, wheel.dx, wheel.dy);
        wheel = { dx: 0, dy: 0 };
      }
    }, { passive: false });
    const onKey = (down) => (ev) => {
      if (!this.control) return;
      const hid = HID_USAGE[ev.code];
      if (hid === undefined) return;
      ev.preventDefault();
      if (down && ev.repeat) return;
      this.key(hid, down);
    };
    c.addEventListener("keydown", onKey(true));
    c.addEventListener("keyup", onKey(false));
    c.addEventListener("blur", () => this.releaseKeys());
  }

  closed(message, error) {
    this.resetDecoder();
    this.waiting.hidden = false;
    this.waiting.replaceChildren(this.ui.h("p", {}, message));
    this.waiting.classList.toggle("error", error);
  }

  dispose() {
    this.releaseKeys();
    this.resetDecoder();
  }
}
