// Session chiffrée de bout en bout entre la console et un host.
//
// Le module WebAssembly (crates/creamote-web) mène le handshake Noise et
// chiffre chaque message ; ce fichier ne fait que transporter les octets sur
// la WebSocket du relay. Le serveur ne voit que des messages chiffrés.

let wasm = null;

async function loadWasm() {
  if (wasm) return wasm;
  let memory = null;
  const imports = {
    env: {
      creamote_random: (ptr, len) => {
        crypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len));
      },
    },
  };
  const resp = fetch("creamote_web.wasm", { credentials: "omit" });
  const { instance } = WebAssembly.instantiateStreaming
    ? await WebAssembly.instantiateStreaming(resp, imports)
    : await WebAssembly.instantiate(await (await resp).arrayBuffer(), imports);
  memory = instance.exports.memory;
  wasm = instance.exports;
  return wasm;
}

const utf8 = new TextEncoder();
const fromUtf8 = new TextDecoder();

/// Copie `bytes` dans la mémoire du module le temps de l'appel `fn(ptr, len)`.
function withInput(bytes, fn) {
  if (!bytes || bytes.length === 0) return fn(0, 0);
  const ptr = wasm.cm_alloc(bytes.length);
  new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
  try {
    return fn(ptr, bytes.length);
  } finally {
    wasm.cm_free(ptr, bytes.length);
  }
}

/// Résultat du dernier appel (copié : la mémoire du module peut bouger).
function result(n) {
  const len = n < 0 ? -n - 1 : n;
  const bytes = new Uint8Array(wasm.memory.buffer, wasm.cm_result_ptr(), len).slice();
  if (n < 0) throw new Error(fromUtf8.decode(bytes));
  return bytes;
}

/// Lot rendu par le module : octets à envoyer et événements.
function parseBatch(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let o = 0;
  const take = () => {
    const n = dv.getUint32(o, true);
    o += 4;
    const part = bytes.subarray(o, o + n);
    o += n;
    return part;
  };
  const send = take();
  const count = dv.getUint32(o, true);
  o += 4;
  const events = [];
  for (let i = 0; i < count; i++) {
    const json = JSON.parse(fromUtf8.decode(take()));
    events.push({ ...json, data: take() });
  }
  return { send, events };
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

/// Session vers une machine : `mode` = "desktop", "terminal" ou "files".
/// `onEvent(ev)` reçoit les événements du host (voir crates/creamote-web),
/// `onClose(message, error)` la fin de session.
export class RemoteSession {
  constructor(mode, onEvent, onClose) {
    this.mode = mode;
    this.onEvent = onEvent;
    this.onClose = onClose;
    this.viewer = 0;
    this.ws = null;
    this.closed = false;
    this.ready = false;
  }

  /// Ouvre la session : identité éphémère, ticket et offre par l'API, puis
  /// relay par WebSocket. `post(path, body)` appelle l'API authentifiée.
  async open(post, eid, did, name) {
    await loadWasm();
    this.viewer = wasm.cm_viewer_new();
    const identity = JSON.parse(fromUtf8.decode(result(wasm.cm_identity(this.viewer))));
    const grant = await post(`/entities/${encodeURIComponent(eid)}/devices/${encodeURIComponent(did)}/sessions`, {
      mode: this.mode,
      viewer: identity,
    });
    if (this.closed) return grant;
    this.grant = grant;
    const scheme = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${scheme}://${location.host}/api/v1/relay`);
    ws.binaryType = "arraybuffer";
    this.ws = ws;
    ws.onopen = () => {
      ws.send(hexToBytes(grant.session_id + grant.relay_token));
      this.apply(() => wasm.cm_start(this.viewer));
    };
    ws.onmessage = (ev) => {
      const bytes = new Uint8Array(ev.data);
      this.apply(() => withInput(bytes, (p, n) => wasm.cm_receive(this.viewer, p, n)));
    };
    ws.onclose = () => this.finish(this.ready ? "Connexion fermée." : "Le poste ne s'est pas connecté au relay.", !this.ready);
    ws.onerror = () => {};
    this.name = name;
    return grant;
  }

  apply(call) {
    if (this.closed) return;
    let batch;
    try {
      batch = parseBatch(result(call()));
    } catch (e) {
      this.finish(`Erreur de session : ${e.message}`, true);
      return;
    }
    if (batch.send.length && this.ws?.readyState === WebSocket.OPEN) this.ws.send(batch.send);
    for (const ev of batch.events) {
      if (ev.type === "handshake") {
        this.ready = true;
        this.command({ type: "hello", mode: this.mode, name: this.name || "Console web" });
      }
      if (ev.type === "end") {
        this.onEvent(ev);
        this.finish(END_MESSAGES[ev.reason] || ev.message || "Session terminée.", ev.reason !== "REASON_CLOSED");
        return;
      }
      this.onEvent(ev);
    }
  }

  /// Envoie une commande (voir crates/creamote-web) avec ses données.
  command(cmd, data) {
    if (this.closed || !this.ready) return;
    const json = utf8.encode(JSON.stringify(cmd));
    this.apply(() => withInput(json, (jp, jn) =>
      withInput(data, (dp, dn) => wasm.cm_command(this.viewer, jp, jn, dp, dn))));
  }

  /// Octets en attente d'envoi sur la WebSocket (contrôle de flux simple).
  get buffered() {
    return this.ws ? this.ws.bufferedAmount : 0;
  }

  close() {
    if (this.closed) return;
    if (this.ready) this.command({ type: "end" });
    this.finish("Session fermée.", false);
  }

  finish(message, error) {
    if (this.closed) return;
    this.closed = true;
    try { this.ws?.close(); } catch { /* déjà fermée */ }
    if (this.viewer) wasm.cm_viewer_free(this.viewer);
    this.viewer = 0;
    this.onClose(message, error);
  }
}

const END_MESSAGES = {
  REASON_DECLINED: "L'utilisateur du poste a refusé la connexion.",
  REASON_CONSENT_TIMEOUT: "Pas de réponse de l'utilisateur du poste.",
  REASON_FORBIDDEN: "Fonction refusée par le poste (non autorisée ou désactivée sur cette machine).",
  REASON_CLOSED: "Session terminée.",
};
