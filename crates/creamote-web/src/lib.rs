//! Viewer Creamote pour navigateur, compilé en WebAssembly et utilisé par la
//! console web.
//!
//! Le navigateur ne parle pas QUIC : la console ouvre la session par l'API,
//! puis rejoint le relay du serveur par une WebSocket. Ce module mène, dans
//! le navigateur, le handshake Noise avec le host et chiffre ou déchiffre
//! chaque message : le serveur ne voit passer que des octets chiffrés, comme
//! pour un viewer natif.
//!
//! [`Viewer`] est une machine à états sans entrée/sortie : on lui donne les
//! octets reçus de la WebSocket et les commandes de l'interface (JSON), il
//! rend les octets à envoyer et les événements (JSON, avec éventuellement
//! des données binaires : image vidéo, sortie du terminal, contenu de
//! fichier). La glue JavaScript ([`ffi`], `server/console/session.js`)
//! transporte les octets.

use creamote_crypto::noise::MAX_NOISE_MSG_LEN;
use creamote_crypto::{DeviceIdentity, Initiator, PublicIdentity, SecureSession};
use creamote_proto::permissions::Permissions;
use creamote_proto::session::v1 as pb;
use pb::session_message::Kind;
use prost::Message;
use serde_json::{Value, json};

#[cfg(target_arch = "wasm32")]
pub mod ffi;

/// Taille maximale d'un morceau de vidéo (`VideoChunk`) ou de fichier.
const MAX_FRAME: usize = 32 * 1024 * 1024;

/// Événement destiné à l'interface.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub json: Value,
    pub data: Vec<u8>,
}

impl Event {
    fn new(json: Value) -> Self {
        Self {
            json,
            data: Vec::new(),
        }
    }
}

/// Résultat d'un appel : octets à envoyer sur la WebSocket et événements.
#[derive(Debug, Default)]
pub struct Output {
    pub send: Vec<u8>,
    pub events: Vec<Event>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Protocol(&'static str),
    Crypto(String),
    Command(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Protocol(m) => write!(f, "protocole : {m}"),
            Error::Crypto(m) => write!(f, "chiffrement : {m}"),
            Error::Command(m) => write!(f, "commande : {m}"),
        }
    }
}

enum Phase {
    Start,
    Handshake(Box<Initiator<'static>>),
    Open(SecureSession),
    Closed,
}

/// Image vidéo en cours de réassemblage.
struct Assembly {
    frame_id: u64,
    display_id: u32,
    keyframe: bool,
    timestamp_us: u64,
    next: u32,
    count: u32,
    data: Vec<u8>,
}

pub struct Viewer {
    identity: DeviceIdentity,
    phase: Phase,
    inbox: Vec<u8>,
    frame: Option<Assembly>,
}

impl Default for Viewer {
    fn default() -> Self {
        Self::new()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn frame(out: &mut Vec<u8>, msg: &[u8]) {
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
}

impl Viewer {
    /// Viewer avec une identité éphémère, propre à cette session.
    pub fn new() -> Self {
        Self::with_identity(DeviceIdentity::generate())
    }

    pub fn with_identity(identity: DeviceIdentity) -> Self {
        Self {
            identity,
            phase: Phase::Start,
            inbox: Vec::new(),
            frame: None,
        }
    }

    /// Identité publique, à transmettre à l'API pour obtenir le ticket.
    pub fn identity(&self) -> Value {
        let p = self.identity.public();
        json!({
            "signing_key": hex(p.signing_key()),
            "noise_static_key": hex(p.noise_static()),
            "binding": hex(&p.binding()),
            "device_id": p.device_id().to_string(),
        })
    }

    /// Premier message du handshake, à envoyer dès la WebSocket ouverte
    /// (après le jeton du relay).
    pub fn start(&mut self) -> Result<Output, Error> {
        if !matches!(self.phase, Phase::Start) {
            return Err(Error::Protocol("handshake déjà commencé"));
        }
        let (init, msg1) =
            Initiator::start_detached(&self.identity).map_err(|e| Error::Crypto(e.to_string()))?;
        self.phase = Phase::Handshake(Box::new(init));
        let mut out = Output::default();
        frame(&mut out.send, &msg1);
        Ok(out)
    }

    /// Octets reçus de la WebSocket (découpage quelconque).
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Output, Error> {
        self.inbox.extend_from_slice(bytes);
        let mut out = Output::default();
        loop {
            if self.inbox.len() < 4 {
                break;
            }
            let len = u32::from_be_bytes(self.inbox[..4].try_into().expect("4 octets")) as usize;
            if len > MAX_NOISE_MSG_LEN {
                self.phase = Phase::Closed;
                return Err(Error::Protocol("trame trop grande"));
            }
            if self.inbox.len() < 4 + len {
                break;
            }
            let msg: Vec<u8> = self.inbox.drain(..4 + len).skip(4).collect();
            self.message(&msg, &mut out)?;
        }
        Ok(out)
    }

    fn message(&mut self, msg: &[u8], out: &mut Output) -> Result<(), Error> {
        match std::mem::replace(&mut self.phase, Phase::Closed) {
            Phase::Handshake(init) => {
                let (session, msg3, remote) =
                    init.finish(msg).map_err(|e| Error::Crypto(e.to_string()))?;
                frame(&mut out.send, &msg3);
                out.events.push(handshake_event(&session, &remote));
                self.phase = Phase::Open(session);
                Ok(())
            }
            Phase::Open(mut session) => {
                let plain = session
                    .decrypt(msg)
                    .map_err(|e| Error::Crypto(e.to_string()))?;
                self.phase = Phase::Open(session);
                let m = pb::SessionMessage::decode(plain.as_slice())
                    .map_err(|_| Error::Protocol("message de session illisible"))?;
                if let Some(kind) = m.kind {
                    self.event(kind, out);
                }
                Ok(())
            }
            Phase::Start | Phase::Closed => Err(Error::Protocol("message inattendu")),
        }
    }

    /// Commande de l'interface (JSON) avec ses données binaires éventuelles.
    pub fn command(&mut self, json: &str, data: Vec<u8>) -> Result<Output, Error> {
        let cmd: Value = serde_json::from_str(json).map_err(|e| Error::Command(e.to_string()))?;
        let kind = command(&cmd, data)?;
        let Phase::Open(session) = &mut self.phase else {
            return Err(Error::Protocol("session pas encore ouverte"));
        };
        let plain = pb::SessionMessage { kind: Some(kind) }.encode_to_vec();
        let c = session
            .encrypt(&plain)
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let mut out = Output::default();
        frame(&mut out.send, &c);
        Ok(out)
    }

    fn event(&mut self, kind: Kind, out: &mut Output) {
        let ev = match kind {
            Kind::HelloAck(a) => Event::new(json!({
                "type": "hello_ack",
                "granted": names(a.granted.as_ref()),
                "displays": a.displays.iter().map(display).collect::<Vec<_>>(),
            })),
            Kind::DisplayList(l) => Event::new(json!({
                "type": "display_list",
                "displays": l.displays.iter().map(display).collect::<Vec<_>>(),
            })),
            Kind::VideoConfig(c) => Event::new(json!({
                "type": "video_config",
                "display_id": c.display_id,
                "width": c.width,
                "height": c.height,
                "bitrate": c.target_bitrate_bps,
                "max_fps": c.max_fps,
                "encoder": c.encoder,
            })),
            Kind::VideoChunk(c) => match self.chunk(c) {
                Some(ev) => ev,
                None => return,
            },
            Kind::End(e) => Event::new(json!({
                "type": "end",
                "reason": e.reason().as_str_name(),
                "message": e.message,
            })),
            Kind::TerminalOpened(o) => Event::new(json!({
                "type": "terminal_opened",
                "id": o.terminal_id,
                "shell": o.shell,
            })),
            Kind::TerminalData(d) => Event {
                json: json!({ "type": "terminal_data", "id": d.terminal_id }),
                data: d.data,
            },
            Kind::TerminalClose(c) => Event::new(json!({
                "type": "terminal_close",
                "id": c.terminal_id,
                "exit_code": c.exit_code,
                "error": c.error,
            })),
            Kind::FsResponse(r) => Event {
                json: json!({
                    "type": "fs",
                    "request_id": r.request_id,
                    "error": r.error,
                    "path": r.path,
                    "parent": r.parent,
                    "separator": r.separator,
                    "entries": r.entries.iter().map(|e| json!({
                        "name": e.name,
                        "path": e.path,
                        "dir": e.dir,
                        "size": e.size,
                        "modified": e.modified_unix_ms,
                        "symlink": e.symlink,
                        "hidden": e.hidden,
                    })).collect::<Vec<_>>(),
                    "size": r.size,
                    "eof": r.eof,
                    "partial": r.partial,
                }),
                data: r.data,
            },
            // Presse-papier et transferts de fichiers glissés : pas encore
            // dans la console.
            _ => return,
        };
        out.events.push(ev);
    }

    /// Réassemble une image ; la rend complète au dernier morceau.
    fn chunk(&mut self, c: pb::VideoChunk) -> Option<Event> {
        if c.chunk_index == 0 {
            self.frame = Some(Assembly {
                frame_id: c.frame_id,
                display_id: c.display_id,
                keyframe: c.keyframe,
                timestamp_us: c.timestamp_us,
                next: 0,
                count: c.chunk_count,
                data: Vec::new(),
            });
        }
        let a = self.frame.as_mut()?;
        if a.frame_id != c.frame_id || a.next != c.chunk_index || a.data.len() > MAX_FRAME {
            // Morceau perdu ou hors d'ordre : on attend l'image suivante.
            self.frame = None;
            return None;
        }
        a.data.extend_from_slice(&c.data);
        a.next += 1;
        if a.next < a.count {
            return None;
        }
        let a = self.frame.take()?;
        Some(Event {
            json: json!({
                "type": "frame",
                "frame_id": a.frame_id,
                "display_id": a.display_id,
                "keyframe": a.keyframe,
                "timestamp_us": a.timestamp_us,
            }),
            data: a.data,
        })
    }
}

fn handshake_event(session: &SecureSession, remote: &PublicIdentity) -> Event {
    let h = session.handshake_hash();
    let code = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    Event::new(json!({
        "type": "handshake",
        "verification_code": format!("{code:06}"),
        "host_device_id": remote.device_id().to_string(),
        "host_signing_key": hex(remote.signing_key()),
        "fingerprint": remote.fingerprint(),
    }))
}

fn names(p: Option<&pb::Permissions>) -> Vec<&'static str> {
    let Some(p) = p else { return Vec::new() };
    [
        (p.view_screen, Permissions::VIEW),
        (p.control_input, Permissions::CONTROL),
        (p.clipboard, Permissions::CLIPBOARD),
        (p.file_transfer, Permissions::FILE_TRANSFER),
        (p.terminal, Permissions::TERMINAL),
        (p.file_explorer, Permissions::FILE_EXPLORER),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .flat_map(|(_, p)| p.names())
    .collect()
}

fn display(d: &pb::Display) -> Value {
    json!({
        "id": d.id,
        "name": d.name,
        "width": d.width,
        "height": d.height,
        "scale": d.scale,
        "primary": d.primary,
    })
}

fn u64_of(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn u32_of(v: &Value, k: &str) -> u32 {
    u32::try_from(u64_of(v, k)).unwrap_or(u32::MAX)
}

fn f32_of(v: &Value, k: &str) -> f32 {
    v.get(k).and_then(Value::as_f64).unwrap_or(0.0) as f32
}

fn bool_of(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn str_of(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Permissions demandées pour un mode de la console.
pub fn requested(mode: &str) -> Option<Permissions> {
    Some(match mode {
        "desktop" => Permissions::VIEW | Permissions::CONTROL,
        "terminal" => Permissions::TERMINAL,
        "files" => Permissions::FILE_EXPLORER,
        _ => return None,
    })
}

fn command(c: &Value, data: Vec<u8>) -> Result<Kind, Error> {
    let t = c.get("type").and_then(Value::as_str).unwrap_or_default();
    Ok(match t {
        "hello" => {
            let p = requested(&str_of(c, "mode"))
                .ok_or_else(|| Error::Command("mode inconnu".into()))?;
            Kind::Hello(pb::Hello {
                display_name: str_of(c, "name"),
                requested: Some(pb::Permissions {
                    view_screen: p.contains(Permissions::VIEW),
                    control_input: p.contains(Permissions::CONTROL),
                    clipboard: false,
                    file_transfer: false,
                    terminal: p.contains(Permissions::TERMINAL),
                    file_explorer: p.contains(Permissions::FILE_EXPLORER),
                }),
            })
        }
        "video_config" => Kind::VideoConfig(pb::VideoConfig {
            display_id: u32_of(c, "display_id"),
            codec: pb::video_config::Codec::H264 as i32,
            max_fps: u32_of(c, "max_fps"),
            target_bitrate_bps: u32_of(c, "bitrate"),
            ..Default::default()
        }),
        "frame_ack" => Kind::FrameAck(pb::FrameAck {
            frame_id: u64_of(c, "frame_id"),
        }),
        "keyframe_request" => Kind::KeyframeRequest(pb::KeyframeRequest {}),
        "key" => Kind::Key(pb::KeyEvent {
            hid_usage: u32_of(c, "hid"),
            pressed: bool_of(c, "pressed"),
            modifiers: 0,
        }),
        "pointer" => Kind::Pointer(pb::PointerEvent {
            display_id: u32_of(c, "display_id"),
            x: f32_of(c, "x").clamp(0.0, 1.0),
            y: f32_of(c, "y").clamp(0.0, 1.0),
            buttons: u32_of(c, "buttons"),
            wheel_dx: f32_of(c, "wheel_dx"),
            wheel_dy: f32_of(c, "wheel_dy"),
        }),
        "terminal_open" => Kind::TerminalOpen(pb::TerminalOpen {
            terminal_id: u32_of(c, "id"),
            cols: u32_of(c, "cols"),
            rows: u32_of(c, "rows"),
        }),
        "terminal_data" => Kind::TerminalData(pb::TerminalData {
            terminal_id: u32_of(c, "id"),
            data,
        }),
        "terminal_resize" => Kind::TerminalResize(pb::TerminalResize {
            terminal_id: u32_of(c, "id"),
            cols: u32_of(c, "cols"),
            rows: u32_of(c, "rows"),
        }),
        "terminal_close" => Kind::TerminalClose(pb::TerminalClose {
            terminal_id: u32_of(c, "id"),
            exit_code: -1,
            error: String::new(),
        }),
        "fs" => {
            use pb::fs_request::Op;
            let path = str_of(c, "path");
            let op = match str_of(c, "op").as_str() {
                "list" => Op::List(pb::FsList { path }),
                "mkdir" => Op::Mkdir(pb::FsMkdir { path }),
                "rename" => Op::Rename(pb::FsRename {
                    from: path,
                    to: str_of(c, "to"),
                }),
                "remove" => Op::Remove(pb::FsRemove {
                    path,
                    recursive: bool_of(c, "recursive"),
                }),
                "read" => Op::Read(pb::FsRead {
                    path,
                    offset: u64_of(c, "offset"),
                    length: u32_of(c, "length"),
                }),
                "write" => Op::Write(pb::FsWrite {
                    path,
                    offset: u64_of(c, "offset"),
                    data,
                    create: bool_of(c, "create"),
                    overwrite: bool_of(c, "overwrite"),
                }),
                other => return Err(Error::Command(format!("opération inconnue : {other}"))),
            };
            Kind::FsRequest(pb::FsRequest {
                request_id: u64_of(c, "request_id"),
                op: Some(op),
            })
        }
        "end" => Kind::End(pb::SessionEnd {
            reason: pb::session_end::Reason::Closed as i32,
            message: String::new(),
        }),
        other => return Err(Error::Command(format!("commande inconnue : {other}"))),
    })
}
