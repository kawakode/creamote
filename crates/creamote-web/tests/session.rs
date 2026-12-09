//! Le viewer du navigateur (compilé ici en natif) face au vrai host : même
//! handshake Noise, mêmes messages que dans la console.

use std::time::Duration;

use creamote_codec::Preference;
use creamote_crypto::DeviceIdentity;
use creamote_net::secure::SecureChannel;
use creamote_proto::permissions::Permissions;
use creamote_session::host::{self, Media, Policy};
use creamote_session::{Sharing, TerminalConfig};
use creamote_web::{Event, Output, Viewer};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// Pilote le viewer sur un flux d'octets, comme la WebSocket de la console.
struct Driver {
    viewer: Viewer,
    io: DuplexStream,
    events: Vec<Event>,
}

impl Driver {
    async fn apply(&mut self, out: Output) {
        if !out.send.is_empty() {
            self.io.write_all(&out.send).await.unwrap();
        }
        self.events.extend(out.events);
    }

    async fn command(&mut self, cmd: serde_json::Value, data: &[u8]) {
        let out = self
            .viewer
            .command(&cmd.to_string(), data.to_vec())
            .unwrap();
        self.apply(out).await;
    }

    /// Lit jusqu'à un événement du type donné.
    async fn until(&mut self, kind: &str) -> Event {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(i) = self.events.iter().position(|e| e.json["type"] == kind) {
                return self.events.remove(i);
            }
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout_at(deadline, self.io.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("{kind} attendu, reçus : {:?}", self.events))
                .unwrap();
            assert!(n > 0, "flux fermé avant {kind}");
            // Découpage arbitraire, comme les messages WebSocket.
            for part in buf[..n].chunks(7) {
                let out = self.viewer.receive(part).unwrap();
                self.apply(out).await;
            }
        }
    }
}

async fn start(allowed: Permissions) -> (Driver, tokio::task::JoinHandle<()>) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let host_id = DeviceIdentity::generate();
    let host = tokio::spawn(async move {
        let chan = SecureChannel::respond(b, &host_id).await.unwrap();
        let (tx, rx) = chan.split();
        let mut media = Media::native(Preference::Software);
        media.displays = std::sync::Arc::new(|| Ok(Vec::new()));
        let sharing = Sharing {
            terminal: Some(TerminalConfig {
                shell: cfg!(not(windows)).then(|| vec!["/bin/sh".into()]),
            }),
            explorer: true,
            ..Default::default()
        };
        let policy = Policy {
            allowed,
            consent: None,
            user_email: Some("admin@example.org".into()),
        };
        let _ = host::serve_with(tx, rx, policy, media, sharing).await;
    });
    let mut d = Driver {
        viewer: Viewer::new(),
        io: a,
        events: Vec::new(),
    };
    let out = d.viewer.start().unwrap();
    d.apply(out).await;
    (d, host)
}

#[tokio::test]
async fn browser_viewer_opens_terminal_on_real_host() {
    let (mut d, host) = start(Permissions::TERMINAL | Permissions::UNATTENDED).await;
    let hs = d.until("handshake").await;
    assert_eq!(hs.json["verification_code"].as_str().unwrap().len(), 6);

    d.command(
        json!({ "type": "hello", "mode": "terminal", "name": "Console" }),
        &[],
    )
    .await;
    let ack = d.until("hello_ack").await;
    assert_eq!(ack.json["granted"], json!(["terminal"]));

    d.command(
        json!({ "type": "terminal_open", "id": 1, "cols": 80, "rows": 24 }),
        &[],
    )
    .await;
    d.until("terminal_opened").await;
    if cfg!(not(windows)) {
        d.command(
            json!({ "type": "terminal_data", "id": 1 }),
            b"echo web-$((40+2)); exit\n",
        )
        .await;
        let mut text = Vec::new();
        loop {
            let ev = d.until_any(&["terminal_data", "terminal_close"]).await;
            if ev.json["type"] == "terminal_close" {
                break;
            }
            text.extend(ev.data);
        }
        assert!(String::from_utf8_lossy(&text).contains("web-42"));
    }
    d.command(json!({ "type": "end" }), &[]).await;
    host.await.unwrap();
}

#[tokio::test]
async fn browser_viewer_lists_and_writes_files() {
    let dir = std::env::temp_dir().join(format!("creamote-web-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir = std::fs::canonicalize(&dir).unwrap();
    let path = dir.join("depuis-le-navigateur.txt");
    let path_s = path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned();

    let (mut d, host) = start(Permissions::FILE_EXPLORER).await;
    d.until("handshake").await;
    d.command(json!({ "type": "hello", "mode": "files" }), &[])
        .await;
    d.until("hello_ack").await;
    d.command(
        json!({ "type": "fs", "request_id": 1, "op": "write", "path": path_s, "create": true }),
        b"bonjour",
    )
    .await;
    let w = d.until("fs").await;
    assert_eq!(w.json["error"], "");
    assert_eq!(std::fs::read(&path).unwrap(), b"bonjour");

    let dir_s = dir.to_string_lossy().trim_start_matches(r"\\?\").to_owned();
    d.command(
        json!({ "type": "fs", "request_id": 2, "op": "list", "path": dir_s }),
        &[],
    )
    .await;
    let l = d.until("fs").await;
    assert_eq!(l.json["request_id"], 2);
    assert_eq!(l.json["entries"][0]["name"], "depuis-le-navigateur.txt");
    assert_eq!(l.json["entries"][0]["size"], 7);

    d.command(
        json!({ "type": "fs", "request_id": 3, "op": "read", "path": path_s, "length": 60000 }),
        &[],
    )
    .await;
    let r = d.until("fs").await;
    assert_eq!(r.data, b"bonjour");
    assert_eq!(r.json["eof"], true);

    d.command(json!({ "type": "end" }), &[]).await;
    host.await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn commands_before_handshake_are_refused() {
    let mut v = Viewer::new();
    assert!(v.command(r#"{"type":"end"}"#, Vec::new()).is_err());
    assert!(v.command(r#"{"type":"inconnue"}"#, Vec::new()).is_err());
    let id = v.identity();
    assert_eq!(id["signing_key"].as_str().unwrap().len(), 64);
    assert_eq!(id["binding"].as_str().unwrap().len(), 128);
}

impl Driver {
    async fn until_any(&mut self, kinds: &[&str]) -> Event {
        loop {
            if let Some(i) = self
                .events
                .iter()
                .position(|e| kinds.iter().any(|k| e.json["type"] == *k))
            {
                return self.events.remove(i);
            }
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(20), self.io.read(&mut buf))
                .await
                .expect("événement attendu")
                .unwrap();
            assert!(n > 0);
            let out = self.viewer.receive(&buf[..n]).unwrap();
            self.apply(out).await;
        }
    }
}
