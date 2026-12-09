//! Session ouverte depuis la console web : identité éphémère du navigateur,
//! ticket limité au mode, offre transmise par l'API, relay rejoint par
//! WebSocket et Noise de bout en bout avec un host enrôlé (viewer du
//! navigateur compilé ici en natif).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use creamote_codec::Preference;
use creamote_crypto::{DeviceIdentity, PublicIdentity};
use creamote_net::relay::RelayStream;
use creamote_net::rendezvous::{Event, RendezvousClient};
use creamote_net::secure::SecureChannel;
use creamote_net::ticket::{self, Enrollment};
use creamote_net::{ident, tls::ServerPin};
use creamote_proto::permissions::Permissions;
use creamote_server::{Config, Policy, Server};
use creamote_session::host::{self, Media};
use creamote_session::{Sharing, TerminalConfig};
use creamote_web::Viewer;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "mot de passe très long";

struct Env {
    server: Server,
    addr: SocketAddr,
    pin: ServerPin,
    http: reqwest::Client,
    api: String,
}

impl Env {
    async fn start() -> Self {
        let server = Server::start(Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            data_dir: None,
            relay_addr: None,
            policy: Policy::private(),
            database_url: Some("sqlite::memory:".into()),
            api_listen: Some("127.0.0.1:0".parse().unwrap()),
            trust_forwarded_for: false,
            oidc: None,
            public_url: None,
            packages_dir: None,
        })
        .await
        .unwrap();
        let api = format!("http://{}/api/v1", server.api_addr().unwrap());
        Self {
            addr: server.local_addr().unwrap(),
            pin: server.pin(),
            server,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            api,
        }
    }

    async fn call(&self, path: &str, token: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("{}{path}", self.api);
        let req = match &body {
            Some(b) => self.http.post(url).json(b),
            None => self.http.get(url),
        };
        let resp = req.bearer_auth(token).send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn user(&self, email: &str, superadmin: bool) -> String {
        let db = self.server.db().unwrap();
        db.create_user(email, email, PASSWORD, superadmin)
            .await
            .unwrap();
        let resp = self
            .http
            .post(format!("{}/auth/login", self.api))
            .json(&json!({ "email": email, "password": PASSWORD }))
            .send()
            .await
            .unwrap();
        let b: Value = resp.json().await.unwrap();
        b["token"].as_str().unwrap().to_owned()
    }
}

/// Host enrôlé qui sert de vraies sessions (terminal, fichiers), sans
/// utilisateur présent : seuls les tickets `unattended` passent.
fn spawn_host(
    mut rv: RendezvousClient,
    identity: Arc<DeviceIdentity>,
    pin: ServerPin,
    enrollment: Enrollment,
) {
    tokio::spawn(async move {
        let mut offers: HashMap<Vec<u8>, (PublicIdentity, Permissions)> = HashMap::new();
        while let Ok(Some(ev)) = rv.next_event().await {
            match ev {
                Event::Offer(o) => {
                    let who = ident::from_proto(o.requester.as_ref().unwrap()).unwrap();
                    let d = ticket::decide(
                        Some(&enrollment),
                        &o.session_ticket,
                        identity.public(),
                        &who,
                        ticket::unix_now(),
                    );
                    let allowed = match d {
                        ticket::Decision::Accept(t) => {
                            Some(Permissions::from_bits_truncate(t.permissions))
                        }
                        _ => None,
                    };
                    rv.answer(&o, allowed.is_some()).await.unwrap();
                    if let Some(p) = allowed {
                        offers.insert(o.session_id.clone(), (who, p));
                    }
                }
                Event::Grant(g) => {
                    let Some((expected, allowed)) = offers.remove(&g.session_id) else {
                        continue;
                    };
                    let relay = rv.relay_addr(&g).unwrap();
                    let identity = identity.clone();
                    tokio::spawn(async move {
                        let stream = RelayStream::join(relay, pin, &g).await.unwrap();
                        let chan = SecureChannel::respond(stream, &identity).await.unwrap();
                        assert_eq!(chan.remote(), &expected);
                        let (tx, rx) = chan.split();
                        let mut media = Media::native(Preference::Software);
                        media.displays = Arc::new(|| Ok(Vec::new()));
                        let sharing = Sharing {
                            terminal: Some(TerminalConfig {
                                shell: cfg!(not(windows)).then(|| vec!["/bin/sh".into()]),
                            }),
                            explorer: true,
                            ..Default::default()
                        };
                        let policy = host::Policy {
                            allowed,
                            consent: None,
                            user_email: None,
                        };
                        let _ = host::serve_with(tx, rx, policy, media, sharing).await;
                    });
                }
                Event::Rejected(_) => {}
            }
        }
    });
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Navigateur simulé : viewer WebAssembly (en natif) sur une WebSocket.
struct Browser {
    viewer: Viewer,
    ws: Ws,
    events: Vec<creamote_web::Event>,
}

impl Browser {
    async fn connect(env: &Env, grant: &Value, viewer: Viewer) -> Self {
        let url = format!("{}/relay", env.api.replace("http://", "ws://"));
        let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let mut join = unhex(grant["session_id"].as_str().unwrap());
        join.extend(unhex(grant["relay_token"].as_str().unwrap()));
        ws.send(Message::Binary(join.into())).await.unwrap();
        let mut b = Self {
            viewer,
            ws,
            events: Vec::new(),
        };
        let out = b.viewer.start().unwrap();
        b.apply(out).await;
        b
    }

    async fn apply(&mut self, out: creamote_web::Output) {
        if !out.send.is_empty() {
            self.ws
                .send(Message::Binary(out.send.into()))
                .await
                .unwrap();
        }
        self.events.extend(out.events);
    }

    async fn command(&mut self, cmd: Value, data: &[u8]) {
        let out = self
            .viewer
            .command(&cmd.to_string(), data.to_vec())
            .unwrap();
        self.apply(out).await;
    }

    async fn until(&mut self, kind: &str) -> creamote_web::Event {
        loop {
            if let Some(i) = self.events.iter().position(|e| e.json["type"] == kind) {
                return self.events.remove(i);
            }
            let msg = tokio::time::timeout(Duration::from_secs(20), self.ws.next())
                .await
                .unwrap_or_else(|_| panic!("{kind} attendu ; reçus {:?}", self.events))
                .expect("WebSocket fermée")
                .unwrap();
            if let Message::Binary(b) = msg {
                let out = self.viewer.receive(&b).unwrap();
                self.apply(out).await;
            }
        }
    }
}

#[tokio::test]
async fn console_opens_terminal_and_files_on_enrolled_host() {
    let env = Env::start().await;
    let root = env.user("root@example.org", true).await;
    let tech = env.user("tech@example.org", false).await;

    let (s, e) = env
        .call(
            "/entities",
            &root,
            Some(json!({ "name": "ACME", "owner_email": "root@example.org" })),
        )
        .await;
    assert_eq!(s, 201, "{e}");
    let eid = e["id"].as_str().unwrap().to_owned();
    let path = |p: &str| format!("/entities/{eid}{p}");
    let (_, f) = env
        .call(&path("/fleets"), &root, Some(json!({ "name": "Serveurs" })))
        .await;
    let fleet = f["id"].as_str().unwrap().to_owned();
    let (_, t) = env
        .call(
            &path("/enrollment-tokens"),
            &root,
            Some(json!({ "fleet_id": fleet })),
        )
        .await;

    let host = Arc::new(DeviceIdentity::generate());
    let mut rv = RendezvousClient::register(env.addr, env.pin, &host)
        .await
        .unwrap();
    let r = rv
        .enroll(t["token"].as_str().unwrap(), "srv-01")
        .await
        .unwrap();
    let enrollment = Enrollment {
        ticket_key: r.ticket_public_key.as_slice().try_into().unwrap(),
        server: env.addr.to_string(),
        server_pin: env.pin.to_string(),
        entity_name: r.entity_name,
        fleet_name: r.fleet_name,
    };
    spawn_host(rv, host.clone(), env.pin, enrollment);
    let (_, devices) = env.call(&path("/devices"), &root, None).await;
    let did = devices[0]["id"].as_str().unwrap().to_owned();
    let sessions = path(&format!("/devices/{did}/sessions"));

    // Terminal : ticket limité au terminal (+ sans surveillance).
    let viewer = Viewer::new();
    let (s, grant) = env
        .call(
            &sessions,
            &root,
            Some(json!({ "mode": "terminal", "viewer": viewer.identity() })),
        )
        .await;
    assert_eq!(s, 200, "{grant}");
    assert_eq!(grant["permissions"], json!(["unattended", "terminal"]));
    let mut b = Browser::connect(&env, &grant, viewer).await;
    let hs = b.until("handshake").await;
    assert_eq!(
        hs.json["host_device_id"],
        json!(host.device_id().to_string())
    );
    b.command(json!({ "type": "hello", "mode": "terminal" }), &[])
        .await;
    let ack = b.until("hello_ack").await;
    assert_eq!(ack.json["granted"], json!(["terminal"]));
    b.command(
        json!({ "type": "terminal_open", "id": 1, "cols": 80, "rows": 24 }),
        &[],
    )
    .await;
    b.until("terminal_opened").await;
    if cfg!(not(windows)) {
        b.command(
            json!({ "type": "terminal_data", "id": 1 }),
            b"echo console-$((20+22)); exit\n",
        )
        .await;
        let mut out = Vec::new();
        loop {
            let ev = b.until_any().await;
            match ev.json["type"].as_str() {
                Some("terminal_data") => out.extend(ev.data),
                Some("terminal_close") => break,
                _ => {}
            }
        }
        assert!(String::from_utf8_lossy(&out).contains("console-42"));
    }

    // Fichiers : racines du host.
    let viewer = Viewer::new();
    let (s, grant) = env
        .call(
            &sessions,
            &root,
            Some(json!({ "mode": "files", "viewer": viewer.identity() })),
        )
        .await;
    assert_eq!(s, 200, "{grant}");
    let mut b = Browser::connect(&env, &grant, viewer).await;
    b.until("handshake").await;
    b.command(json!({ "type": "hello", "mode": "files" }), &[])
        .await;
    b.until("hello_ack").await;
    b.command(
        json!({ "type": "fs", "request_id": 1, "op": "list", "path": "" }),
        &[],
    )
    .await;
    let roots = b.until("fs").await;
    assert!(!roots.json["entries"].as_array().unwrap().is_empty());

    // Jeton relay déjà utilisé : refusé.
    let url = format!("{}/relay", env.api.replace("http://", "ws://"));
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let mut join = unhex(grant["session_id"].as_str().unwrap());
    join.extend(unhex(grant["relay_token"].as_str().unwrap()));
    ws.send(Message::Binary(join.into())).await.unwrap();
    let next = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap();
    assert!(matches!(
        next,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    // Membre sans droit sur la machine : introuvable ; identité invalide :
    // refusée ; mode inconnu : refusé.
    env.call(
        &path("/members"),
        &root,
        Some(json!({ "email": "tech@example.org" })),
    )
    .await;
    let (s, _) = env
        .call(
            &sessions,
            &tech,
            Some(json!({ "mode": "terminal", "viewer": Viewer::new().identity() })),
        )
        .await;
    assert_eq!(s, 404);
    let mut bad = Viewer::new().identity();
    bad["binding"] = json!("00".repeat(64));
    let (s, _) = env
        .call(
            &sessions,
            &root,
            Some(json!({ "mode": "terminal", "viewer": bad })),
        )
        .await;
    assert_eq!(s, 400);
    let (s, _) = env
        .call(
            &sessions,
            &root,
            Some(json!({ "mode": "vnc", "viewer": Viewer::new().identity() })),
        )
        .await;
    assert_eq!(s, 422);

    // Technicien sur le parc (vue, contrôle… mais ni terminal ni fichiers).
    let (_, me) = env.call("/me", &tech, None).await;
    let (s, b2) = env
        .call(
            &path("/bindings"),
            &root,
            Some(json!({
                "role_id": "technician",
                "subject": { "kind": "user", "id": me["user"]["id"] },
                "scope": { "kind": "fleet", "id": fleet },
            })),
        )
        .await;
    assert_eq!(s, 201, "{b2}");
    let (s, _) = env
        .call(
            &sessions,
            &tech,
            Some(json!({ "mode": "terminal", "viewer": Viewer::new().identity() })),
        )
        .await;
    assert_eq!(s, 403);

    // Audit : sessions consignées avec leur mode.
    let (_, audit) = env.call(&path("/audit"), &root, None).await;
    let modes: Vec<_> = audit
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == "session.open")
        .map(|a| a["detail"]["mode"].clone())
        .collect();
    assert!(modes.contains(&json!("terminal")) && modes.contains(&json!("files")));
}

impl Browser {
    async fn until_any(&mut self) -> creamote_web::Event {
        loop {
            if !self.events.is_empty() {
                return self.events.remove(0);
            }
            let msg = tokio::time::timeout(Duration::from_secs(20), self.ws.next())
                .await
                .expect("événement attendu")
                .expect("WebSocket fermée")
                .unwrap();
            if let Message::Binary(b) = msg {
                let out = self.viewer.receive(&b).unwrap();
                self.apply(out).await;
            }
        }
    }
}
