//! Terminal distant et explorateur de fichiers : session sans écran, viewer
//! brut (messages envoyés à la main, comme le fait la console web).

use std::sync::Arc;
use std::time::Duration;

use creamote_codec::Preference;
use creamote_crypto::DeviceIdentity;
use creamote_net::secure::{SecureChannel, SecureReceiver, SecureSender};
use creamote_proto::permissions::Permissions;
use creamote_proto::session::v1 as pb;
use creamote_session::host::{self, Media, Policy};
use creamote_session::{EndReason, Sharing, TerminalConfig, to_proto};
use pb::session_message::Kind;
use prost::Message;
use tokio::io::{ReadHalf, WriteHalf};

type Tx = SecureSender<WriteHalf<tokio::io::DuplexStream>>;
type Rx = SecureReceiver<ReadHalf<tokio::io::DuplexStream>>;

/// Host sans écran : l'énumération échoue si on la demande.
fn headless() -> Media {
    let mut m = Media::native(Preference::Software);
    m.displays = Arc::new(|| {
        Err(creamote_capture::CaptureError::Unsupported(
            "pas d'écran".into(),
        ))
    });
    m
}

async fn connect(
    allowed: Permissions,
    requested: Permissions,
    sharing: Sharing,
) -> (
    Tx,
    Rx,
    tokio::task::JoinHandle<creamote_session::Result<host::Summary>>,
) {
    let (a, b) = tokio::io::duplex(1 << 20);
    let v_id = DeviceIdentity::generate();
    let h_id = DeviceIdentity::generate();
    let (v, h) = tokio::join!(
        SecureChannel::initiate(a, &v_id),
        SecureChannel::respond(b, &h_id)
    );
    let (htx, hrx) = h.unwrap().split();
    let policy = Policy {
        allowed,
        consent: None,
        user_email: None,
    };
    let host = tokio::spawn(host::serve_with(htx, hrx, policy, headless(), sharing));
    let (mut tx, rx) = v.unwrap().split();
    send(
        &mut tx,
        Kind::Hello(pb::Hello {
            display_name: "Console".into(),
            requested: Some(to_proto(requested)),
        }),
    )
    .await;
    (tx, rx, host)
}

async fn send(tx: &mut Tx, kind: Kind) {
    let m = pb::SessionMessage { kind: Some(kind) };
    tx.send(&m.encode_to_vec()).await.unwrap();
}

async fn recv(rx: &mut Rx) -> Kind {
    let bytes = tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("message attendu")
        .unwrap()
        .expect("canal fermé");
    pb::SessionMessage::decode(bytes.as_slice())
        .unwrap()
        .kind
        .unwrap()
}

fn sharing() -> Sharing {
    Sharing {
        terminal: Some(TerminalConfig {
            shell: cfg!(not(windows)).then(|| vec!["/bin/sh".into()]),
        }),
        explorer: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn terminal_runs_shell_without_screen() {
    let all = Permissions::TERMINAL | Permissions::FILE_EXPLORER;
    let (mut tx, mut rx, host) = connect(all, Permissions::TERMINAL, sharing()).await;
    let Kind::HelloAck(ack) = recv(&mut rx).await else {
        panic!("HelloAck attendu");
    };
    // Seul le terminal est accordé, et aucun écran n'est annoncé.
    let granted = ack.granted.unwrap();
    assert!(granted.terminal && !granted.file_explorer && !granted.view_screen);
    assert!(ack.displays.is_empty());

    send(
        &mut tx,
        Kind::TerminalOpen(pb::TerminalOpen {
            terminal_id: 1,
            cols: 80,
            rows: 24,
        }),
    )
    .await;
    let Kind::TerminalOpened(o) = recv(&mut rx).await else {
        panic!("TerminalOpened attendu");
    };
    assert_eq!(o.terminal_id, 1);

    // ConPTY (Windows) demande la position du curseur au démarrage et
    // n'avance pas sans réponse : xterm.js la donne dans la console.
    let mut output = Vec::new();
    if cfg!(windows) {
        while !output.windows(4).any(|w| w == b"\x1b[6n") {
            match recv(&mut rx).await {
                Kind::TerminalData(d) => output.extend(d.data),
                other => panic!("message inattendu : {other:?}"),
            }
        }
        send(
            &mut tx,
            Kind::TerminalData(pb::TerminalData {
                terminal_id: 1,
                data: b"\x1b[1;1R".to_vec(),
            }),
        )
        .await;
    }

    let cmd: &[u8] = if cfg!(windows) {
        b"echo creamote-$((6*7))\r\nexit 3\r\n"
    } else {
        b"echo creamote-$((6*7)); exit 3\n"
    };
    send(
        &mut tx,
        Kind::TerminalData(pb::TerminalData {
            terminal_id: 1,
            data: cmd.to_vec(),
        }),
    )
    .await;
    let close = loop {
        match recv(&mut rx).await {
            Kind::TerminalData(d) => output.extend(d.data),
            Kind::TerminalClose(c) => break c,
            other => panic!("message inattendu : {other:?}"),
        }
    };
    let text = String::from_utf8_lossy(&output);
    // Sous Windows, ConPTY redessine l'écran : seul le code de sortie
    // (commande bien exécutée) est vérifié.
    if cfg!(not(windows)) {
        assert!(text.contains("creamote-42"), "sortie : {text:?}");
    }
    assert_eq!(close.exit_code, 3, "sortie : {text:?}");
    assert_eq!(close.terminal_id, 1);

    // Message d'une fonction non accordée : ignoré.
    send(
        &mut tx,
        Kind::FsRequest(pb::FsRequest {
            request_id: 1,
            op: Some(pb::fs_request::Op::List(pb::FsList::default())),
        }),
    )
    .await;
    send(&mut tx, Kind::End(pb::SessionEnd::default())).await;
    let summary = host.await.unwrap().unwrap();
    assert_eq!(summary.granted, Permissions::TERMINAL);
}

#[tokio::test]
async fn viewer_can_close_a_running_terminal() {
    let (mut tx, mut rx, host) =
        connect(Permissions::TERMINAL, Permissions::TERMINAL, sharing()).await;
    assert!(matches!(recv(&mut rx).await, Kind::HelloAck(_)));
    send(
        &mut tx,
        Kind::TerminalOpen(pb::TerminalOpen {
            terminal_id: 9,
            cols: 100,
            rows: 30,
        }),
    )
    .await;
    let m = recv(&mut rx).await;
    assert!(matches!(m, Kind::TerminalOpened(_)), "{m:?}");
    send(
        &mut tx,
        Kind::TerminalResize(pb::TerminalResize {
            terminal_id: 9,
            cols: 120,
            rows: 40,
        }),
    )
    .await;
    send(
        &mut tx,
        Kind::TerminalClose(pb::TerminalClose {
            terminal_id: 9,
            ..Default::default()
        }),
    )
    .await;
    loop {
        match recv(&mut rx).await {
            Kind::TerminalData(_) => {}
            Kind::TerminalClose(c) => {
                assert_eq!(c.terminal_id, 9);
                break;
            }
            other => panic!("message inattendu : {other:?}"),
        }
    }
    send(&mut tx, Kind::End(pb::SessionEnd::default())).await;
    host.await.unwrap().unwrap();
}

#[tokio::test]
async fn explorer_lists_and_reads_files() {
    let dir = std::env::temp_dir().join(format!("creamote-remote-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("note.txt"), b"contenu du host").unwrap();
    let dir = std::fs::canonicalize(&dir).unwrap();
    let dir_s = dir.to_string_lossy().trim_start_matches(r"\\?\").to_owned();

    let (mut tx, mut rx, host) = connect(
        Permissions::FILE_EXPLORER | Permissions::UNATTENDED,
        Permissions::FILE_EXPLORER,
        sharing(),
    )
    .await;
    assert!(matches!(recv(&mut rx).await, Kind::HelloAck(_)));
    send(
        &mut tx,
        Kind::FsRequest(pb::FsRequest {
            request_id: 5,
            op: Some(pb::fs_request::Op::List(pb::FsList {
                path: dir_s.clone(),
            })),
        }),
    )
    .await;
    let Kind::FsResponse(list) = recv(&mut rx).await else {
        panic!("FsResponse attendu");
    };
    assert_eq!(list.request_id, 5);
    assert_eq!(list.error, "");
    assert_eq!(list.entries.len(), 1);
    let file = list.entries[0].path.clone();
    send(
        &mut tx,
        Kind::FsRequest(pb::FsRequest {
            request_id: 6,
            op: Some(pb::fs_request::Op::Read(pb::FsRead {
                path: file,
                offset: 0,
                length: 60_000,
            })),
        }),
    )
    .await;
    let Kind::FsResponse(read) = recv(&mut rx).await else {
        panic!("FsResponse attendu");
    };
    assert_eq!(read.request_id, 6);
    assert_eq!(read.data, b"contenu du host");
    assert!(read.eof);
    send(&mut tx, Kind::End(pb::SessionEnd::default())).await;
    host.await.unwrap().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn function_not_offered_by_host_is_refused() {
    let (_tx, mut rx, host) = connect(
        Permissions::ALL,
        Permissions::TERMINAL,
        Sharing {
            explorer: true,
            ..Default::default()
        },
    )
    .await;
    let Kind::End(end) = recv(&mut rx).await else {
        panic!("SessionEnd attendu");
    };
    assert_eq!(end.reason(), EndReason::Forbidden);
    assert!(host.await.unwrap().is_err());
}
