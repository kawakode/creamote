//! Terminal distant (permission `terminal`) : pseudo-terminal natif du host
//! (PTY sous Unix, ConPTY sous Windows) relié au viewer.
//!
//! Un acteur par session possède les terminaux ouverts. Chaque terminal a un
//! fil de lecture (sortie du shell → `TerminalData`), un fil d'écriture
//! (saisie du viewer → PTY) et un fil qui attend la fin du shell. Le
//! `TerminalClose` n'est envoyé qu'une fois la sortie entièrement lue et le
//! code de sortie connu : le viewer ne perd pas les dernières lignes.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::mpsc as std_mpsc;

use creamote_proto::session::v1 as pb;
use pb::session_message::Kind;
use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

/// Terminaux ouverts en même temps dans une session, au plus.
pub const MAX_TERMINALS: usize = 8;
/// Taille des lectures de la sortie du shell.
const READ_CHUNK: usize = 16 * 1024;

/// Shell lancé dans les terminaux.
#[derive(Debug, Clone, Default)]
pub struct TerminalConfig {
    /// Programme et arguments ; `None` : shell par défaut de l'utilisateur
    /// (shell de connexion sous Unix, PowerShell sous Windows).
    pub shell: Option<Vec<String>>,
}

/// Événement interne à l'acteur.
enum Event {
    Viewer(Kind),
    /// Fin du shell, avec son code de sortie.
    Exited(u32, i32),
    /// Sortie du shell entièrement lue.
    ReaderDone(u32),
}

/// Poignée de l'acteur : les messages du viewer lui sont confiés.
pub(crate) struct Terminals {
    tx: mpsc::UnboundedSender<Event>,
    task: tokio::task::JoinHandle<()>,
}

impl Terminals {
    pub(crate) fn start(config: TerminalConfig, out: mpsc::Sender<Kind>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run(config, out, tx.clone(), rx));
        Self { tx, task }
    }

    /// Message du viewer (`TerminalOpen`, `TerminalData`, `TerminalResize`,
    /// `TerminalClose`).
    pub(crate) fn deliver(&self, kind: Kind) {
        let _ = self.tx.send(Event::Viewer(kind));
    }
}

impl Drop for Terminals {
    fn drop(&mut self) {
        // L'acteur tue les shells encore ouverts en se terminant.
        self.task.abort();
    }
}

struct Term {
    /// `None` une fois le shell terminé (ferme la console sous Windows, ce
    /// qui termine la lecture).
    master: Option<Box<dyn MasterPty + Send>>,
    input: Option<std_mpsc::Sender<Vec<u8>>>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    exit_code: Option<i32>,
    reader_done: bool,
}

impl Drop for Term {
    fn drop(&mut self) {
        if self.exit_code.is_none() {
            let _ = self.killer.kill();
        }
    }
}

async fn run(
    config: TerminalConfig,
    out: mpsc::Sender<Kind>,
    events: mpsc::UnboundedSender<Event>,
    mut rx: mpsc::UnboundedReceiver<Event>,
) {
    let mut terms: HashMap<u32, Term> = HashMap::new();
    while let Some(ev) = rx.recv().await {
        match ev {
            Event::Viewer(Kind::TerminalOpen(req)) => {
                let id = req.terminal_id;
                if terms.contains_key(&id) {
                    continue;
                }
                if terms.len() >= MAX_TERMINALS {
                    let _ = out.send(close(id, -1, "trop de terminaux ouverts")).await;
                    continue;
                }
                let cfg = config.clone();
                let ev = events.clone();
                let o = out.clone();
                let opened = tokio::task::spawn_blocking(move || open(id, &req, &cfg, ev, o))
                    .await
                    .unwrap_or_else(|_| Err("ouverture interrompue".into()));
                match opened {
                    Ok((term, shell, go)) => {
                        terms.insert(id, term);
                        tracing::info!(id, %shell, "terminal ouvert");
                        let msg = Kind::TerminalOpened(pb::TerminalOpened {
                            terminal_id: id,
                            shell,
                        });
                        let _ = out.send(msg).await;
                        // La sortie ne part qu'après `TerminalOpened`.
                        let _ = go.send(());
                    }
                    Err(e) => {
                        tracing::warn!("ouverture du terminal impossible : {e}");
                        let _ = out.send(close(id, -1, &e)).await;
                    }
                }
            }
            Event::Viewer(Kind::TerminalData(d)) => {
                if let Some(input) = terms.get(&d.terminal_id).and_then(|t| t.input.as_ref()) {
                    let _ = input.send(d.data);
                }
            }
            Event::Viewer(Kind::TerminalResize(r)) => {
                if let Some(master) = terms.get(&r.terminal_id).and_then(|t| t.master.as_ref())
                    && let Err(e) = master.resize(size(r.cols, r.rows))
                {
                    tracing::debug!("redimensionnement du terminal : {e}");
                }
            }
            Event::Viewer(Kind::TerminalClose(c)) => {
                if let Some(t) = terms.get_mut(&c.terminal_id) {
                    let _ = t.killer.kill();
                }
            }
            Event::Viewer(_) => {}
            Event::Exited(id, code) => {
                if let Some(t) = terms.get_mut(&id) {
                    t.exit_code = Some(code);
                    t.input = None;
                    // Sous Windows, fermer la console (ClosePseudoConsole)
                    // termine la lecture, mais peut bloquer le temps que la
                    // sortie soit vidée : hors de l'exécuteur.
                    if let Some(master) = t.master.take() {
                        tokio::task::spawn_blocking(move || drop(master));
                    }
                }
                finish(&mut terms, id, &out).await;
            }
            Event::ReaderDone(id) => {
                if let Some(t) = terms.get_mut(&id) {
                    t.reader_done = true;
                }
                finish(&mut terms, id, &out).await;
            }
        }
    }
}

/// Signale la fermeture quand le shell est terminé et sa sortie lue.
async fn finish(terms: &mut HashMap<u32, Term>, id: u32, out: &mpsc::Sender<Kind>) {
    let Some(code) = terms
        .get(&id)
        .filter(|t| t.reader_done)
        .and_then(|t| t.exit_code)
    else {
        return;
    };
    terms.remove(&id);
    tracing::info!(id, code, "terminal fermé");
    let _ = out.send(close(id, code, "")).await;
}

fn close(id: u32, exit_code: i32, error: &str) -> Kind {
    Kind::TerminalClose(pb::TerminalClose {
        terminal_id: id,
        exit_code,
        error: error.into(),
    })
}

fn size(cols: u32, rows: u32) -> PtySize {
    PtySize {
        rows: rows.clamp(2, 1000) as u16,
        cols: cols.clamp(2, 1000) as u16,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// Commande du shell et nom affiché.
fn command(config: &TerminalConfig) -> (CommandBuilder, String) {
    if let Some(argv) = config.shell.as_ref().filter(|a| !a.is_empty()) {
        let mut cmd = CommandBuilder::new(&argv[0]);
        cmd.args(&argv[1..]);
        return (cmd, argv[0].clone());
    }
    default_shell()
}

#[cfg(windows)]
fn default_shell() -> (CommandBuilder, String) {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let ps = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    if std::path::Path::new(&ps).is_file() {
        let mut cmd = CommandBuilder::new(&ps);
        cmd.arg("-NoLogo");
        return (cmd, "powershell.exe".into());
    }
    let cmd = CommandBuilder::new_default_prog();
    (cmd, "cmd.exe".into())
}

#[cfg(not(windows))]
fn default_shell() -> (CommandBuilder, String) {
    // Shell de connexion de l'utilisateur (base des comptes, puis $SHELL).
    let shell = std::env::var("SHELL")
        .ok()
        .filter(|s| std::path::Path::new(s).is_file())
        .unwrap_or_else(|| "/bin/sh".into());
    (CommandBuilder::new_default_prog(), shell)
}

fn home() -> Option<std::path::PathBuf> {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
}

/// Ouvre le PTY, lance le shell et les fils de lecture, d'écriture et
/// d'attente. Bloquant.
fn open(
    id: u32,
    req: &pb::TerminalOpen,
    config: &TerminalConfig,
    events: mpsc::UnboundedSender<Event>,
    out: mpsc::Sender<Kind>,
) -> Result<(Term, String, std_mpsc::Sender<()>), String> {
    let pair = native_pty_system()
        .openpty(size(req.cols, req.rows))
        .map_err(|e| e.to_string())?;
    let (mut cmd, shell) = command(config);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    if let Some(home) = home() {
        cmd.cwd(home);
    }
    let mut child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    // Le shell garde sa propre copie de l'esclave.
    drop(pair.slave);
    let killer = child.clone_killer();
    let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let mut writer = pair.master.take_writer().map_err(|e| e.to_string())?;

    let ev = events.clone();
    let (go_tx, go_rx) = std_mpsc::channel::<()>();
    std::thread::Builder::new()
        .name(format!("creamote-pty-read-{id}"))
        .spawn(move || {
            let _ = go_rx.recv();
            let mut buf = vec![0u8; READ_CHUNK];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let msg = Kind::TerminalData(pb::TerminalData {
                            terminal_id: id,
                            data: buf[..n].to_vec(),
                        });
                        if out.blocking_send(msg).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ev.send(Event::ReaderDone(id));
        })
        .map_err(|e| e.to_string())?;

    let (input_tx, input_rx) = std_mpsc::channel::<Vec<u8>>();
    std::thread::Builder::new()
        .name(format!("creamote-pty-write-{id}"))
        .spawn(move || {
            while let Ok(data) = input_rx.recv() {
                if writer
                    .write_all(&data)
                    .and_then(|()| writer.flush())
                    .is_err()
                {
                    break;
                }
            }
        })
        .map_err(|e| e.to_string())?;

    std::thread::Builder::new()
        .name(format!("creamote-pty-wait-{id}"))
        .spawn(move || {
            let code = child
                .wait()
                .map(|s| i32::try_from(s.exit_code()).unwrap_or(-1))
                .unwrap_or(-1);
            let _ = events.send(Event::Exited(id, code));
        })
        .map_err(|e| e.to_string())?;

    Ok((
        Term {
            master: Some(pair.master),
            input: Some(input_tx),
            killer,
            exit_code: None,
            reader_done: false,
        },
        shell,
        go_tx,
    ))
}
