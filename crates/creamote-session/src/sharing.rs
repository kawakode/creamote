//! Presse-papier partagé et transfert de fichiers (M3), terminal distant et
//! explorateur de fichiers dans une session.
//!
//! Désactivés par défaut ([`Sharing::default`]). Chaque côté choisit ce qu'il
//! offre ; le host n'accorde la permission que s'il sait l'honorer, et les
//! messages d'une fonction non accordée sont ignorés.

use std::path::PathBuf;

use creamote_proto::permissions::Permissions;
use creamote_proto::session::v1::SessionMessage;
use creamote_proto::session::v1::session_message::Kind;
use creamote_transfer::clipboard::{ClipboardBackend, ClipboardSync, POLL_INTERVAL};
use creamote_transfer::files::{AcceptPolicy, FileTransfers, FilesHandle, TransferEvent};
use creamote_transfer::{Route, route};
use tokio::sync::mpsc;

use crate::explorer::Explorer;
#[cfg(not(target_os = "android"))]
pub use crate::terminal::TerminalConfig;
#[cfg(not(target_os = "android"))]
use crate::terminal::Terminals;

/// Shell des terminaux distants (indisponible sous Android).
#[cfg(target_os = "android")]
#[derive(Debug, Clone, Default)]
pub struct TerminalConfig;

/// Fonctions de partage offertes par ce côté de la session.
#[derive(Default)]
pub struct Sharing {
    /// Presse-papier à synchroniser (`NativeClipboard` en général).
    pub clipboard: Option<Box<dyn ClipboardBackend>>,
    pub files: Option<FilesConfig>,
    /// Host : terminal distant offert au viewer.
    pub terminal: Option<TerminalConfig>,
    /// Host : explorateur de fichiers offert au viewer.
    pub explorer: bool,
}

/// Réception et envoi de fichiers.
pub struct FilesConfig {
    /// Dossier où sont écrits les fichiers reçus.
    pub dest: PathBuf,
    pub policy: AcceptPolicy,
    /// Avancement des transferts (sinon simplement journalisé).
    pub events: Option<mpsc::UnboundedSender<TransferEvent>>,
}

impl Sharing {
    /// Permissions que ce côté sait honorer.
    pub fn permissions(&self) -> Permissions {
        let mut p = Permissions::NONE;
        if self.clipboard.is_some() {
            p = p | Permissions::CLIPBOARD;
        }
        if self.files.is_some() {
            p = p | Permissions::FILE_TRANSFER;
        }
        if self.terminal.is_some() && cfg!(not(target_os = "android")) {
            p = p | Permissions::TERMINAL;
        }
        if self.explorer {
            p = p | Permissions::FILE_EXPLORER;
        }
        p
    }
}

/// Partage en cours dans une session acceptée.
pub(crate) struct Active {
    clipboard: Option<ClipboardSync>,
    files: Option<FilesHandle>,
    #[cfg(not(target_os = "android"))]
    terminals: Option<Terminals>,
    explorer: Option<Explorer>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Active {
    /// Démarre les fonctions accordées ; `out` reçoit les messages à envoyer
    /// au pair.
    pub(crate) fn start(sharing: Sharing, granted: Permissions, out: mpsc::Sender<Kind>) -> Self {
        let mut tasks = Vec::new();
        let clipboard = match sharing.clipboard {
            Some(backend) if granted.contains(Permissions::CLIPBOARD) => {
                let sync = ClipboardSync::new(backend);
                let mut copies = sync.watch(POLL_INTERVAL);
                let out = out.clone();
                tasks.push(tokio::spawn(async move {
                    while let Some(msgs) = copies.recv().await {
                        if forward(&out, msgs).await.is_err() {
                            break;
                        }
                    }
                }));
                Some(sync)
            }
            _ => None,
        };
        let files = match sharing.files {
            Some(cfg) if granted.contains(Permissions::FILE_TRANSFER) => {
                let (msg_tx, mut msg_rx) = mpsc::channel::<SessionMessage>(16);
                let (handle, mut events) = FileTransfers::spawn(msg_tx, cfg.dest, cfg.policy);
                let out = out.clone();
                tasks.push(tokio::spawn(async move {
                    while let Some(m) = msg_rx.recv().await {
                        if forward(&out, vec![m]).await.is_err() {
                            break;
                        }
                    }
                }));
                let sink = cfg.events;
                tasks.push(tokio::spawn(async move {
                    while let Some(ev) = events.recv().await {
                        tracing::info!(?ev, "transfert de fichier");
                        if let Some(s) = &sink {
                            let _ = s.send(ev);
                        }
                    }
                }));
                Some(handle)
            }
            _ => None,
        };
        #[cfg(not(target_os = "android"))]
        let terminals = sharing
            .terminal
            .filter(|_| granted.contains(Permissions::TERMINAL))
            .map(|cfg| Terminals::start(cfg, out.clone()));
        let explorer = (sharing.explorer && granted.contains(Permissions::FILE_EXPLORER))
            .then(|| Explorer::new(out.clone()));
        Self {
            clipboard,
            files,
            #[cfg(not(target_os = "android"))]
            terminals,
            explorer,
            tasks,
        }
    }

    /// Pilotage des transferts, si accordés.
    pub(crate) fn files(&self) -> Option<FilesHandle> {
        self.files.clone()
    }

    /// Traite un message reçu s'il relève du partage ; sinon le rend.
    pub(crate) async fn handle(&mut self, kind: Kind) -> Option<Kind> {
        match route(SessionMessage { kind: Some(kind) }) {
            Route::Clipboard(chunk) => {
                if let Some(sync) = &mut self.clipboard {
                    if let Err(e) = sync.receive(chunk).await {
                        tracing::debug!("presse-papier reçu ignoré : {e}");
                    }
                }
                None
            }
            Route::File(m) => {
                if let Some(f) = &self.files {
                    let _ = f.deliver(m);
                }
                None
            }
            Route::Other(m) => match m.kind {
                Some(
                    k @ (Kind::TerminalOpen(_)
                    | Kind::TerminalData(_)
                    | Kind::TerminalResize(_)
                    | Kind::TerminalClose(_)),
                ) => {
                    #[cfg(not(target_os = "android"))]
                    if let Some(t) = &self.terminals {
                        t.deliver(k);
                    }
                    #[cfg(target_os = "android")]
                    let _ = k;
                    None
                }
                Some(Kind::FsRequest(req)) => {
                    if let Some(e) = &self.explorer {
                        e.deliver(req).await;
                    }
                    None
                }
                other => other,
            },
        }
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn forward(out: &mpsc::Sender<Kind>, msgs: Vec<SessionMessage>) -> Result<(), ()> {
    for m in msgs {
        if let Some(k) = m.kind {
            out.send(k).await.map_err(|_| ())?;
        }
    }
    Ok(())
}
