//! Explorateur de fichiers (permission `file_explorer`) : le viewer parcourt,
//! lit et modifie les fichiers du host par requêtes (`FsRequest`) auxquelles
//! le host répond (`FsResponse`).
//!
//! Les opérations sont faites avec les droits du host. Chaque requête est
//! traitée hors du runtime (E/S bloquantes), au plus [`MAX_IN_FLIGHT`] à la
//! fois ; au-delà, le viewer attend. Les chemins doivent être absolus.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use creamote_proto::session::v1 as pb;
use pb::fs_request::Op;
use pb::session_message::Kind;
use prost::Message;
use tokio::sync::{Semaphore, mpsc};

/// Taille maximale des données d'une lecture ou d'une écriture.
pub const FS_CHUNK: usize = 60_000;
/// Requêtes traitées en parallèle, au plus.
pub const MAX_IN_FLIGHT: usize = 16;
/// Taille visée des entrées d'une réponse de liste (le reste suit dans
/// d'autres réponses, `partial`).
const LIST_BUDGET: usize = 48 * 1024;

pub(crate) struct Explorer {
    out: mpsc::Sender<Kind>,
    permits: Arc<Semaphore>,
}

impl Explorer {
    pub(crate) fn new(out: mpsc::Sender<Kind>) -> Self {
        Self {
            out,
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        }
    }

    /// Traite une requête du viewer ; la réponse part de façon asynchrone.
    pub(crate) async fn deliver(&self, req: pb::FsRequest) {
        let Ok(permit) = self.permits.clone().acquire_owned().await else {
            return;
        };
        let out = self.out.clone();
        tokio::spawn(async move {
            let id = req.request_id;
            let responses = tokio::task::spawn_blocking(move || handle(req))
                .await
                .unwrap_or_else(|_| vec![error(id, "opération interrompue")]);
            drop(permit);
            for r in responses {
                if out.send(Kind::FsResponse(r)).await.is_err() {
                    break;
                }
            }
        });
    }
}

fn error(request_id: u64, message: impl Into<String>) -> pb::FsResponse {
    pb::FsResponse {
        request_id,
        error: message.into(),
        ..Default::default()
    }
}

fn ok(request_id: u64) -> pb::FsResponse {
    pb::FsResponse {
        request_id,
        ..Default::default()
    }
}

/// Exécute une requête (bloquant) et retourne la ou les réponses.
pub fn handle(req: pb::FsRequest) -> Vec<pb::FsResponse> {
    let id = req.request_id;
    let result = match req.op {
        Some(Op::List(l)) if l.path.is_empty() => Ok(list_roots(id)),
        Some(Op::List(l)) => absolute(&l.path).and_then(|p| list(id, &p)),
        Some(Op::Mkdir(m)) => absolute(&m.path).and_then(|p| {
            fs::create_dir(&p).map_err(describe)?;
            Ok(vec![ok(id)])
        }),
        Some(Op::Rename(r)) => absolute(&r.from).and_then(|from| {
            let to = absolute(&r.to)?;
            if to.symlink_metadata().is_ok() {
                return Err("la destination existe déjà".into());
            }
            fs::rename(&from, &to).map_err(describe)?;
            Ok(vec![ok(id)])
        }),
        Some(Op::Remove(r)) => absolute(&r.path).and_then(|p| {
            remove(&p, r.recursive)?;
            Ok(vec![ok(id)])
        }),
        Some(Op::Read(r)) => absolute(&r.path).and_then(|p| read(id, &p, &r)),
        Some(Op::Write(w)) => absolute(&w.path).and_then(|p| {
            write(&p, &w)?;
            Ok(vec![ok(id)])
        }),
        None => Err("requête inconnue".into()),
    };
    result.unwrap_or_else(|e| vec![error(id, e)])
}

fn describe(e: std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        NotFound => "introuvable".into(),
        PermissionDenied => "accès refusé".into(),
        AlreadyExists => "existe déjà".into(),
        DirectoryNotEmpty => "dossier non vide".into(),
        _ => e.to_string(),
    }
}

fn absolute(path: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(path);
    if !p.is_absolute() {
        return Err("chemin absolu attendu".into());
    }
    Ok(p)
}

/// Chemin affiché : sans le préfixe `\\?\` que Windows ajoute aux chemins
/// canoniques.
fn display(p: &Path) -> String {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => rest.to_owned(),
        Some(rest) => format!(r"\{}", &rest[3..]),
        None => s.into_owned(),
    }
}

fn millis(t: std::io::Result<std::time::SystemTime>) -> i64 {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
fn hidden(_name: &str, meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0
}

#[cfg(not(windows))]
fn hidden(name: &str, _meta: &fs::Metadata) -> bool {
    name.starts_with('.')
}

fn root_entry(name: String, path: &Path) -> pb::FsEntry {
    pb::FsEntry {
        name,
        path: display(path),
        dir: true,
        ..Default::default()
    }
}

/// Racines : lecteurs sous Windows ; `/` et le dossier personnel ailleurs.
fn list_roots(id: u64) -> Vec<pb::FsResponse> {
    let mut entries = Vec::new();
    if cfg!(windows) {
        for letter in b'C'..=b'Z' {
            let root = PathBuf::from(format!("{}:\\", letter as char));
            if fs::metadata(&root).is_ok() {
                entries.push(root_entry(display(&root), &root));
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            entries.push(root_entry("Dossier personnel".into(), &home));
        }
    } else {
        entries.push(root_entry("/".into(), Path::new("/")));
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            entries.push(root_entry("Dossier personnel".into(), &home));
        }
    }
    vec![pb::FsResponse {
        request_id: id,
        separator: std::path::MAIN_SEPARATOR.to_string(),
        entries,
        ..Default::default()
    }]
}

fn list(id: u64, path: &Path) -> Result<Vec<pb::FsResponse>, String> {
    let dir = fs::canonicalize(path).map_err(describe)?;
    let mut entries: Vec<pb::FsEntry> = fs::read_dir(&dir)
        .map_err(describe)?
        .filter_map(|e| e.ok())
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let link = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
            // Lien : on décrit sa cible quand elle existe.
            let meta = fs::metadata(e.path()).or_else(|_| e.metadata());
            let (is_dir, size, modified, hide) = match &meta {
                Ok(m) => (
                    m.is_dir(),
                    if m.is_dir() { 0 } else { m.len() },
                    millis(m.modified()),
                    hidden(&name, m),
                ),
                Err(_) => (false, 0, 0, name.starts_with('.')),
            };
            pb::FsEntry {
                path: display(&dir.join(&name)),
                name,
                dir: is_dir,
                size,
                modified_unix_ms: modified,
                symlink: link,
                hidden: hide,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        b.dir
            .cmp(&a.dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let header = |entries: Vec<pb::FsEntry>| pb::FsResponse {
        request_id: id,
        path: display(&dir),
        parent: dir.parent().map(display).unwrap_or_default(),
        separator: std::path::MAIN_SEPARATOR.to_string(),
        entries,
        ..Default::default()
    };
    // Une réponse doit tenir dans un message chiffré : on découpe.
    let mut responses = Vec::new();
    let mut batch = Vec::new();
    let mut size = 0;
    for e in entries {
        let n = e.encoded_len() + 4;
        if size + n > LIST_BUDGET && !batch.is_empty() {
            let mut r = header(std::mem::take(&mut batch));
            r.partial = true;
            responses.push(r);
            size = 0;
        }
        size += n;
        batch.push(e);
    }
    responses.push(header(batch));
    Ok(responses)
}

fn remove(path: &Path, recursive: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(describe)?;
    let ft = meta.file_type();
    let r = if ft.is_symlink() {
        // Un lien vers un dossier est un dossier pour Windows.
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    } else if ft.is_dir() {
        if recursive {
            fs::remove_dir_all(path)
        } else {
            fs::remove_dir(path)
        }
    } else {
        fs::remove_file(path)
    };
    r.map_err(describe)
}

fn read(id: u64, path: &Path, req: &pb::FsRead) -> Result<Vec<pb::FsResponse>, String> {
    let mut f = fs::File::open(path).map_err(describe)?;
    let size = f.metadata().map_err(describe)?.len();
    if f.metadata().map(|m| m.is_dir()).unwrap_or(false) {
        return Err("c'est un dossier".into());
    }
    f.seek(SeekFrom::Start(req.offset)).map_err(describe)?;
    let want = (req.length as usize).clamp(1, FS_CHUNK);
    let mut data = vec![0u8; want];
    let mut n = 0;
    while n < want {
        match f.read(&mut data[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(describe(e)),
        }
    }
    data.truncate(n);
    Ok(vec![pb::FsResponse {
        request_id: id,
        eof: n < want || req.offset + n as u64 >= size,
        size,
        data,
        ..Default::default()
    }])
}

fn write(path: &Path, req: &pb::FsWrite) -> Result<(), String> {
    if req.data.len() > FS_CHUNK {
        return Err("morceau trop grand".into());
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if req.create {
        if req.overwrite {
            opts.create(true).truncate(true);
        } else {
            opts.create_new(true);
        }
    }
    let mut f = opts.open(path).map_err(describe)?;
    f.seek(SeekFrom::Start(req.offset)).map_err(describe)?;
    f.write_all(&req.data).map_err(describe)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(op: Op) -> pb::FsRequest {
        pb::FsRequest {
            request_id: 7,
            op: Some(op),
        }
    }

    fn one(op: Op) -> pb::FsResponse {
        let mut r = handle(req(op));
        assert_eq!(r.len(), 1);
        r.remove(0)
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("creamote-fs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(d).unwrap()
    }

    fn s(p: &Path) -> String {
        display(p)
    }

    #[test]
    fn create_list_read_rename_remove() {
        let d = tmp("cycle");
        let sub = d.join("Dossier");
        assert_eq!(one(Op::Mkdir(pb::FsMkdir { path: s(&sub) })).error, "");
        let file = d.join("b.txt");
        let w = |offset, data: &[u8], create| {
            one(Op::Write(pb::FsWrite {
                path: s(&file),
                offset,
                data: data.to_vec(),
                create,
                overwrite: false,
            }))
        };
        assert_eq!(w(0, b"bonjour ", true).error, "");
        assert_eq!(w(8, b"le monde", false).error, "");
        // Pas d'écrasement sans `overwrite`.
        assert_eq!(w(0, b"x", true).error, "existe déjà");

        let l = one(Op::List(pb::FsList { path: s(&d) }));
        assert_eq!(l.error, "");
        assert_eq!(l.path, s(&d));
        assert_eq!(l.parent, s(d.parent().unwrap()));
        let names: Vec<_> = l.entries.iter().map(|e| (e.name.as_str(), e.dir)).collect();
        assert_eq!(names, [("Dossier", true), ("b.txt", false)]);
        assert_eq!(l.entries[1].size, 16);
        assert_eq!(l.entries[1].path, s(&file));

        let r = one(Op::Read(pb::FsRead {
            path: s(&file),
            offset: 8,
            length: 100,
        }));
        assert_eq!(r.data, b"le monde");
        assert!(r.eof);
        assert_eq!(r.size, 16);

        let moved = sub.join("c.txt");
        let rn = one(Op::Rename(pb::FsRename {
            from: s(&file),
            to: s(&moved),
        }));
        assert_eq!(rn.error, "");
        assert!(moved.is_file());

        // Dossier non vide : suppression récursive explicite.
        let rm = one(Op::Remove(pb::FsRemove {
            path: s(&sub),
            recursive: false,
        }));
        assert_ne!(rm.error, "");
        let rm = one(Op::Remove(pb::FsRemove {
            path: s(&sub),
            recursive: true,
        }));
        assert_eq!(rm.error, "");
        assert!(!sub.exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn relative_paths_are_refused() {
        let r = one(Op::List(pb::FsList {
            path: "relatif".into(),
        }));
        assert_eq!(r.error, "chemin absolu attendu");
    }

    #[test]
    fn roots_are_listed() {
        let r = one(Op::List(pb::FsList::default()));
        assert!(!r.entries.is_empty());
        assert!(
            r.entries
                .iter()
                .all(|e| e.dir && Path::new(&e.path).is_absolute())
        );
    }

    #[test]
    fn large_directories_are_split() {
        let d = tmp("big");
        for i in 0..1500 {
            fs::write(d.join(format!("fichier-au-nom-assez-long-{i:05}.txt")), b"").unwrap();
        }
        let r = handle(req(Op::List(pb::FsList { path: s(&d) })));
        assert!(r.len() > 1);
        assert!(r[..r.len() - 1].iter().all(|x| x.partial));
        assert!(!r.last().unwrap().partial);
        assert!(r.iter().all(|x| x.encoded_len() < 60_000));
        assert_eq!(r.iter().map(|x| x.entries.len()).sum::<usize>(), 1500);
        fs::remove_dir_all(d).unwrap();
    }
}
