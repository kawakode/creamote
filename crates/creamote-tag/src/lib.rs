//! Étiquette : configuration ajoutée à un fichier déjà construit (exécutable,
//! paquet d'installation) sans toucher à ce que couvre sa signature.
//!
//! Le serveur personnalise ainsi les fichiers de la release pour une
//! organisation (voir `docs/adr/0006-packages-generes.md`) ; le host lit
//! l'étiquette de son propre exécutable ou du paquet qui l'installe.
//!
//! Format, toujours à la fin du fichier :
//!
//! ```text
//! [contenu][longueur du contenu : u32 little-endian][MAGIC : 16 octets]
//! ```
//!
//! - **Exécutable Windows (PE)** non signé, binaire ELF, paquet macOS (xar) :
//!   l'étiquette est simplement ajoutée ; ces octets ne sont lus ni par le
//!   chargeur ni par l'installeur.
//! - **PE signé** (Authenticode) : la table des certificats est la dernière
//!   structure du fichier et n'entre pas dans le condensat signé.
//!   L'étiquette y est ajoutée (après la signature PKCS#7 du dernier
//!   certificat, dont la longueur est agrandie, alignée sur 8 octets) : la
//!   signature reste valide.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Marque de fin d'une étiquette (version 1 du format).
pub const MAGIC: &[u8; 16] = b"CREAMOTE-TAG/1\0\0";

/// Taille maximale du contenu d'une étiquette.
pub const MAX_PAYLOAD: usize = 64 * 1024;

const TRAILER: usize = 4 + MAGIC.len();

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("étiquette trop grande ({0} octets, {MAX_PAYLOAD} au plus)")]
    TooLarge(usize),
    #[error("le fichier porte déjà une étiquette")]
    AlreadyTagged,
    #[error("exécutable Windows invalide : {0}")]
    InvalidPe(&'static str),
}

/// Contenu de l'étiquette à la fin de `data`, s'il y en a une.
pub fn find(data: &[u8]) -> Option<&[u8]> {
    let n = data.len();
    if n < TRAILER || &data[n - MAGIC.len()..] != MAGIC {
        return None;
    }
    let len_at = n - TRAILER;
    let len = u32::from_le_bytes(data[len_at..len_at + 4].try_into().ok()?) as usize;
    if len > MAX_PAYLOAD || len > len_at {
        return None;
    }
    Some(&data[len_at - len..len_at])
}

/// Lit l'étiquette d'un fichier sans le charger entièrement.
pub fn read_file(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let mut f = std::fs::File::open(path)?;
    let size = f.metadata()?.len();
    let tail = size.min((MAX_PAYLOAD + TRAILER) as u64);
    f.seek(SeekFrom::Start(size - tail))?;
    let mut buf = Vec::with_capacity(tail as usize);
    f.read_to_end(&mut buf)?;
    Ok(find(&buf).map(<[u8]>::to_vec))
}

/// Ajoute l'étiquette `payload` à `data` (format détecté : PE signé ou
/// non, autre fichier).
pub fn embed(data: &mut Vec<u8>, payload: &[u8]) -> Result<(), Error> {
    if payload.len() > MAX_PAYLOAD {
        return Err(Error::TooLarge(payload.len()));
    }
    if find(data).is_some() {
        return Err(Error::AlreadyTagged);
    }
    if data.starts_with(b"MZ") {
        if let Some(cert) = pe_certificate_table(data)? {
            return embed_in_certificates(data, cert, payload);
        }
    }
    append(data, payload, 0);
    Ok(())
}

fn append(data: &mut Vec<u8>, payload: &[u8], padding: usize) {
    data.resize(data.len() + padding, 0);
    data.extend_from_slice(payload);
    data.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    data.extend_from_slice(MAGIC);
}

/// Table des certificats d'un PE : position dans le fichier de l'entrée du
/// répertoire de sécurité, début et taille de la table. `None` si le PE
/// n'est pas signé.
#[derive(Debug, Clone, Copy)]
struct CertTable {
    dir_entry: usize,
    offset: usize,
    size: usize,
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn put_u32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn pe_certificate_table(d: &[u8]) -> Result<Option<CertTable>, Error> {
    let pe = u32_at(d, 0x3c).ok_or(Error::InvalidPe("en-tête DOS tronqué"))? as usize;
    if d.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err(Error::InvalidPe("signature PE absente"));
    }
    let opt = pe + 4 + 20;
    let (count_at, dirs) = match u16_at(d, opt) {
        Some(0x10b) => (opt + 92, opt + 96),   // PE32
        Some(0x20b) => (opt + 108, opt + 112), // PE32+
        _ => return Err(Error::InvalidPe("en-tête optionnel inconnu")),
    };
    let count = u32_at(d, count_at).ok_or(Error::InvalidPe("en-tête tronqué"))?;
    if count < 5 {
        return Ok(None);
    }
    // Répertoire n° 4 : sécurité (la « RVA » est ici une position dans le
    // fichier).
    let dir_entry = dirs + 4 * 8;
    let offset = u32_at(d, dir_entry).ok_or(Error::InvalidPe("en-tête tronqué"))? as usize;
    let size = u32_at(d, dir_entry + 4).ok_or(Error::InvalidPe("en-tête tronqué"))? as usize;
    if offset == 0 || size == 0 {
        return Ok(None);
    }
    if offset.checked_add(size) != Some(d.len()) {
        return Err(Error::InvalidPe(
            "la table des certificats n'est pas à la fin du fichier",
        ));
    }
    Ok(Some(CertTable {
        dir_entry,
        offset,
        size,
    }))
}

fn embed_in_certificates(d: &mut Vec<u8>, t: CertTable, payload: &[u8]) -> Result<(), Error> {
    // Dernière entrée WIN_CERTIFICATE (entrées alignées sur 8 octets).
    let mut at = t.offset;
    let end = t.offset + t.size;
    let mut last = None;
    while at + 8 <= end {
        let len = u32_at(d, at).ok_or(Error::InvalidPe("certificat tronqué"))? as usize;
        if len < 8 || at + len > end {
            return Err(Error::InvalidPe("certificat invalide"));
        }
        last = Some(at);
        at += len.next_multiple_of(8);
    }
    let last = last.ok_or(Error::InvalidPe("table des certificats vide"))?;
    let added = payload.len() + TRAILER;
    let padding = (8 - (t.size + added) % 8) % 8;
    append(d, payload, padding);
    let new_size = t.size + padding + added;
    let too_big = Error::InvalidPe("table des certificats trop grande");
    put_u32(
        d,
        t.dir_entry + 4,
        u32::try_from(new_size).map_err(|_| too_big)?,
    );
    let last_len =
        u32::try_from(d.len() - last).map_err(|_| Error::InvalidPe("certificat trop grand"))?;
    put_u32(d, last, last_len);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PE32+ minimal : en-tête DOS, en-têtes PE, puis (si `cert`) une table
    /// des certificats d'une entrée de `cert` octets à la fin.
    fn pe(cert: Option<usize>) -> Vec<u8> {
        let mut d = vec![0u8; 0x200];
        d[0..2].copy_from_slice(b"MZ");
        put_u32(&mut d, 0x3c, 0x80);
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let opt = 0x80 + 24;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        put_u32(&mut d, opt + 108, 16);
        if let Some(n) = cert {
            let offset = d.len();
            let entry = 8 + n;
            let size = entry.next_multiple_of(8);
            put_u32(&mut d, opt + 112 + 32, offset as u32);
            put_u32(&mut d, opt + 112 + 36, size as u32);
            d.extend_from_slice(&(entry as u32).to_le_bytes());
            d.extend_from_slice(&0x0200u16.to_le_bytes()); // révision
            d.extend_from_slice(&0x0002u16.to_le_bytes()); // PKCS#7
            d.extend(std::iter::repeat_n(0xAB, n));
            d.resize(offset + size, 0);
        }
        d
    }

    #[test]
    fn untagged_file_has_no_tag() {
        assert_eq!(find(b"hello"), None);
        assert_eq!(find(&pe(Some(13))), None);
    }

    #[test]
    fn plain_file_round_trip() {
        let mut d = b"\x7fELF du code".to_vec();
        embed(&mut d, b"server = a:1\n").unwrap();
        assert!(d.starts_with(b"\x7fELF du code"));
        assert_eq!(find(&d), Some(&b"server = a:1\n"[..]));
        assert_eq!(embed(&mut d, b"x"), Err(Error::AlreadyTagged));
    }

    #[test]
    fn unsigned_pe_gets_an_overlay() {
        let base = pe(None);
        let mut d = base.clone();
        embed(&mut d, b"cfg").unwrap();
        assert_eq!(&d[..base.len()], &base[..]);
        assert_eq!(find(&d), Some(&b"cfg"[..]));
    }

    #[test]
    fn signed_pe_tag_stays_inside_the_certificate_table() {
        for cert_len in [13, 16, 100] {
            for payload in [&b"a"[..], b"server = x\nenroll_token = y\n"] {
                let base = pe(Some(cert_len));
                let t = pe_certificate_table(&base).unwrap().unwrap();
                let mut d = base.clone();
                embed(&mut d, payload).unwrap();
                assert_eq!(find(&d), Some(payload));
                // Le reste du fichier (ce que couvre la signature, hors champ
                // de taille du répertoire) est intact.
                assert_eq!(&d[..t.dir_entry + 4], &base[..t.dir_entry + 4]);
                assert_eq!(
                    &d[t.dir_entry + 8..t.offset],
                    &base[t.dir_entry + 8..t.offset]
                );
                let nt = pe_certificate_table(&d).unwrap().unwrap();
                assert_eq!(nt.offset, t.offset);
                assert_eq!(nt.offset + nt.size, d.len());
                assert_eq!(nt.size % 8, 0);
                // Le certificat couvre toute la table ; la signature PKCS#7
                // est inchangée.
                assert_eq!(u32_at(&d, t.offset).unwrap() as usize, nt.size);
                assert_eq!(
                    &d[t.offset + 4..t.offset + 8 + cert_len],
                    &base[t.offset + 4..t.offset + 8 + cert_len]
                );
            }
        }
    }

    #[test]
    fn rejects_oversized_payloads() {
        let mut d = Vec::new();
        assert_eq!(
            embed(&mut d, &vec![0; MAX_PAYLOAD + 1]),
            Err(Error::TooLarge(MAX_PAYLOAD + 1))
        );
    }

    #[test]
    fn reads_tag_from_file() {
        let dir = std::env::temp_dir().join(format!("creamote-tag-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f.pkg");
        let mut d = vec![7u8; 300_000];
        embed(&mut d, b"server = s\n").unwrap();
        std::fs::write(&path, &d).unwrap();
        assert_eq!(
            read_file(&path).unwrap().as_deref(),
            Some(&b"server = s\n"[..])
        );
        std::fs::write(&path, b"rien").unwrap();
        assert_eq!(read_file(&path).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
