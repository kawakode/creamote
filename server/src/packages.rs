//! Fichiers de la release personnalisés par le serveur : installeurs du host
//! préconfigurés pour un parc (voir `docs/adr/0006-packages-generes.md`).
//!
//! Le serveur ne compile ni ne signe rien. Il lit les fichiers de la release
//! dans son dossier de packages et y ajoute la configuration :
//! - `.pkg` macOS : étiquette `creamote-tag` à la fin de l'archive, lue par
//!   le script `postinstall` (`creamote-host configure --from-package`) ;
//! - `.msi` Windows : propriétés `SERVER`, `SERVER_PIN` et `ENROLL_TOKEN`
//!   (lues par le MSI depuis M6e). Un MSI signé perd sa signature ;
//! - Linux : script d'installation généré, qui télécharge le `.deb` ou le
//!   `.rpm` (servis tels quels) puis configure le host.

use std::io::Cursor;
use std::path::{Path, PathBuf};

/// Sorte de fichier de base reconnue dans le dossier des packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// MSI du host (Windows x64).
    Msi,
    /// Paquet du host pour macOS (universel).
    Pkg,
    /// Paquet Debian/Ubuntu du host (servi tel quel au script Linux).
    Deb,
    /// Paquet RPM du host (servi tel quel au script Linux).
    Rpm,
    /// Quick Support Windows (x64) : `creamote-qs-<v>-windows-x64.exe`.
    QsWindows,
    /// Quick Support Linux (x86_64) : `creamote-qs-<v>-linux-x86_64`.
    QsLinux,
    /// Quick Support macOS : `creamote-qs-<v>-macos.zip` (bundle
    /// `Creamote Support.app`, renommé pour chaque organisation).
    QsMac,
}

impl Kind {
    /// Installeur du host (package de déploiement).
    pub fn is_host(self) -> bool {
        matches!(self, Kind::Msi | Kind::Pkg | Kind::Deb | Kind::Rpm)
    }

    /// Exécutable Quick Support.
    pub fn is_quick_support(self) -> bool {
        matches!(self, Kind::QsWindows | Kind::QsLinux | Kind::QsMac)
    }

    fn of(name: &str) -> Option<Self> {
        if name.starts_with("creamote-qs-") {
            return if name.ends_with("-windows-x64.exe") {
                Some(Kind::QsWindows)
            } else if name.ends_with("-linux-x86_64") {
                Some(Kind::QsLinux)
            } else if name.ends_with("-macos.zip") {
                Some(Kind::QsMac)
            } else {
                None
            };
        }
        if !name.starts_with("creamote-host") {
            return None;
        }
        let (_, ext) = name.rsplit_once('.')?;
        match ext {
            "msi" => Some(Kind::Msi),
            "pkg" => Some(Kind::Pkg),
            "deb" if name.contains("amd64") => Some(Kind::Deb),
            "rpm" if name.contains("x86_64") => Some(Kind::Rpm),
            _ => None,
        }
    }
}

/// Le fichier de la release `name` est un fichier de base personnalisable.
pub fn is_base_file(name: &str) -> bool {
    Kind::of(name).is_some() && version_in(name).is_some()
}

/// Dépôt des releases officielles.
pub const RELEASES: &str = "https://github.com/kawakode/creamote/releases";

/// Télécharge dans `dir` les fichiers de base de la release `version`
/// (`X.Y.Z`, ou `latest`) publiée sous `releases`, vérifiés avec son
/// `SHA256SUMS`. Rend les noms des fichiers écrits.
pub async fn fetch(releases: &str, version: &str, dir: &Path) -> anyhow::Result<Vec<String>> {
    use anyhow::Context;
    use sha2::{Digest, Sha256};
    let base = match version {
        "latest" => format!("{}/latest/download", releases.trim_end_matches('/')),
        v => format!(
            "{}/download/v{}",
            releases.trim_end_matches('/'),
            v.trim_start_matches('v')
        ),
    };
    let http = reqwest::Client::builder()
        .user_agent(concat!("creamote-server/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let get = |url: String| {
        let http = http.clone();
        async move {
            let resp = http.get(&url).send().await?.error_for_status()?;
            anyhow::Ok(resp.bytes().await?)
        }
    };
    let sums = get(format!("{base}/SHA256SUMS"))
        .await
        .with_context(|| format!("{base}/SHA256SUMS"))?;
    let sums = String::from_utf8(sums.to_vec()).context("SHA256SUMS")?;
    std::fs::create_dir_all(dir).with_context(|| dir.display().to_string())?;
    let mut written = Vec::new();
    for line in sums.lines() {
        let Some((hash, name)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let name = name.trim().trim_start_matches('*');
        if !is_base_file(name) || name.contains(['/', '\\']) {
            continue;
        }
        let data = get(format!("{base}/{name}"))
            .await
            .with_context(|| name.to_owned())?;
        let actual = hex_lower(&Sha256::digest(&data));
        anyhow::ensure!(
            actual.eq_ignore_ascii_case(hash.trim()),
            "{name} : empreinte SHA-256 inattendue"
        );
        let tmp = dir.join(format!(".{name}.part"));
        std::fs::write(&tmp, &data)?;
        std::fs::rename(&tmp, dir.join(name))?;
        written.push(name.to_owned());
    }
    anyhow::ensure!(
        !written.is_empty(),
        "aucun installeur du host dans cette release"
    );
    Ok(written)
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fichier de base disponible.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BaseFile {
    pub kind: Kind,
    pub name: String,
    pub version: String,
    #[serde(skip)]
    pub path: PathBuf,
}

/// Nom du script d'installation Linux généré.
pub const LINUX_SCRIPT: &str = "creamote-host-install.sh";

/// Configuration embarquée dans un package de déploiement.
#[derive(Debug, Clone)]
pub struct Deployment {
    pub server: String,
    pub server_pin: String,
    pub enroll_token: String,
    /// « Organisation / parc », en commentaire.
    pub label: String,
}

impl Deployment {
    /// Texte au format `host.conf`.
    pub fn host_conf(&self) -> String {
        format!(
            "# Creamote : {}\nserver = {}\nserver_pin = {}\nenroll_token = {}\n",
            one_line(&self.label),
            one_line(&self.server),
            one_line(&self.server_pin),
            one_line(&self.enroll_token),
        )
    }
}

fn one_line(s: &str) -> String {
    s.replace(['\r', '\n'], " ")
}

/// Version `X.Y.Z` lue dans un nom de fichier de la release.
fn version_in(name: &str) -> Option<(u64, u64, u64)> {
    let start = name.find(|c: char| c.is_ascii_digit())?;
    let mut parts = name[start..].splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch: String = parts
        .next()?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some((major, minor, patch.parse().ok()?))
}

/// Dernière version de chaque sorte de fichier présente dans `dir`.
pub fn list(dir: &Path) -> std::io::Result<Vec<BaseFile>> {
    let mut best: Vec<(BaseFile, (u64, u64, u64))> = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let (Some(kind), Some(v)) = (Kind::of(&name), version_in(&name)) else {
            continue;
        };
        if !entry.file_type()?.is_file() {
            continue;
        }
        let file = BaseFile {
            kind,
            version: format!("{}.{}.{}", v.0, v.1, v.2),
            path: entry.path(),
            name,
        };
        match best.iter_mut().find(|(f, _)| f.kind == kind) {
            Some(slot) if slot.1 >= v => {}
            Some(slot) => *slot = (file, v),
            None => best.push((file, v)),
        }
    }
    best.sort_by_key(|(f, _)| f.kind as u8);
    Ok(best.into_iter().map(|(f, _)| f).collect())
}

/// Fichier personnalisé, prêt à servir.
pub struct Generated {
    pub bytes: Vec<u8>,
    /// Le fichier de base était signé et ne l'est plus.
    pub signature_removed: bool,
}

/// Personnalise `file` pour `deployment`. Les `.deb` et `.rpm` sont rendus
/// tels quels (le script Linux les configure après installation).
pub fn generate(file: &BaseFile, deployment: &Deployment) -> anyhow::Result<Generated> {
    let data = std::fs::read(&file.path)?;
    match file.kind {
        Kind::Pkg => {
            let mut data = data;
            creamote_tag::embed(&mut data, deployment.host_conf().as_bytes())?;
            Ok(Generated {
                bytes: data,
                signature_removed: false,
            })
        }
        Kind::Msi => msi_with_properties(
            data,
            &[
                ("SERVER", &deployment.server),
                ("SERVER_PIN", &deployment.server_pin),
                ("ENROLL_TOKEN", &deployment.enroll_token),
            ],
        ),
        Kind::Deb | Kind::Rpm => Ok(Generated {
            bytes: data,
            signature_removed: false,
        }),
        Kind::QsWindows | Kind::QsLinux | Kind::QsMac => {
            anyhow::bail!("un Quick Support se génère avec support_binary")
        }
    }
}

/// Configuration embarquée dans un Quick Support.
#[derive(Debug, Clone)]
pub struct Support {
    pub server: String,
    pub server_pin: String,
    pub code: String,
    /// Nom de l'organisation, affiché par le Quick Support.
    pub org: String,
    /// Hôte (et port) de l'URL publique HTTPS de la console : le Quick
    /// Support macOS y lit sa configuration.
    pub public_host: Option<String>,
}

/// Nom du bundle macOS dans la release.
pub const MAC_APP: &str = "Creamote Support.app";

/// Hôte (et port) d'une URL publique `https://…`, si elle peut servir au
/// Quick Support macOS.
pub fn https_host(public_url: &str) -> Option<String> {
    let rest = public_url.trim().strip_prefix("https://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    let ok = !host.is_empty()
        && !host.contains('@')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    ok.then(|| host.to_ascii_lowercase())
}

/// Nom du bundle macOS pour un package : `Creamote Support [<hôte>~<code>].app`
/// (`:` du port remplacé par `_`, absent des noms d'hôtes). Le bundle ne peut
/// rien contenir d'autre sans casser sa signature ; voir
/// `host/src/main.rs` (`QuickSupport::from_bundle_name`).
pub fn mac_app_name(public_host: &str, code: &str) -> String {
    format!(
        "Creamote Support [{}~{code}].app",
        public_host.replace(':', "_")
    )
}

impl Support {
    pub fn host_conf(&self) -> String {
        format!(
            "# Creamote Quick Support\nserver = {}\nserver_pin = {}\nsupport_code = {}\norg = {}\n",
            one_line(&self.server),
            one_line(&self.server_pin),
            one_line(&self.code),
            one_line(&self.org),
        )
    }
}

/// Exécutable Quick Support étiqueté pour `support` (un `.exe` signé le
/// reste : l'étiquette va dans sa table des certificats).
pub fn support_binary(file: &BaseFile, support: &Support) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        file.kind.is_quick_support(),
        "{} n'est pas un Quick Support",
        file.name
    );
    if file.kind == Kind::QsMac {
        let host = support
            .public_host
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("Quick Support macOS : URL publique https requise"))?;
        return rename_app_in_zip(
            &std::fs::read(&file.path)?,
            &mac_app_name(host, &support.code),
        );
    }
    let mut data = std::fs::read(&file.path)?;
    creamote_tag::embed(&mut data, support.host_conf().as_bytes())?;
    Ok(data)
}

/// Fixe des propriétés par défaut d'un MSI (table `Property`).
pub fn msi_with_properties(data: Vec<u8>, props: &[(&str, &str)]) -> anyhow::Result<Generated> {
    use msi::{Delete, Expr, Insert, Value};
    let mut package = msi::Package::open(Cursor::new(data))?;
    let signed = package.has_digital_signature();
    if signed {
        package.remove_digital_signature()?;
    }
    for (name, value) in props {
        package.delete_rows(
            Delete::from("Property").with(Expr::col("Property").eq(Expr::string(*name))),
        )?;
        package.insert_rows(
            Insert::into("Property").row(vec![Value::from(*name), Value::from(one_line(value))]),
        )?;
    }
    package.flush()?;
    Ok(Generated {
        bytes: package.into_inner()?.into_inner(),
        signature_removed: signed,
    })
}

/// Copie l'archive `zip` en renommant le bundle `Creamote Support.app`
/// (fichiers copiés sans recompression).
pub fn rename_app_in_zip(zip: &[u8], app: &str) -> anyhow::Result<Vec<u8>> {
    let mut input = zip::ZipArchive::new(Cursor::new(zip))?;
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut found = false;
    for i in 0..input.len() {
        let entry = input.by_index_raw(i)?;
        let name = entry.name().to_owned();
        let renamed = name.replacen(MAC_APP, app, 1);
        found |= renamed != name;
        out.raw_copy_file_rename(entry, renamed)?;
    }
    anyhow::ensure!(found, "archive sans {MAC_APP}");
    Ok(out.finish()?.into_inner())
}

/// Script shell qui installe le host depuis `base_url` (lien public du
/// package) et l'enrôle.
pub fn linux_script(
    base_url: &str,
    deb: Option<&str>,
    rpm: Option<&str>,
    d: &Deployment,
) -> String {
    let q = |s: &str| format!("'{}'", one_line(s).replace('\'', r"'\''"));
    format!(
        r#"#!/bin/sh
# Installe le host Creamote et l'enrôle dans : {label}
# Généré par le serveur Creamote. À lancer en administrateur :
#   sudo sh {script}
set -eu
BASE={base}
DEB={deb}
RPM={rpm}

[ "$(id -u)" = 0 ] || {{ echo "Lancez ce script en administrateur : sudo sh $0" >&2; exit 1; }}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() {{
    if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$tmp/$1" "$BASE/$1"
    elif command -v wget >/dev/null 2>&1; then wget -q -O "$tmp/$1" "$BASE/$1"
    else echo "curl ou wget requis" >&2; exit 1
    fi
}}
if [ -n "$DEB" ] && command -v apt-get >/dev/null 2>&1; then
    fetch "$DEB"; apt-get install -y "$tmp/$DEB"
elif [ -n "$RPM" ] && command -v dnf >/dev/null 2>&1; then
    fetch "$RPM"; dnf install -y "$tmp/$RPM"
elif [ -n "$RPM" ] && command -v zypper >/dev/null 2>&1; then
    fetch "$RPM"; zypper --non-interactive install --allow-unsigned-rpm "$tmp/$RPM"
elif [ -n "$RPM" ] && command -v yum >/dev/null 2>&1; then
    fetch "$RPM"; yum install -y "$tmp/$RPM"
else
    echo "Distribution non prise en charge (apt, dnf, zypper ou yum requis)." >&2; exit 1
fi
creamote-host configure --server {server} --server-pin {pin} --enroll-token {token}
echo "Host installé : il s'enrôlera à la prochaine ouverture de session graphique."
"#,
        label = one_line(&d.label),
        script = LINUX_SCRIPT,
        base = q(base_url.trim_end_matches('/')),
        deb = q(deb.unwrap_or("")),
        rpm = q(rpm.unwrap_or("")),
        server = q(&d.server),
        pin = q(&d.server_pin),
        token = q(&d.enroll_token),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment() -> Deployment {
        Deployment {
            server: "relay.example.org".into(),
            server_pin: "ab".repeat(32),
            enroll_token: "cre_tok".into(),
            label: "Acme / Siège".into(),
        }
    }

    #[test]
    fn lists_latest_version_of_each_kind() {
        let dir = std::env::temp_dir().join(format!("creamote-pkgs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for f in [
            "creamote-host-0.1.9-x64.msi",
            "creamote-host-0.1.10-x64.msi",
            "creamote-host-0.1.10-macos.pkg",
            "creamote-host_0.1.10_amd64.deb",
            "creamote-host-0.1.10-1.x86_64.rpm",
            "creamote-host_0.1.10_arm64.deb",
            "creamote-qs-0.1.10-windows-x64.exe",
            "creamote-qs-0.1.10-linux-x86_64",
            "creamote-qs-0.1.10-linux-x86_64.sig",
            "creamote-qs-0.1.10-macos.zip",
            "creamote-cli-0.1.10-windows-x64.zip",
            "SHA256SUMS",
        ] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        let files = list(&dir).unwrap();
        let names: Vec<_> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "creamote-host-0.1.10-x64.msi",
                "creamote-host-0.1.10-macos.pkg",
                "creamote-host_0.1.10_amd64.deb",
                "creamote-host-0.1.10-1.x86_64.rpm",
                "creamote-qs-0.1.10-windows-x64.exe",
                "creamote-qs-0.1.10-linux-x86_64",
                "creamote-qs-0.1.10-macos.zip",
            ]
        );
        assert!(files.iter().all(|f| f.version == "0.1.10"));
        assert!(list(&dir.join("absent")).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pkg_gets_the_configuration_as_a_tag() {
        let dir = std::env::temp_dir().join(format!("creamote-pkg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("creamote-host-1.0.0-macos.pkg");
        std::fs::write(&path, b"xar!contenu").unwrap();
        let file = list(&dir).unwrap().remove(0);
        let out = generate(&file, &deployment()).unwrap();
        assert!(out.bytes.starts_with(b"xar!contenu"));
        let tag = String::from_utf8(creamote_tag::find(&out.bytes).unwrap().to_vec()).unwrap();
        assert!(tag.contains("server = relay.example.org\n"));
        assert!(tag.contains("enroll_token = cre_tok\n"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn msi_gets_default_properties() {
        use msi::{Column, Insert, PackageType, Select, Value};
        let mut package =
            msi::Package::create(PackageType::Installer, Cursor::new(Vec::new())).unwrap();
        package
            .create_table(
                "Property",
                vec![
                    Column::build("Property").primary_key().id_string(72),
                    Column::build("Value").nullable().formatted_string(0),
                ],
            )
            .unwrap();
        package
            .insert_rows(Insert::into("Property").rows(vec![
                vec![Value::from("ProductName"), Value::from("Creamote Host")],
                vec![Value::from("SERVER"), Value::from("ancien")],
            ]))
            .unwrap();
        let data = package.into_inner().unwrap().into_inner();

        let out = msi_with_properties(
            data,
            &[("SERVER", "relay.example.org"), ("ENROLL_TOKEN", "cre_tok")],
        )
        .unwrap();
        assert!(!out.signature_removed);
        let mut package = msi::Package::open(Cursor::new(out.bytes)).unwrap();
        let mut props: Vec<(String, String)> = package
            .select_rows(Select::table("Property"))
            .unwrap()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_owned(),
                    r[1].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        props.sort();
        assert_eq!(
            props,
            [
                ("ENROLL_TOKEN".to_owned(), "cre_tok".to_owned()),
                ("ProductName".to_owned(), "Creamote Host".to_owned()),
                ("SERVER".to_owned(), "relay.example.org".to_owned()),
            ]
        );
    }

    #[test]
    fn mac_bundle_is_renamed_for_the_package() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(0o755);
        w.add_directory("Creamote Support.app/", opts).unwrap();
        w.start_file("Creamote Support.app/Contents/MacOS/creamote-qs", opts)
            .unwrap();
        w.write_all(b"\xcf\xfa\xed\xfe binaire").unwrap();
        w.start_file("__MACOSX/Creamote Support.app/._x", opts)
            .unwrap();
        let zip = w.finish().unwrap().into_inner();

        let host = https_host("https://Admin.Example.org:8443/console/").unwrap();
        assert_eq!(host, "admin.example.org:8443");
        let app = mac_app_name(&host, &"ab".repeat(20));
        assert_eq!(
            app,
            format!(
                "Creamote Support [admin.example.org_8443~{}].app",
                "ab".repeat(20)
            )
        );
        let out = rename_app_in_zip(&zip, &app).unwrap();
        let mut a = zip::ZipArchive::new(Cursor::new(out)).unwrap();
        let names: Vec<String> = a.file_names().map(str::to_owned).collect();
        assert!(
            names.contains(&format!("{app}/Contents/MacOS/creamote-qs")),
            "{names:?}"
        );
        assert!(names.contains(&format!("__MACOSX/{app}/._x")));
        let mut f = a
            .by_name(&format!("{app}/Contents/MacOS/creamote-qs"))
            .unwrap();
        assert_eq!(f.unix_mode().unwrap() & 0o777, 0o755);
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut data).unwrap();
        assert_eq!(data, b"\xcf\xfa\xed\xfe binaire");
        assert!(rename_app_in_zip(&a_zip_without_app(), &app).is_err());
        assert_eq!(https_host("http://admin.example.org"), None);
        assert_eq!(https_host("https://u@evil"), None);
    }

    fn a_zip_without_app() -> Vec<u8> {
        let w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn linux_script_quotes_values() {
        let mut d = deployment();
        d.label = "L'atelier".into();
        let s = linux_script(
            "https://admin.example.org/dl/abc/",
            Some("creamote-host_1.0.0_amd64.deb"),
            None,
            &d,
        );
        assert!(s.contains("BASE='https://admin.example.org/dl/abc'\n"));
        assert!(s.contains("RPM=''\n"));
        assert!(s.contains("--enroll-token 'cre_tok'"));
        assert!(s.contains("# Installe le host Creamote et l'enrôle dans : L'atelier"));
    }
}
