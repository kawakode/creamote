//! Compile le viewer WebAssembly de la console web (`crates/creamote-web`)
//! et le range dans `OUT_DIR`, d'où `api::console` l'embarque.
//!
//! La cible `wasm32-unknown-unknown` est déclarée dans `rust-toolchain.toml`
//! (rustup l'installe). `CREAMOTE_WEB_WASM=<fichier>` fournit un module déjà
//! compilé à la place (empaquetage, environnement sans cette cible).

use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "wasm32-unknown-unknown";

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let dest = out.join("creamote_web.wasm");
    println!("cargo:rerun-if-env-changed=CREAMOTE_WEB_WASM");
    if let Some(prebuilt) = std::env::var_os("CREAMOTE_WEB_WASM") {
        let prebuilt = PathBuf::from(prebuilt);
        println!("cargo:rerun-if-changed={}", prebuilt.display());
        std::fs::copy(&prebuilt, &dest)
            .unwrap_or_else(|e| panic!("CREAMOTE_WEB_WASM {} : {e}", prebuilt.display()));
        return;
    }

    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("manifeste"));
    let root = manifest.parent().expect("racine du dépôt").to_path_buf();
    for dir in [
        "crates/creamote-web",
        "crates/creamote-crypto",
        "crates/creamote-proto",
        "proto",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(dir).display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        root.join("Cargo.lock").display()
    );

    // Dossier de compilation à part : pas de verrou partagé avec la
    // compilation en cours, et compilation incrémentale d'une fois à l'autre.
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"))
        .join("web");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(&root)
        .args([
            "build",
            "--locked",
            "-p",
            "creamote-web",
            "--profile",
            "web",
        ])
        .args(["--target", TARGET])
        .arg("--target-dir")
        .arg(&target_dir)
        // Backends « custom » de getrandom : le hasard vient du navigateur.
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            "--cfg\u{1f}getrandom_backend=\"custom\"",
        );
    // Ne pas hériter des réglages de la compilation englobante (clippy,
    // cible, options de l'hôte).
    for var in [
        "RUSTFLAGS",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
        "CARGO_PRIMARY_PACKAGE",
        "CARGO_MAKEFLAGS",
        "MAKEFLAGS",
        "MFLAGS",
    ] {
        cmd.env_remove(var);
    }
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("cargo introuvable pour compiler creamote-web : {e}"));
    if !status.success() {
        panic!(
            "compilation du viewer WebAssembly (creamote-web) impossible. Cible manquante ? \
             `rustup target add {TARGET}`, ou CREAMOTE_WEB_WASM=<module déjà compilé>"
        );
    }
    let built = target_dir
        .join(TARGET)
        .join("web")
        .join("creamote_web.wasm");
    copy(&built, &dest);
}

fn copy(from: &Path, to: &Path) {
    std::fs::copy(from, to).unwrap_or_else(|e| panic!("{} : {e}", from.display()));
}
