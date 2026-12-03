#!/usr/bin/env python3
"""Inscrit une version dans tous les fichiers versionnés du dépôt.

    python3 tools/set-version.py 0.2.0   (ou v0.2.0)

Utilisé par le workflow Release : l'étiquette vX.Y.Z est la source de vérité,
les fichiers du dépôt sont mis à jour dans le runner avant la construction
(rien n'est commité). Fichiers touchés :

- Cargo.toml ([workspace.package]) et Cargo.lock (paquets locaux) ;
- client/src-tauri/Cargo.toml, son Cargo.lock et tauri.conf.json ;
- android/app/build.gradle.kts (versionName et versionCode).

La version doit être X.Y.Z (chiffres seulement) : les MSI Windows et le
greffon de mise à jour n'acceptent pas les suffixes du type -beta.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def read(path: Path) -> str:
    # newline="" : garde les fins de ligne du fichier (checkout Windows).
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def sub_once(path: Path, pattern: str, repl: str, text: str) -> str:
    new, n = re.subn(pattern, repl, text, count=1, flags=re.MULTILINE)
    if n != 1:
        sys.exit(f"{path.relative_to(ROOT)} : motif introuvable ({pattern})")
    return new


def cargo_toml(path: Path, section: str, version: str) -> str:
    text = read(path)
    # La première clé « version = » de la section visée.
    pattern = rf"(^\[{re.escape(section)}\][^\[]*?^version = )\"[^\"]*\""
    return sub_once(path, pattern, rf'\g<1>"{version}"', text)


def cargo_lock(path: Path, names: set[str], version: str) -> str:
    """Change la version des paquets locaux (sans « source ») nommés."""
    text = read(path)
    blocks = text.split("[[package]]")
    for i, block in enumerate(blocks[1:], start=1):
        name = re.search(r'^name = "([^"]+)"', block, re.MULTILINE)
        if name and name.group(1) in names and "\nsource = " not in block:
            blocks[i] = re.sub(r'^version = "[^"]*"', f'version = "{version}"', block,
                               count=1, flags=re.MULTILINE)
    return "[[package]]".join(blocks)


def workspace_members() -> set[str]:
    """Crates du workspace qui héritent de sa version."""
    root = read(ROOT / "Cargo.toml")
    members = re.search(r"^members = \[(.*?)\]", root, re.MULTILINE | re.DOTALL)
    names = set()
    for member in re.findall(r'"([^"]+)"', members.group(1)):
        manifest = read(ROOT / member / "Cargo.toml")
        name = re.search(r'^name = "([^"]+)"', manifest, re.MULTILINE)
        if name and re.search(r"^version\.workspace = true", manifest, re.MULTILINE):
            names.add(name.group(1))
    return names


def tauri_conf(path: Path, version: str) -> str:
    text = read(path)
    new = sub_once(path, r'^(  "version": )"[^"]*"', rf'\g<1>"{version}"', text)
    if json.loads(new)["version"] != version:
        sys.exit(f"{path.relative_to(ROOT)} : version non modifiée")
    return new


def gradle(path: Path, version: str) -> str:
    major, minor, patch = (int(p) for p in version.split("."))
    if minor > 999 or patch > 999:
        sys.exit("versionCode Android : mineure et correctif limités à 999")
    code = major * 1_000_000 + minor * 1_000 + patch
    text = read(path)
    text = sub_once(path, r'(^\s*versionName = )"[^"]*"', rf'\g<1>"{version}"', text)
    # versionCode doit croître à chaque version publiée sur le Play Store ;
    # 1 minimum (0.0.0 n'en donnerait pas).
    return sub_once(path, r"(^\s*versionCode = )\d+", rf"\g<1>{max(code, 1)}", text)


def main() -> None:
    # La console Windows (cp1252) ne sait pas écrire « → » : sortie en UTF-8.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    args = sys.argv[1:]
    if len(args) != 1:
        sys.exit(__doc__)
    version = args[0].removeprefix("v")
    if not VERSION_RE.match(version):
        sys.exit(f"version invalide : {args[0]} (attendu X.Y.Z, ex. v0.2.0)")

    members = workspace_members()
    client_dir = ROOT / "client/src-tauri"
    client_lock_names = members | {"creamote-client"}
    edits = {
        ROOT / "Cargo.toml": cargo_toml(ROOT / "Cargo.toml", "workspace.package", version),
        ROOT / "Cargo.lock": cargo_lock(ROOT / "Cargo.lock", members, version),
        client_dir / "Cargo.toml": cargo_toml(client_dir / "Cargo.toml", "package", version),
        client_dir / "Cargo.lock": cargo_lock(client_dir / "Cargo.lock", client_lock_names, version),
        client_dir / "tauri.conf.json": tauri_conf(client_dir / "tauri.conf.json", version),
        ROOT / "android/app/build.gradle.kts": gradle(ROOT / "android/app/build.gradle.kts", version),
    }
    for p, text in edits.items():
        if read(p) != text:
            p.write_text(text, encoding="utf-8", newline="")
            print(f"{p.relative_to(ROOT)} → {version}")


if __name__ == "__main__":
    main()
