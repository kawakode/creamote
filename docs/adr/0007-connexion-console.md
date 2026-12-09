# ADR 0007 : se connecter aux machines depuis la console web

- Statut : proposé
- Date : 2026-12-09

## Contexte

Un membre autorisé doit pouvoir ouvrir, depuis la console web d'administration, un **terminal** sur une machine enrôlée, **parcourir ses fichiers** ou prendre la main sur son **bureau**, sans installer le client. Le navigateur ne parle pas QUIC (pas de socket UDP) et ne peut donc ni s'enregistrer au rendezvous ni rejoindre le relay comme un viewer natif. Le principe du projet reste : le serveur ne voit jamais le contenu des sessions, et le host n'obéit qu'aux tickets signés.

## Décision

- **Noise de bout en bout dans le navigateur.** Le viewer du navigateur est un module WebAssembly (`crates/creamote-web`) compilé depuis les mêmes crates que le viewer natif (`creamote-crypto` : Noise XX 25519/ChaChaPoly/BLAKE2s, `creamote-proto`). C'est une machine à états sans entrée/sortie : JavaScript lui passe les octets reçus et les commandes de l'interface, il rend les octets à envoyer et les événements. Le serveur ne relaie que des messages chiffrés.
- **Identité éphémère.** Chaque session génère une identité Ed25519 dans le navigateur (hasard de `crypto.getRandomValues`). L'API émet un ticket lié à cette clé : un ticket intercepté est inutilisable par un autre navigateur. Le compte vérifié (e-mail du ticket) est ce que voit le host, comme pour un viewer natif.
- **Ouverture par l'API.** `POST /entities/{eid}/devices/{did}/sessions` vérifie les droits, émet un ticket **limité au mode demandé** (moindre privilège : un terminal n'emporte pas `view_screen`), puis transmet l'offre au host par le rendezvous en tant que demandeur (même chemin de code que `ConnectRequest`, sans adresse candidate : relay uniquement). L'API rend l'identifiant de session et le jeton relay.
- **Relay par WebSocket.** `GET /api/v1/relay` : le premier message porte la session et le jeton (256 bits, usage unique, 30 s), puis la WebSocket est branchée sur le relay comme un flux QUIC. Elle passe par le même reverse proxy HTTPS que la console.
- **Nouvelles fonctions du host**, messages de session 40 à 46 : terminal (`TerminalOpen`/`Data`/`Resize`/`Close`, PTY sous Unix et ConPTY sous Windows via `portable-pty`, shell de connexion de l'utilisateur ou PowerShell) et explorateur (`FsRequest`/`FsResponse` : lister, lire et écrire par morceaux de 60 000 octets, créer un dossier, renommer, supprimer). Une session peut ne demander que l'une d'elles : le host n'énumère alors pas les écrans (serveurs sans affichage).
- **Permissions** `terminal` et `file_explorer`, distinctes de `file_transfer` (un fichier glissé dans une session de bureau ne donne pas accès à tout le disque). Rôle `fleet-admin` : oui ; `technician` : non. Un ticket doit accorder au moins `view_screen`, `terminal` ou `file_explorer` ; sans `unattended`, l'utilisateur présent consent, avec une boîte qui dit ce qui est demandé (« Vue seule » n'est proposée que pour l'écran). Le host peut refuser ces fonctions (`--no-terminal`, `--no-file-explorer`, clés `terminal` et `file_explorer` de `host.conf`).
- **Bureau dans le navigateur** : décodage H.264 par WebCodecs (contexte sécurisé : HTTPS ou `localhost`), entrées en usages HID comme le client Tauri (table `client/ui/keymap.js` partagée).
- **Construction** : `server/build.rs` compile le module (`--profile web`, cible `wasm32-unknown-unknown` déclarée dans `rust-toolchain.toml`) et le serveur l'embarque ; `CREAMOTE_WEB_WASM` permet de fournir un module déjà compilé. Pas de wasm-bindgen : une petite interface C et 150 lignes de glue (`server/console/session.js`).

## Conséquences

- La politique de sécurité du contenu de la console s'assouplit de deux points : `'wasm-unsafe-eval'` (instancier le module ; `eval` reste interdit) et `style-src 'unsafe-inline'` (xterm.js crée ses styles à l'exécution). Aucun script en ligne n'est autorisé.
- Les sessions de la console passent toujours par le relay du serveur (pas de connexion directe depuis un navigateur).
- Le terminal et l'explorateur agissent avec les droits du host : SYSTEM sous Windows (service), l'utilisateur de la session ailleurs. C'est le niveau d'accès attendu d'un outil d'administration ; il est réservé par défaut aux administrateurs de parc et consigné dans l'audit (`session.open`, avec le mode).
- Le presse-papier et le glisser-déposer de fichiers ne sont pas encore proposés dans la vue bureau de la console.

## Alternatives écartées

- **Passerelle côté serveur** (le serveur se connecte au host en tant que viewer et renvoie terminal et images au navigateur, à la manière de Guacamole) : plus simple, mais le serveur verrait tout en clair et pourrait agir seul sur les machines. Contraire au modèle de sécurité.
- **WebRTC** : donnerait une connexion directe, mais impose une seconde pile réseau (ICE, DTLS, SCTP) côté host.
- **wasm-bindgen** : glue générée plus confortable, mais un outil de plus (`wasm-bindgen-cli`, version alignée) à installer pour construire le serveur.
- **Émulateur de terminal maison** : éviterait l'exception CSP sur les styles, au prix d'une implémentation VT complète ; xterm.js (MIT) est la référence.
