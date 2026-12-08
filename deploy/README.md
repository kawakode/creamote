# Déploiement du serveur

Le serveur écoute en **UDP** (QUIC) sur le port 21400 par défaut. Hosts et clients s'y connectent directement : ce trafic ne passe pas par un reverse proxy HTTP (qui ne sert qu'à la console), ouvrez donc ce port UDP sur le pare-feu. Une adresse de serveur sans port (`relay.example.org`) désigne le port 21400. Au premier démarrage il génère un certificat dans son dossier de données et affiche son **empreinte** : c'est elle que les hosts et clients utilisent pour authentifier le serveur (`--server-pin`). Conservez le dossier de données, sinon l'empreinte change.

## Docker

[`docker-compose.yml`](docker-compose.yml) utilise l'image publiée par le workflow [Release](../.github/workflows/release.yml) à chaque version : `ghcr.io/kawakode/creamote/creamote-server`, étiquetée avec le numéro de version (`1.2.0`) et `latest`. Seul ce fichier est nécessaire, pas besoin de cloner le dépôt.

```sh
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml logs creamote-server   # affiche l'empreinte
```

Par défaut le compose suit `latest`. Pour figer une version, définissez `CREAMOTE_VERSION` (dans l'environnement ou un fichier `.env` à côté du compose) :

```sh
CREAMOTE_VERSION=1.2.0 docker compose -f deploy/docker-compose.yml up -d
```

Mise à jour : récupérez la nouvelle image puis recréez le conteneur. Le volume `creamote-data` est conservé, donc l'empreinte aussi.

```sh
docker compose -f deploy/docker-compose.yml pull
docker compose -f deploy/docker-compose.yml up -d
```

### Construire depuis les sources

[`docker-compose.build.yml`](docker-compose.build.yml) est la même configuration, mais construit l'image localement avec [`Dockerfile`](Dockerfile) à partir du dépôt cloné : utile pour tester une branche ou une modification. Relancez avec `--build` après chaque changement de code.

```sh
docker compose -f deploy/docker-compose.build.yml up -d --build
docker compose -f deploy/docker-compose.build.yml logs creamote-server
```

Les deux fichiers portent le même nom de projet Compose (`deploy`) et le même volume : passer de l'un à l'autre conserve les données et l'empreinte. Utilisez le même `-f` pour toutes les commandes (`logs`, `run`, `down`…).

## Binaire

```sh
cargo build --release -p creamote-server
./target/release/creamote-server --data-dir /var/lib/creamote
```

## Gestion de parc

Hors mode public, le serveur active la gestion de parc : base SQLite dans le dossier de données (ou PostgreSQL via `--database-url` / `CREAMOTE_DATABASE_URL`), API HTTP et **console web d'administration** sur `127.0.0.1:21401` (console à la racine `/`, API sous `/api/v1`). Elles parlent HTTP en clair : exposez-les uniquement derrière un reverse proxy TLS, par exemple avec Caddy :

```
admin.example.org {
    reverse_proxy 127.0.0.1:21401
}
```

La console se connecte aussi aux machines (terminal, fichiers, bureau) par une WebSocket sur `/api/v1/relay` : Caddy la relaie sans réglage ; avec nginx, ajoutez à la `location` `proxy_http_version 1.1;`, `proxy_set_header Upgrade $http_upgrade;`, `proxy_set_header Connection "upgrade";` et un `proxy_read_timeout` long (par exemple `1h`). Le bureau à distance dans le navigateur exige HTTPS (WebCodecs).

Passez `--relay-addr <hôte>:21400` (ou `CREAMOTE_RELAY_ADDR`, avec un nom qui pointe directement sur le serveur et non sur le reverse proxy) pour que la console affiche la bonne commande d'enrôlement des machines, et `--trust-forwarded-for` quand l'API est derrière le reverse proxy (la limitation des tentatives de connexion par adresse IP utilise alors `X-Forwarded-For`). Activez la double authentification sur les comptes d'administration depuis « Mon compte » dans la console : application d'authentification (TOTP) ou clés de sécurité WebAuthn (YubiKey, Windows Hello, Touch ID…). Les clés exigent `--public-url https://admin.example.org` : elles sont liées à ce domaine et ne fonctionnent que si la console est ouverte par cette adresse.

SSO d'entreprise (Keycloak, Entra ID, Google Workspace, Authentik…) : déclarez un client OIDC « confidentiel » avec l'URL de retour `https://admin.example.org/api/v1/auth/oidc/callback`, puis lancez le serveur avec `--public-url https://admin.example.org --oidc-issuer <URL de l'émetteur> --oidc-client-id <id> --oidc-name "Nom affiché"` et le secret dans `CREAMOTE_OIDC_CLIENT_SECRET`. Les comptes doivent exister dans Creamote avec la même adresse e-mail (voir [docs/api.md](../docs/api.md)).

Créer le premier super-administrateur (le mot de passe est lu sur l'entrée standard) :

```sh
creamote-server --data-dir /var/lib/creamote user-add --email admin@example.org --name Admin --superadmin
# Docker (ou deploy/docker-compose.build.yml) :
docker compose -f deploy/docker-compose.yml run --rm -T creamote-server user-add --email admin@example.org --name Admin --superadmin
```

Connectez-vous ensuite à la console avec ce compte. Voir [docs/api.md](../docs/api.md) pour l'API.

### Packages de déploiement (installeurs préconfigurés)

Dans la console, l'onglet **Déploiement** d'une entité crée, pour un parc, un **lien public** vers les installeurs du host déjà configurés (serveur, empreinte, jeton d'enrôlement) : MSI Windows, paquet macOS et script d'installation Linux. Une machine qui l'installe rejoint le parc sans autre saisie. Le lien reste valable jusqu'à sa révocation (ou jusqu'à son expiration, facultative). Voir [docs/adr/0006-packages-generes.md](../docs/adr/0006-packages-generes.md).

Le serveur personnalise les fichiers de la release ; il faut donc les lui fournir une fois par version, dans `<data-dir>/packages` (ou `--packages-dir` / `CREAMOTE_PACKAGES_DIR`) :

```sh
creamote-server --data-dir /var/lib/creamote packages fetch            # version du serveur
creamote-server --data-dir /var/lib/creamote packages fetch --version latest
# Docker :
docker compose -f deploy/docker-compose.yml run --rm creamote-server packages fetch
```

L'onglet **Quick Support** crée de même un lien public (`/qs/…`) vers un programme d'assistance sans installation (Windows, Linux, et macOS si `--public-url` est en `https://`) propre à l'organisation : la personne à aider le lance et communique l'ID affiché ; seuls les membres de l'organisation qui ont accès au parc choisi s'y connectent, et elle accepte chaque connexion. Les Quick Support connectés sont listés dans le même onglet.

Les fichiers sont vérifiés avec le `SHA256SUMS` de la release. Les liens publics (`/dl/…`) sont servis par la même adresse que la console : ils exigent `--relay-addr` et, pour des liens corrects derrière un reverse proxy, `--public-url`. Si la console n'est exposée qu'en partie, ouvrez au moins le chemin `/dl/` au public.

Options utiles : `--relay-addr` (adresse publique annoncée pour le relay), `--metrics-listen 127.0.0.1:21402` (métriques Prometheus sur `/metrics`), `--max-relay-sessions`, `--max-relay-sessions-per-ip`, `--max-relay-seconds`, `--max-relay-kbps` (limites du relay, illimitées par défaut sur un serveur auto-hébergé).

Serveur public (`--public`, sans gestion de parc, avec limites par IP) : voir [official/README.md](official/README.md).

## Host installé comme service

Les paquets de chaque [release](https://github.com/kawakode/creamote/releases) installent le host comme service : MSI (Windows), `.pkg` (macOS), `.deb`/`.rpm` (Linux) ; voir [docs/release.md](../docs/release.md). Sous macOS, le `.pkg` installe le binaire dans `/Library/Application Support/Creamote/creamote-host` et le relie à `/usr/local/bin/creamote-host` pour l'avoir dans le PATH. Sans paquet, depuis le binaire (droits administrateur) :

```sh
creamote-host service install     # Windows : service CreamoteHost ; macOS : agent launchd ; Linux : service utilisateur systemd
creamote-host service uninstall
```

Il lit sa configuration dans `/etc/creamote/host.conf` (Linux), `/Library/Application Support/Creamote/host.conf` (macOS) ou `%ProgramData%\Creamote\host.conf` (Windows) :

```text
server = relay.example.org:21400
server_pin = <empreinte du serveur>
# Jeton d'enrôlement : le host rejoint le parc à son premier démarrage.
enroll_token = <jeton créé dans la console>
# Facultatif :
# name = Poste accueil       (par défaut : nom de la machine)
# relay_only = false
# clipboard = true
# file_transfer = true
# auto_update = true           (mise à jour signée toutes les 6 h, voir docs/release.md)
```

Le service se reconnecte seul si le serveur redémarre. `creamote-host configure --server … --enroll-token …` écrit ce fichier ; déploiement sur un parc (MSI silencieux, MDM, Ansible) : [mass/README.md](mass/README.md). Fonctionnement et limites par système : [ADR 0004](../docs/adr/0004-host-service.md).
