# API de gestion de parc

Base : `http://127.0.0.1:21401/api/v1` (à exposer derrière un reverse proxy TLS). Corps et réponses en JSON. Erreurs : `{ "error": "<code>", "message": "<texte>" }` avec les statuts 400, 401, 403, 404 et 409.

La **console web d'administration** est servie par le même port, à la racine
(`http://127.0.0.1:21401/`). C'est une application monopage sans dépendance,
embarquée dans le binaire (`server/console/`), qui n'utilise que cette API.
Elle est servie avec une politique de sécurité du contenu stricte (aucune
ressource extérieure, pas de script en ligne, pas d'intégration en iframe) et
garde le jeton d'API dans `sessionStorage` (effacé à la fermeture de
l'onglet).

## Authentification

| Méthode | Chemin | Rôle |
| --- | --- | --- |
| POST | `/auth/login` | `{ email, password, totp_code? }` → `{ token, expires_at }` (jeton valable 12 h) |
| POST | `/auth/logout` | révoque le jeton courant |
| GET | `/me` | profil et entités, avec les permissions au niveau entité |
| POST | `/me/totp/setup` | `{ password }` → `{ secret, otpauth_uri, qr_svg }` : prépare la double authentification |
| POST | `/me/totp/enable` | `{ code }` → `{ recovery_codes }` (10 codes, montrés une seule fois) |
| POST | `/me/totp/disable` | `{ password, code }` (code TOTP ou de secours) |
| GET | `/me/webauthn` | clés de sécurité : `[{ id, name, created_at, last_used_at }]` |
| POST | `/me/webauthn/register` | `{ password }` → `{ challenge_id, public_key }` : options de `navigator.credentials.create()` (binaire en base64url) |
| POST | `/me/webauthn` | `{ challenge_id, name, credential: { id, client_data_json, attestation_object } }` → `{ id, recovery_codes }` (codes si c'est le premier second facteur, sinon `null`) |
| POST | `/me/webauthn/{id}/delete` | `{ password }` : retire une clé |
| GET, POST | `/me/address-book` | carnet d'adresses personnel ; créer `{ label, device_id, notes? }` |
| PATCH, DELETE | `/me/address-book/{id}` | `{ label?, device_id?, notes? }` |
| GET | `/server-info` | `{ server_pin, server_address, version }` : de quoi enrôler un host |

Les requêtes suivantes portent `Authorization: Bearer <token>`. Les mots de passe sont hachés en Argon2id (12 caractères minimum) ; les jetons sont stockés hachés et révocables.

**Double authentification (TOTP).** Une fois activée, `/auth/login` sans
`totp_code` répond 401 `totp_required` ; un code faux répond 401
`totp_invalid`. Codes à 6 chiffres sur 30 s (RFC 6238), compatibles avec les
applications d'authentification courantes ; un code accepté ne peut pas être
réutilisé. Un code de secours (`xxxx-xxxx`) remplace un code TOTP ou une clé
de sécurité, une seule fois.

**Clés de sécurité (WebAuthn).** Clés USB/NFC, Windows Hello, Touch ID ou
passkeys de téléphone, comme second facteur (avec ou à la place du TOTP).
Quand le compte a des clés, `/auth/login` avec le bon mot de passe répond 401
`{ "error": "totp_required", "totp": <bool>, "webauthn": { challenge_id,
public_key } }` ; la console fait signer `public_key` par
`navigator.credentials.get()`, puis :

| Méthode | Chemin | Rôle |
| --- | --- | --- |
| POST | `/auth/webauthn/login` | `{ challenge_id, credential: { id, client_data_json, authenticator_data, signature, user_handle? } }` → `{ token, expires_at }` ; 401 `totp_invalid` si la clé est refusée |

Les clés sont liées au domaine de la console : `--public-url
https://admin.example.org` (HTTPS obligatoire, pas d'adresse IP). Sans cette
option, elles ne fonctionnent que si l'API écoute sur une adresse locale et
que la console est ouverte sur `http://localhost:<port>/`. Algorithmes : ES256,
EdDSA, RS256 (2048 bits minimum). Contrôles : défi aléatoire à usage unique
(5 min), origine exacte, empreinte du domaine, présence de l'utilisateur,
signature, compteur de signatures croissant (clé clonée). L'attestation du
modèle de clé n'est pas vérifiée. La première clé (sans TOTP actif) donne 10
codes de secours ; ils disparaissent quand plus aucun second facteur n'est
actif.

**Connexion SSO (OpenID Connect).** Avec `--oidc-issuer`, `--oidc-client-id`,
`--public-url` (et le secret dans `CREAMOTE_OIDC_CLIENT_SECRET`), la console
propose « Se connecter avec … » (libellé : `--oidc-name`). Déclarez chez le
fournisseur l'URL de retour `<public-url>/api/v1/auth/oidc/callback`.

| Méthode | Chemin | Rôle |
| --- | --- | --- |
| GET | `/auth/methods` | méthodes proposées : `{ password, oidc: { name } \| null, webauthn: { rp_id } \| null }` |
| GET | `/auth/oidc/start` | redirige vers le fournisseur |
| GET | `/auth/oidc/callback` | retour du fournisseur ; redirige vers la console (`/#/oidc/<code>` ou `/#/oidc-error/<raison>`) |
| POST | `/auth/oidc/exchange` | `{ code }` → `{ token, expires_at }` ; code à usage unique, valable 60 s |

Flux « authorization code » avec PKCE (S256), `state` et `nonce` à usage
unique. Le jeton d'identité est vérifié avec les clés JWKS du fournisseur
(algorithmes asymétriques uniquement : RS, PS, ES, EdDSA), ainsi que
l'émetteur, l'audience (et `azp` si plusieurs audiences), l'expiration et le
nonce. Les comptes ne sont **jamais créés automatiquement** : à la première
connexion, l'identité est liée au compte existant de même e-mail, si le
fournisseur déclare l'e-mail vérifié (`--oidc-allow-unverified-email` pour
Entra ID, qui n'envoie pas `email_verified`) ; ensuite, seul ce lien compte.
Un compte déjà lié à une autre identité est refusé. La double authentification
locale ne s'applique pas à une connexion SSO : elle relève du fournisseur.

**Limitation des tentatives.** Après 5 échecs en 15 minutes sur un compte, ou
30 depuis une même adresse IP, `/auth/login` répond 429 avec `Retry-After`,
même avec le bon mot de passe. Derrière un reverse proxy, lancez le serveur
avec `--trust-forwarded-for` pour que l'adresse du client soit lue dans
`X-Forwarded-For` (sans proxy, ne l'activez pas : un client pourrait changer
d'adresse à volonté).

## Super-administrateur

| Méthode | Chemin | Rôle |
| --- | --- | --- |
| GET, POST | `/users` | lister, créer `{ email, display_name, password, superadmin? }` |
| POST | `/entities` | créer `{ name, owner_email? }` ; le propriétaire reçoit le rôle `owner` |
| DELETE | `/entities/{eid}` | supprimer une entité |
| POST | `/users/{uid}/totp/reset` | désactiver la double authentification d'un compte (appareil ou clé perdus) : TOTP, clés de sécurité et codes de secours ; révoque ses sessions |

Le premier super-administrateur se crée en ligne de commande : `creamote-server user-add --superadmin`.

## Entités

Une entité dont l'utilisateur n'est pas membre répond 404. La permission requise est indiquée pour chaque écriture ; la lecture demande d'être membre.

| Méthode | Chemin | Permission |
| --- | --- | --- |
| GET | `/entities`, `/entities/{eid}` | membre |
| GET | `/entities/{eid}/my-permissions?fleet_id=` ou `?device=` | membre |
| GET, POST | `/entities/{eid}/members` (`{ email }`) | `manage_access` |
| DELETE | `/entities/{eid}/members/{uid}` | `manage_access` |
| GET, POST | `/entities/{eid}/fleets` (`{ name, parent_id? }`) | `manage_devices` sur le parent |
| PATCH | `/entities/{eid}/fleets/{fid}` (`{ name?, parent_id? }`) | `manage_devices` sur le parc et la destination |
| DELETE | `/entities/{eid}/fleets/{fid}` (sans sous-parc ni machine) | `manage_devices` |
| GET, POST | `/entities/{eid}/groups` (`{ name }`) | `manage_access` |
| DELETE | `/entities/{eid}/groups/{gid}` | `manage_access` |
| GET, POST | `/entities/{eid}/groups/{gid}/members` (`{ user_id }`) | `manage_access` |
| DELETE | `/entities/{eid}/groups/{gid}/members/{uid}` | `manage_access` |
| GET, POST | `/entities/{eid}/roles` (`{ name, permissions: [...] }`) | `manage_access` |
| DELETE | `/entities/{eid}/roles/{rid}` (non attribué) | `manage_access` |
| GET, POST | `/entities/{eid}/bindings` | `manage_access` |
| DELETE | `/entities/{eid}/bindings/{bid}` | `manage_access` |
| GET | `/entities/{eid}/audit?limit=` | `view_audit` |
| GET, POST | `/entities/{eid}/enrollment-tokens` (`{ fleet_id, uses?: 1, ttl_hours?: 24 }`) | `manage_devices` sur le parc |
| DELETE | `/entities/{eid}/enrollment-tokens/{tid}` | `manage_devices` sur le parc |
| GET | `/entities/{eid}/devices`, `/entities/{eid}/devices/{did}` | au moins une permission sur la machine |
| PATCH | `/entities/{eid}/devices/{did}` (`{ name?, fleet_id? }`) | `manage_devices` sur la machine et le parc de destination |
| DELETE | `/entities/{eid}/devices/{did}` | `manage_devices` sur la machine |

Une attribution : `{ "role_id": "technician", "subject": { "kind": "group", "id": "…" }, "scope": { "kind": "fleet", "id": "…" } }`. Sujet `user` ou `group`, portée `entity`, `fleet` ou `device`. Une attribution sur un parc vaut pour ses sous-parcs et leurs machines.

Garde-fou : une opération qui laisserait l'entité sans personne disposant de `manage_access` au niveau entité est refusée (409).

## Permissions et rôles intégrés

`view_screen`, `control`, `clipboard`, `file_transfer`, `unattended` (connexion sans consentement), `manage_devices`, `manage_access`, `view_audit`, `terminal` (terminal distant), `file_explorer` (parcourir et modifier les fichiers de la machine).

| Rôle | Permissions |
| --- | --- |
| `owner` | toutes |
| `fleet-admin` | view_screen, control, clipboard, file_transfer, unattended, manage_devices, terminal, file_explorer |
| `technician` | view_screen, control, clipboard, file_transfer |
| `observer` | view_screen |

## Machines et tickets de session

**Enrôlement.** Un administrateur crée un jeton d'enrôlement (`cre_…`, montré
une seule fois) pour un parc. Sur la machine :

```sh
creamote-host --server relay.example.org:21400 --server-pin <empreinte> \
  --enroll cre_… --name "PC-Compta-01"
```

Le host prouve son identité au rendezvous, envoie le jeton, et reçoit en
retour la clé publique avec laquelle le serveur signe les tickets. Il
l'épingle dans `creamote-host.enrollment` (avec le serveur et son empreinte) :
les démarrages suivants n'ont plus besoin d'option.

**Packages de déploiement.** Lien public vers les installeurs du host
préconfigurés pour un parc (voir `docs/adr/0006-packages-generes.md`) :

| Méthode | Chemin | Permission |
| --- | --- | --- |
| GET | `/entities/{eid}/deploy-packages` → `{ packages, files, server_address, public_url }` | membre (packages des parcs où `manage_devices`) |
| POST | `/entities/{eid}/deploy-packages` (`{ fleet_id, name, expires_days? }`) | `manage_devices` sur le parc |
| DELETE | `/entities/{eid}/deploy-packages/{pid}` (révoque le lien et son jeton) | `manage_devices` sur le parc |

Sans authentification, hors `/api/v1` : `GET /dl/{secret}` (page des
installeurs) et `GET /dl/{secret}/{fichier}` (fichier personnalisé : `.msi`
avec les propriétés `SERVER`, `SERVER_PIN`, `ENROLL_TOKEN` ; `.pkg` avec la
configuration en étiquette ; `creamote-host-install.sh` ; `.deb` et `.rpm`
tels quels). 30 requêtes par minute et par adresse IP.

**Quick Support.** Programme sans installation propre à une organisation
(même ADR) :

| Méthode | Chemin | Permission |
| --- | --- | --- |
| GET | `/entities/{eid}/support-packages` → `{ packages, files, server_address, public_url }` | membre (packages des parcs où `manage_devices`) |
| POST | `/entities/{eid}/support-packages` (`{ fleet_id, name, expires_days? }`) | `manage_devices` sur le parc |
| DELETE | `/entities/{eid}/support-packages/{pid}` | `manage_devices` sur le parc |
| GET | `/entities/{eid}/support-sessions` → Quick Support connectés | `view_screen` sur le parc du package |

Publics : `GET /qs/{code}` et `GET /qs/{code}/{fichier}` (exécutable
étiqueté). Un ticket pour un Quick Support connecté s'obtient avec
`POST /tickets`, comme pour une machine enrôlée.

**Tickets.** Pour se connecter à une machine enrôlée, le client demande un
ticket :

| Méthode | Chemin | Permission |
| --- | --- | --- |
| POST | `/tickets` (`{ device_id: "012 345 678", viewer_key: "<clé Ed25519 hex>" }`) → `{ ticket, permissions, expires_at }` | `view_screen`, `terminal` ou `file_explorer` sur la machine |

Le ticket (protobuf `creamote.ticket.v1.SignedTicket`, en hexadécimal) est
signé par la clé de tickets du serveur (`ticket-signing.key` dans le dossier de
données) et lie : le host, la clé de l'appareil qui se connecte, l'utilisateur,
ses permissions effectives sur la machine, et une validité de 2 minutes. Le
client le joint à sa demande de connexion ; le host enrôlé le vérifie et
vérifie que la clé authentifiée par Noise est bien celle du ticket. Un ticket
volé est donc inutilisable depuis un autre appareil.

Un host enrôlé exige un ticket accordant au moins `view_screen`, `terminal` ou
`file_explorer`. Avec
`unattended`, la session s'ouvre sans intervention ; sans `unattended`,
l'utilisateur présent doit l'accepter (contrôle, vue seule ou refus) dans les
30 secondes. Un host non enrôlé accepte les demandes sans ticket, toujours
soumises au consentement de l'utilisateur présent.

**Sessions depuis la console.** La console web ouvre elle-même une session
chiffrée de bout en bout ([ADR 0007](adr/0007-connexion-console.md)) :

| Méthode | Chemin | Permission |
| --- | --- | --- |
| POST | `/entities/{eid}/devices/{did}/sessions` (`{ mode, viewer: { signing_key, noise_static_key, binding } }`) → `{ session_id, relay_token, expires_in, device_id, name, platform, permissions }` | `terminal` (`mode: "terminal"`), `file_explorer` (`"files"`) ou `view_screen` (`"desktop"`) sur la machine |
| GET | `/relay` (WebSocket) | jeton relay de la réponse précédente |

`viewer` est l'identité éphémère du navigateur (clés en hexadécimal, `binding`
= signature Ed25519 de la clé Noise). Le ticket émis ne porte que les
permissions du mode (`terminal` ; `file_explorer` ; `view_screen`, `control`,
`clipboard`, `file_transfer`), plus `unattended` si l'utilisateur l'a. La
machine doit être en ligne (409 sinon, ou si elle refuse l'offre). Sur la
WebSocket, le premier message binaire porte l'identifiant de session (16
octets) puis le jeton (32 octets) ; les suivants transportent les messages
Noise, préfixés de leur longueur (u32 gros-boutiste), comme sur le relay QUIC.
Chaque ouverture est consignée (`session.open`, avec le mode).

Avec la CLI :

```sh
export CREAMOTE_API_TOKEN=$(echo "$MOT_DE_PASSE" | creamote-cli login --api-url https://creamote.example.org --email moi@example.org)
creamote-cli view "012 345 678" --server relay.example.org:21400 --server-pin <empreinte> \
  --api-url https://creamote.example.org
```
