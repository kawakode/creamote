# ADR 0006 : packages générés par le serveur (déploiement managé, Quick Support)

- Statut : accepté (étape 1 : PR #29 ; étape 2 : Quick Support Windows et Linux ; étape 3 : Quick Support macOS)
- Date : 2026-12-08

## Contexte

Comme dans les RMM du marché, un administrateur doit pouvoir, depuis la console :

1. **Déployer des hosts managés** : choisir une organisation (entité) puis un parc, et télécharger un installeur déjà configuré (serveur, empreinte, jeton d'enrôlement) pour Windows, macOS et Linux. Une machine qui l'installe rejoint ce parc sans autre saisie.
2. **Distribuer un Quick Support** : un exécutable sans installation, propre à une organisation, publié par un lien public. L'utilisateur le lance, voit son ID, et un technicien de l'organisation s'y connecte (avec son consentement).

Les installeurs sont construits une fois par la CI (release). Le serveur ne compile rien et ne détient aucune clé de signature : il doit personnaliser un fichier déjà construit. Aujourd'hui aucun paquet n'est signé (pas de Developer ID Apple, Azure Trusted Signing facultatif), mais la solution doit rester valable le jour où ils le seront.

## Décision

### Ce qui est embarqué : une configuration `host.conf`

Le serveur embarque un petit texte au format de `host.conf` (`clé = valeur`, même analyseur) : `server`, `server_pin`, `enroll_token` (déploiement) ou `support_code` (Quick Support), `org`. Pas de nouveau format, et `creamote-host configure` sait déjà écrire ces options.

### Comment : une « étiquette » ajoutée au fichier, sans toucher au code signé

Crate `creamote-tag` (lecture côté host, écriture côté serveur). Une étiquette est :

```
[contenu][longueur u32 LE]["CREAMOTE-TAG/1\0\0"]   (16 octets de marque)
```

placée **à la fin du fichier**. Le lecteur lit la fin du fichier, vérifie la marque et la longueur. Selon le format :

| Fichier | Où va l'étiquette | Signature |
|---|---|---|
| Windows `.exe` (PE) | Non signé : à la fin (overlay, ignoré par le chargeur). Signé : **dans la table des certificats** (dernière structure du fichier), dont on agrandit la taille (`WIN_CERTIFICATE.dwLength` et le répertoire de sécurité), alignée sur 8 octets. Cette zone est exclue du condensat Authenticode : la signature reste valide (technique des installeurs « étiquetés » de Chrome). | conservée |
| Linux (ELF) | À la fin du binaire (ignoré par le chargeur). | sans objet |
| macOS `.pkg` (xar) | À la fin de l'archive : le tas xar est adressé par décalages depuis la table des matières, les octets suivants ne sont lus par personne. Le script `postinstall` reçoit le chemin du paquet (`$1`) et lance `creamote-host configure --from-package "$1"`. | la signature xar porte sur la table des matières : conservée |
| Windows `.msi` | Pas d'étiquette : le serveur renseigne la table `Property` (`SERVER`, `SERVER_PIN`, `ENROLL_TOKEN`, déjà lues par le MSI depuis M6e) avec la crate `msi`. | **perdue** si le MSI était signé (le serveur retire alors la signature et le signale) ; voir « Suite » |

Le host lit l'étiquette de **son propre exécutable** au démarrage (Quick Support, binaire portable), ou celle du paquet via `configure --from-package <fichier>` (installeurs). La ligne de commande et `host.conf` gardent la priorité habituelle.

### Cas particulier : Quick Support macOS (`.app`)

Une application ad hoc ou Developer ID est scellée : tout ajout dans le bundle invalide la signature (« application endommagée »), et App Translocation empêche de lire un fichier posé à côté. Le seul élément libre est **le nom du bundle**. Le serveur livre donc un `.zip` contenant `Creamote Support [<hôte public>~<code>].app` (le `:` d'un port écrit `_`), en recopiant les fichiers de l'archive de la release sans les recompresser : l'application lit son nom, puis demande sa configuration en HTTPS à `https://<hôte public>/api/v1/public/qs/<code>` (certificat web vérifié normalement). Cela suppose une console joignable publiquement en HTTPS (`--public-url https://…`) : sans elle, le Quick Support macOS n'est pas proposé. Le bundle (`packaging/macos/build-qs-app.sh`) est signé ad hoc, ou Developer ID et notarisé quand les secrets existent : le nom n'entrant ni dans la signature ni dans le ticket de notarisation, les deux restent valides.

### Côté serveur

- **Fichiers de base** : `--packages-dir` (`CREAMOTE_PACKAGES_DIR`, par défaut `<data-dir>/packages`) contient les fichiers de la release (`creamote-host-<v>-x64.msi`, `creamote-host-<v>.pkg`, `creamote-host-<v>-linux-x64`…). `creamote-server packages fetch [--version X]` les télécharge depuis la release GitHub et vérifie `SHA256SUMS`. Le serveur ne génère que ce qui est présent.
- **Package de déploiement** (table `deploy_packages`) : entité, parc, nom, jeton d'enrôlement multi-usage dédié, secret de lien, expiration facultative, révocation. Le jeton est gardé en clair (il est réembarqué à chaque téléchargement ; le lien donne de toute façon le même pouvoir). Révoquer le package supprime son jeton : les installeurs déjà téléchargés n'enrôlent plus de machine, celles déjà enrôlées ne sont pas touchées.
- **Package Quick Support** (table `support_packages`) : entité, nom affiché, code public, révocation. Les sessions Quick Support connectées apparaissent dans la console de l'organisation (ID, nom de la machine, utilisateur, depuis quand) et seuls ses techniciens y obtiennent un ticket : le Quick Support exige un ticket signé par le serveur **et** le consentement de l'utilisateur.
- **Liens publics**, sans authentification, hors `/api` authentifiée : `/dl/<secret>` (page qui détecte l'OS et propose les fichiers) et `/dl/<secret>/<fichier>` (fichier personnalisé, généré à la volée et mis en cache). Limitation de débit par IP, journal d'audit de chaque génération.
- **Console** : sur l'entité, onglet « Déploiement » (choisir le parc → créer un package → liens par OS, commandes de déploiement de masse existantes avec le jeton du package) et onglet « Quick Support » (créer, copier le lien public, révoquer ; liste des sessions en cours).

### Quick Support (étape 2)

- L'exécutable Quick Support est **le binaire du host** (`creamote-qs-<v>-windows-x64.exe`, `creamote-qs-<v>-linux-x86_64` dans la release). Lancé sans option, s'il porte une étiquette avec `support_code`, il passe en mode Quick Support : identité éphémère (nouvel ID à chaque lancement, rien n'est écrit), fenêtre native avec l'ID (sa fermeture arrête le programme), console Windows détachée si le programme a été lancé par un double-clic.
- Protocole : après l'enregistrement, `SupportRequest { code, name, user }` ; le serveur vérifie le package et rend la clé des tickets (`SupportResponse`). Le Quick Support l'épingle comme un host enrôlé : une session exige un ticket de l'organisation, **et** le consentement de l'utilisateur présent même si le ticket accorde `unattended`.
- Le serveur garde les sessions Quick Support en mémoire (elles disparaissent avec la connexion) ; `POST /tickets` les trouve par leur ID, avec les permissions de l'utilisateur sur le parc du package. Révoquer le package ferme ses sessions côté serveur et refuse les exécutables déjà téléchargés.

## Étapes (une PR chacune)

1. **Packages de déploiement managé** : `creamote-tag`, `configure --from-package`, postinstall `.pkg`, MSI personnalisé, script d'installation Linux généré, tables + API + liens publics + console.
2. **Quick Support Windows et Linux** : mode `--quick-support` du host (fenêtre native avec l'ID et l'organisation, quitte à la fermeture, sans service), exécutables dans la release, packages QS côté serveur, sessions QS dans la console, ticket obligatoire.
3. **Quick Support macOS** : bundle `.app` dans la release, lecture du nom et configuration en HTTPS.

## Alternatives écartées

- **Recompiler ou re-signer côté serveur** : impose une chaîne de compilation ou les clés de signature sur le serveur ; la notarisation Apple est impossible hors des outils Apple.
- **Configuration dans le nom de fichier** (partout) : les navigateurs renomment (`(1)`), la longueur est limitée et l'empreinte du serveur ne tient pas ; gardé seulement pour le `.app` macOS, où rien d'autre n'est possible.
- **Fichier `host.conf` à côté de l'installeur dans un `.zip`** : fragile (l'utilisateur lance l'installeur depuis l'archive), et impossible pour le Quick Support macOS (App Translocation).
- **Transformations MSI (`.mst`)** : parfaites pour GPO/Intune (déjà possibles avec les propriétés), mais pas pour un double-clic.

## Suite

- MSI signé : remplacer le MSI personnalisé par un petit amorceur `.exe` étiqueté (signature conservée) qui lance le MSI avec les propriétés.
- `.pkg` signé Developer ID : vérifier sur macOS que l'étiquette finale n'altère pas `pkgutil --check-signature` (attendu : non).
