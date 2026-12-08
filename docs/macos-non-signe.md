# Ouvrir Creamote sur macOS sans signature Apple

Tant que le projet n'a pas de certificat **Developer ID** Apple, les paquets macOS de la release (`Creamote_<v>_universal.dmg` pour le client, `creamote-host-<v>-macos.pkg` pour le host, `creamote-cli-<v>-macos.zip`) sont signés *ad hoc* et **non notarisés**. Ils fonctionnent normalement, mais Gatekeeper refuse de les ouvrir au premier lancement (« Apple ne peut pas vérifier que … ne contient pas de logiciel malveillant »).

Vérifiez d'abord l'empreinte du fichier téléchargé avec `SHA256SUMS`, joint à la release :

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
```

## Client (`.dmg`)

1. Ouvrez le `.dmg` et glissez **Creamote** dans **Applications**.
2. Lancez Creamote une première fois : macOS le bloque. Fermez le message.
3. Ouvrez **Réglages Système > Confidentialité et sécurité**, descendez jusqu'à « Creamote a été bloqué » et cliquez sur **Ouvrir quand même**, puis confirmez avec votre mot de passe.

Jusqu'à macOS 14, un clic droit (ou Contrôle-clic) sur l'app puis **Ouvrir** suffit. Depuis macOS 15 (Sequoia), seul le passage par les Réglages Système fonctionne.

En ligne de commande, retirer l'attribut de quarantaine produit le même effet :

```sh
xattr -dr com.apple.quarantine /Applications/Creamote.app
```

## Host (`.pkg`)

Même démarche : double-cliquez sur le `.pkg`, fermez l'avertissement, puis **Réglages Système > Confidentialité et sécurité > Ouvrir quand même**. Ou bien, dans le Terminal, l'installeur en ligne de commande ne passe pas par Gatekeeper :

```sh
sudo installer -pkg creamote-host-<v>-macos.pkg -target /
```

## Quick Support (`.zip`)

Le programme d'assistance téléchargé depuis le lien Quick Support d'une organisation : ouvrez l'archive, faites un clic droit sur **Creamote Support […]** puis **Ouvrir** (ou **Réglages Système > Confidentialité et sécurité > Ouvrir quand même**). Autorisez ensuite **Enregistrement de l'écran** (et **Accessibilité** pour que le technicien puisse contrôler) dans **Confidentialité et sécurité**, puis relancez l'application. Ne renommez pas l'application : son nom contient le code de l'organisation.

## CLI (`.zip`)

```sh
xattr -d com.apple.quarantine creamote-cli
```

## Limites sans Developer ID

- **Autorisations à refaire après chaque mise à jour** : macOS rattache « Enregistrement de l'écran » et « Accessibilité » à la signature exacte du binaire. Une signature ad hoc change à chaque version : après une mise à jour, réactivez le host dans Réglages Système > Confidentialité et sécurité (retirez l'ancienne entrée si elle reste cochée sans effet).
- **Déploiement MDM** : les profils PPPC qui pré-autorisent le host exigent une signature Developer ID stable ; sans elle, les autorisations se donnent à la main sur chaque Mac.

Dès que les secrets Apple sont configurés (voir [release.md](release.md#macos--developer-id-et-notarisation)), le workflow signe et notarise automatiquement et ces étapes deviennent inutiles.
