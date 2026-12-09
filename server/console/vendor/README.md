# Bibliothèques tierces de la console

Copiées telles quelles depuis npm (sans les cartes de sources), servies par le
serveur avec la console :

| Fichier | Paquet | Version | Licence |
| --- | --- | --- | --- |
| `xterm.mjs`, `xterm.css` | `@xterm/xterm` | 6.0.0 | MIT (`LICENSE-xterm.txt`) |
| `addon-fit.mjs` | `@xterm/addon-fit` | 0.11.0 | MIT (`LICENSE-xterm.txt`) |

Mise à jour : `npm pack @xterm/xterm@<version>`, copier `lib/xterm.mjs` et
`css/xterm.css`, retirer la ligne `sourceMappingURL`.
