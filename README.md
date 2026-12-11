# OpenSuite-rs

Portage en Rust d'[Open Suite](https://github.com/open-web-security/open-suite), l'atelier
libre de test de sécurité web « proxy-first ». Un seul binaire, sans Java ni JVM :
un proxy d'interception HTTP/HTTPS, une interface web locale, et un scanner dont
les contrôles sont écrits en Rust.

> ⚠️ N'utilisez cet outil que sur des applications pour lesquelles vous disposez
> d'une autorisation écrite. L'audit actif envoie de vraies charges d'attaque.

## Ce qui est porté

| Outil Open Suite | OpenSuite-rs | Notes |
|---|---|---|
| Proxy (écoute, CA, interception) | ✅ | HTTP/1.1, HTTPS par CONNECT avec certificat par hôte (SNI), keep-alive, chunked, WebSocket relayé |
| Règles d'interception | ✅ | Même vocabulaire : domaine, IP, protocole, méthode, URL, extension, cookie, en-tête, corps, paramètres, code, type, titre ; chaîne ET/OU |
| Correspondance et remplacement | ✅ | En-tête, corps, première ligne ; regex ou littéral |
| TLS pass-through | ✅ | Regex d'hôtes tunnelés sans déchiffrement |
| Historique HTTP | ✅ | Filtres texte/regex, périmètre, statiques, statuts ; surlignage, commentaires |
| Cible : plan du site et périmètre | ✅ | Arbre hôte/chemins, règles préfixe (+ sous-domaines) ou avancées (protocole/hôte/port/fichier) |
| Répéteur | ✅ | Onglets, historique précédent/suivant, mise à jour de Content-Length, copie en curl |
| Décodeur | ✅ | URL, HTML, Base64, Base64url, hexa, octal, binaire, gzip, deflate, brotli ; MD5/SHA-1/SHA-2 ; décodage intelligent multicouche |
| Comparateur | ✅ | Diff LCS par mots ou par octets, plafonné pour les grosses réponses |
| Journal (Logger) | ✅ | Tout ce qu'envoient proxy, répéteur, exploration et scanner |
| Scanner | ✅ | Contrôles 100 % Rust (pas de moteur ZAP), voir plus bas |
| Projet | ✅ | Fichier JSON : historique, problèmes, configuration, onglets ; sauvegarde auto |
| Rapport | ✅ | HTML et JSON |
| Intruder, Sequencer, Collaborator, Race, Extensions, HTTP/2 | ❌ | Pas encore portés |

## Installation

```sh
git clone https://github.com/darkw0lf/opensuite
cd opensuite
cargo build --release
./target/release/opensuite
```

Ou avec Docker :

```sh
docker build -t opensuite .
docker run --rm -it -p 127.0.0.1:8080:8080 -p 127.0.0.1:8090:8090 -v opensuite:/data opensuite
```

## Utilisation

```sh
opensuite --project ~/pentests/client.opensuite.json
```

Au démarrage, le terminal affiche :

```
  Proxy      : http://127.0.0.1:8080  (certificat CA : http://opensuite/ via le proxy)
  Interface  : http://127.0.0.1:8090/#token=3f9c…
```

1. Ouvrez l'adresse **Interface** (elle contient le jeton d'API).
2. Réglez le navigateur de test sur le proxy `127.0.0.1:8080`.
3. Installez la CA : visitez `http://opensuite/` à travers le proxy, ou
   Paramètres → Certificat de la CA. Elle est générée au premier lancement dans
   `~/.local/share/opensuite-rs/` (clé en droits 600). `opensuite ca --out ca.pem`
   l'exporte en ligne de commande.

| Option | Défaut | Rôle |
|---|---|---|
| `--proxy` | `127.0.0.1:8080` | Écoute du proxy |
| `--ui` | `127.0.0.1:8090` | Écoute de l'interface (boucle locale imposée, sauf `--allow-remote-ui`) |
| `--project` | — | Fichier de projet chargé au démarrage, enregistré chaque minute et à l'arrêt |
| `--token` | aléatoire | Jeton d'API fixe (variable `OPENSUITE_TOKEN`) |
| `--data-dir` | `~/.local/share/opensuite-rs` | CA et données (variable `OPENSUITE_DATA`) |

## Scanner

Le scan explore la cible (liens, redirections, formulaires) dans le périmètre,
puis audite chaque requête qui a des paramètres (URL, corps urlencodé, JSON,
cookies en option). Quatre configurations, comme l'original : **Légère**,
**Rapide**, **Équilibrée**, **Approfondie** — elles changent la profondeur
d'exploration et le nombre de variantes de charges, pas la liste des contrôles.

**Contrôles actifs** : XSS réfléchi, injection SQL (par erreur et booléenne),
traversée de répertoires, injection de template (SSTI), injection de commande,
redirection ouverte, injection CRLF.

**Contrôles passifs** (sur tout le trafic, sans rien envoyer) : HSTS, anti-clickjacking,
CSP, X-Content-Type-Options, divulgation de versions, attributs des cookies,
CORS permissif, messages d'erreur et traces de pile, listage de répertoire,
IP privées, mot de passe en clair ou dans l'URL, Basic sur HTTP, contenu mixte,
JWT `alg: none` ou dans l'URL.

Un audit ciblé se lance aussi depuis l'historique (clic droit → *Lancer un audit
actif*) ou depuis le répéteur.

### En CI (DevSecOps)

```sh
opensuite scan https://staging.exemple.fr/ --tier fast \
  -H "Cookie: session=…" --html rapport.html --json rapport.json --fail-on high
```

Le code de sortie vaut `2` si un problème atteint la sévérité de `--fail-on`
(`high`, `medium`, `low`, `info`, `never`), ce qui permet de bloquer un pipeline.

## Sécurité de l'interface

L'interface et son API n'écoutent que sur la boucle locale. Chaque appel exige le
jeton tiré au lancement (en-tête `X-Suite-Token`) et un en-tête `Host` local : une
page web ouverte dans le navigateur ne peut donc pas piloter la suite (CSRF,
DNS rebinding). Les réponses de l'interface portent une CSP stricte et
`frame-ancestors 'none'` ; le rendu des réponses interceptées se fait dans une
iframe `sandbox` sans script.

Le proxy ne vérifie pas les certificats des serveurs cibles, comme tout proxy de
test : il doit pouvoir joindre des cibles auto-signées.

## Architecture

```
src/
  main.rs       CLI : run (proxy + interface), scan (sans interface), ca
  proxy.rs      écoute, CONNECT, MITM TLS (SNI), interception, WebSocket
  ca.rs         CA et certificats par hôte (rcgen + rustls)
  client.rs     envoi brut vers la cible (TCP/TLS), utilisé par tous les outils
  http.rs       messages HTTP bruts : lecture, chunked, en-têtes, paramètres
  rules.rs      règles d'interception, correspondance et remplacement
  scope.rs      périmètre
  state.rs      historique, problèmes, configuration, projet
  decoder.rs    décodeur et hachages
  comparer.rs   diff LCS
  scanner/      exploration, contrôles actifs et passifs
  report.rs     rapport HTML
  api.rs        API JSON + flux d'événements (SSE)
ui/index.html   interface web (HTML/JS sans dépendance, embarquée dans le binaire)
```

Les messages sont conservés octet pour octet, comme dans l'original : le
répéteur et l'interception peuvent envoyer des requêtes volontairement malformées.

## Tests

```sh
cargo test
```

## Licence et crédits

GNU AGPL v3.0, comme Open Suite dont ce projet est un travail dérivé.
Open Suite est développé par ses [contributeurs](https://github.com/open-web-security/open-suite/blob/main/CONTRIBUTORS.md).
Portage Rust : Pascal Sené — [etichack.com](https://etichack.com).
