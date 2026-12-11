# OpenSuite-rs

Portage en Rust d'[Open Suite](https://github.com/open-web-security/open-suite), l'atelier
libre de test de sécurité web « proxy-first ». Un seul binaire, sans Java ni JVM :
un proxy d'interception HTTP/1.1 **et HTTP/2**, une interface web locale, et un
scanner dont les contrôles sont écrits en Rust — avec l'Intruder, le Sequencer,
le Collaborator (hors-bande), le Race et un moteur d'extensions scriptables.

> ⚠️ N'utilisez cet outil que sur des applications pour lesquelles vous disposez
> d'une autorisation écrite. L'audit actif envoie de vraies charges d'attaque.

## Ce qui est porté

| Outil Open Suite | OpenSuite-rs | Notes |
|---|---|---|
| Proxy (écoute, CA, interception) | ✅ | HTTP/1.1 et HTTP/2, HTTPS par CONNECT avec certificat par hôte (SNI), keep-alive, chunked, WebSocket relayé |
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
| Projet | ✅ | Fichier JSON : historique, problèmes, configuration, onglets, extensions ; sauvegarde auto |
| Rapport | ✅ | HTML et JSON |
| **Intruder** | ✅ | Sniper, Battering ram, Pitchfork, Cluster bomb ; positions `§`, jeux (liste/nombres/force brute), traitement, grep-match et grep-extract |
| **Sequencer** | ✅ | Capture live ou jetons collés ; entropie de Shannon par position, bits effectifs, doublons |
| **Collaborator** | ✅ | Serveur d'interactions hors-bande HTTP + DNS, payloads à jeton unique, corrélation |
| **Race** | ✅ | Synchronisation dernier octet (HTTP/1.1) et mode parallèle |
| **Extensions** | ✅ | Scripts Rhai : `process_request`, `process_response`, `passive_check` ; bac à sable sans fichier ni réseau |
| **HTTP/2** | ✅ | Interception via ALPN `h2` côté navigateur, hop amont en HTTP/1.1 |
| Intruder (clustering live), Collaborator public hébergé, HTTP/2 amont | ⚠️ | Voir « Limites » |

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

## Intruder

Fuzzing par payloads. On marque les points d'insertion dans une requête modèle
en entourant chaque valeur de deux `§` (bouton *Marquer § la sélection*), puis on
choisit un type d'attaque :

- **Sniper** — un jeu, un point à la fois (les autres gardent leur valeur) ;
- **Battering ram** — un jeu, le même payload dans tous les points ;
- **Pitchfork** — un jeu par point, avancés en parallèle ;
- **Cluster bomb** — un jeu par point, toutes les combinaisons.

Les jeux de payloads sont des listes, des plages de nombres ou de la force brute
(alphabet + longueur). Un traitement optionnel les transforme (URL-encode,
Base64, casse, préfixe/suffixe). Chaque réponse est mesurée (statut, longueur,
mots, temps) et passée au crible de *grep-match* (chaînes repérées) et
*grep-extract* (regex de capture). Un résultat se renvoie au répéteur.

## Sequencer

Analyse de l'aléa des jetons de session. On capture des jetons en répétant une
requête et en extrayant une valeur (cookie, en-tête ou groupe de regex), ou on
colle une liste. Le rapport donne l'entropie de Shannon par position, une
estimation des **bits effectifs**, l'alphabet, les doublons et la distribution
des longueurs. L'entropie par position est présentée comme une borne supérieure
de l'aléa réel — l'outil ne prétend pas à une « note de qualité » unique qui
donnerait une fausse certitude.

## Collaborator

Serveur d'interactions hors-bande, pour les vulnérabilités aveugles (SSRF, XXE,
injections aveugles). Il génère des payloads à jeton unique
(`http://<jeton>.<domaine>/` ou `http://<domaine>/<jeton>`) ; toute requête HTTP
ou tout lookup DNS reçu est journalisé et corrélé à son jeton. Pour un vrai test
hors-bande, le serveur doit être joignable publiquement, et pour le schéma par
sous-domaine il faut un domaine en wildcard DNS pointant vers lui ; en local il
capte tout ce qui atteint son adresse d'écoute.

## Race

Test de conditions de course. Le mode **synchronisation dernier octet** ouvre
toutes les connexions, envoie tout sauf le dernier octet de chaque requête, puis
libère le dernier octet de toutes ensemble (la méthode HTTP/1.1 pour réduire
l'écart entre requêtes). Le mode **parallèle** tire toutes les requêtes d'un
coup. Les écarts de statut ou de longueur signalent une course exploitable.

## Extensions

Scripts en langage [Rhai](https://rhai.rs). Un script définit un ou plusieurs
hooks, tous optionnels :

```rust
fn process_request(raw)  { http_set_header(raw, "X-Test", "1") }
fn process_response(raw) { raw }
fn passive_check(req, resp) {
    let issues = [];
    if http_header(resp, "Server").contains("/") {
        issues.push(#{ name: "Version serveur", severity: "Low", detail: "…" });
    }
    issues
}
```

`raw` est le message HTTP entier sous forme de chaîne (un octet par caractère).
Les scripts disposent d'une petite bibliothèque HTTP/encodage
(`http_header`, `http_set_header`, `http_body`, `http_set_body`, `url_encode`,
`base64_encode`, `md5`, `sha256`…) et de **rien d'autre** : Rhai n'a aucun accès
fichier, réseau ou système, et chaque exécution est bornée en opérations, durée
et mémoire — un script fautif ne peut pas bloquer le proxy.

## HTTP/2

Quand un navigateur négocie `h2` sur la connexion TLS interceptée, OpenSuite-rs
termine la connexion HTTP/2, transforme chaque flux en requête HTTP/1.1 brute et
la fait passer par le **même pipeline** que le trafic HTTP/1.1 (règles,
extensions, interception, amont, historique, analyse passive). Le hop amont est
en HTTP/1.1, que presque tous les serveurs acceptent aussi ; ce que le navigateur
parle — et ce que le testeur voit et édite — est bien du HTTP/2. L'historique
marque ces échanges dans la colonne *Proto*. Le réglage se désactive dans
*Paramètres → HTTP/2*.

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
  intruder.rs   positions §, types d'attaque, jeux de payloads, grep
  sequencer.rs  capture et analyse d'entropie des jetons
  collaborator.rs  serveur d'interactions hors-bande (HTTP + DNS minimal)
  race.rs       attaques par concurrence (dernier octet, parallèle)
  extensions.rs moteur de scripts Rhai et bibliothèque HTTP exposée
  h2proxy.rs    terminaison HTTP/2 côté navigateur, pontée vers le pipeline
  report.rs     rapport HTML
  api.rs        API JSON + flux d'événements (SSE)
ui/index.html   interface web (HTML/JS sans dépendance, embarquée dans le binaire)
```

Les messages sont conservés octet pour octet, comme dans l'original : le
répéteur et l'interception peuvent envoyer des requêtes volontairement malformées.

## Limites

- **HTTP/2 amont** : le hop vers le serveur cible reste en HTTP/1.1 (le
  navigateur, lui, parle bien HTTP/2 au proxy). Un hop amont en h2 reste à faire.
- **Collaborator** : le serveur est fourni, mais l'hébergement public et le
  domaine wildcard DNS sont à votre charge.
- **Non encore portés** : HTTP/3/QUIC, l'enregistrement/rejeu de macros de
  session, et un magasin d'extensions pré-faites.

## Tests

```sh
cargo test
```

## Licence et crédits

GNU AGPL v3.0, comme Open Suite dont ce projet est un travail dérivé.
Open Suite est développé par ses [contributeurs](https://github.com/open-web-security/open-suite/blob/main/CONTRIBUTORS.md).
Portage Rust : Pascal Sené — [etichack.com](https://etichack.com).
