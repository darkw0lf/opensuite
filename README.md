# OpenSuite-rs

Portage en Rust d'[Open Suite](https://github.com/open-web-security/open-suite), l'atelier
libre de test de sécurité web « proxy-first ». Un seul binaire, sans Java ni JVM :
un proxy d'interception HTTP/1.1 **et HTTP/2**, une interface locale (dans une
**fenêtre d'application** ou un navigateur), et un scanner dont les contrôles
sont écrits en Rust — avec l'Intruder, le Sequencer, le Collaborator (hors-bande),
le Race et un moteur d'extensions scriptables.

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
| **Collaborator** | ✅ | Serveur hors-bande HTTP + DNS wildcard (A/ANY/SOA), payloads à jeton unique, corrélation, et contrôle SSRF/aveugle intégré au scanner |
| **Race** | ✅ | Single-packet HTTP/2 (attaque single-packet de Kettle), synchronisation dernier octet (HTTP/1.1), mode parallèle |
| **Extensions** | ✅ | Scripts Rhai : `process_request`, `process_response`, `passive_check` ; bac à sable sans fichier ni réseau |
| **HTTP/2** | ✅ | Interception ALPN `h2` côté navigateur **et** HTTP/2 amont optionnel vers la cible |
| **HTTP/3** | ✅ | Rétrogradation par retrait d'`Alt-Svc` pour garder le trafic interceptable (voir ci-dessous) |

## Installation

### Binaires pré-compilés

Chaque version publie, pour Linux, macOS et Windows, deux exécutables :

- `opensuite` (`.exe` sous Windows) — version **console** (sous-commandes `run`,
  `scan`, `ca`).
- `opensuite-gui` (`opensuite-gui.exe` sous Windows) — version **graphique** :
  double-cliquez, l'interface s'ouvre dans sa propre fenêtre. Sous Windows cet
  `.exe` est compilé pour le sous-système « windows », donc **aucune console**
  n'apparaît.

Et pour Linux, un **AppImage** : un fichier unique, exécutable sans installation.

```sh
chmod +x OpenSuite-rs-x86_64.AppImage
./OpenSuite-rs-x86_64.AppImage          # ouvre la fenêtre de l'application
./OpenSuite-rs-x86_64.AppImage scan …   # les sous-commandes fonctionnent aussi
```

L'AppImage requiert une glibc ≥ 2.35 (publié depuis Ubuntu 22.04) et, pour la
fenêtre, un navigateur Chromium présent sur la machine (Edge/Chrome/Brave/
Chromium) ; sinon il bascule sur le navigateur par défaut.

### Compilation depuis les sources

```sh
git clone https://github.com/darkw0lf/opensuite
cd opensuite
cargo build --release
./target/release/opensuite            # ou opensuite-gui pour la fenêtre
```

Construire l'AppImage soi-même :

```sh
bash packaging/appimage/build-appimage.sh   # produit OpenSuite-rs-x86_64.AppImage
```

Ou avec Docker :

```sh
docker build -t opensuite .
docker run --rm -it -p 127.0.0.1:8080:8080 -p 127.0.0.1:8090:8090 -v opensuite:/data opensuite
```

## Utilisation

### Version graphique (fenêtre d'application)

```sh
opensuite gui
```

C'est aussi ce qui se lance au **double-clic** sur l'exécutable (aucun argument).
L'interface s'ouvre alors dans sa **propre fenêtre d'application** — pas un onglet
de navigateur avec un jeton à coller. En coulisses, OpenSuite-rs démarre le
serveur sur un port local aléatoire, puis ouvre un navigateur Chromium (Edge,
Chrome, Brave, Chromium) en mode `--app` avec un profil isolé : la fenêtre n'a ni
onglets ni barre d'adresse et a sa propre icône dans la barre des tâches. Fermer
la fenêtre arrête l'application. Aucun composant natif lourd à installer (pas de
WebView2 SDK ni de GTK) ; sur Windows, Edge est toujours présent.

Si aucun navigateur compatible n'est trouvé, l'interface s'ouvre dans le
navigateur par défaut. Pour forcer un navigateur précis :
`OPENSUITE_BROWSER=/chemin/vers/navigateur opensuite gui`.

### Version terminal (serveur + URL)

```sh
opensuite run --project ~/pentests/client.opensuite.json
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
ou tout lookup DNS reçu est journalisé et corrélé à son jeton.

Le serveur DNS répond en **wildcard** : il résout n'importe quel
`<jeton>.<domaine>` vers l'IP configurée (enregistrement A), répond aussi aux
requêtes SOA de l'apex, laisse les autres types en NOERROR, et journalise chaque
lookup avec son jeton — ce qui capte les exfiltrations purement DNS.

**Détection SSRF automatique.** Quand le Collaborator est activé, le scanner
plante l'adresse du serveur dans les paramètres qui ressemblent à des URL et dans
les en-têtes propices (`Referer`, `X-Forwarded-Host`, `X-Forwarded-For`,
`True-Client-IP`, `X-Real-IP`). Si la cible rappelle ensuite le serveur, un
corrélateur transforme l'interaction en problème « Interaction hors-bande (SSRF /
injection aveugle) » (CWE-918), en indiquant le vecteur exact.

### Déploiement public

Pour un vrai test hors-bande sur Internet, le serveur doit être joignable
publiquement. Avec le schéma par sous-domaine :

1. Louez un VPS avec une IP publique fixe (`203.0.113.9` par ex.) et un domaine
   dédié, par ex. `oob.exemple.fr`.
2. Chez le registraire/hébergeur DNS du domaine parent, **déléguez** la zone à ce
   serveur : un enregistrement `NS` `oob.exemple.fr → ns.oob.exemple.fr` et un
   `A` de collage `ns.oob.exemple.fr → 203.0.113.9`.
3. Sur le VPS, lancez OpenSuite-rs en liant les ports publics (53/UDP pour le DNS
   nécessite les privilèges root ou `setcap cap_net_bind_service`) :

   ```sh
   opensuite --allow-remote-ui \
     # puis, dans l'onglet Collaborator ou via l'API :
     #   domaine      = oob.exemple.fr
     #   écoute HTTP  = 0.0.0.0:80
     #   écoute DNS   = 0.0.0.0:53
     #   IP réponse   = 203.0.113.9
   ```

   En CI, tout se passe en ligne de commande :

   ```sh
   opensuite scan https://cible.fr/ \
     --collab-domain oob.exemple.fr --collab-dns 0.0.0.0:53 \
     --collab-http 0.0.0.0:80 --collab-answer-ip 203.0.113.9
   ```

Lancé en local (sans domaine), le Collaborator fonctionne toujours pour tout ce
qui peut atteindre son adresse d'écoute — pratique pour tester une SSRF vers la
boucle locale ou le réseau interne.

## Race

Test de conditions de course, trois modes :

- **Single-packet (HTTP/2)** — l'attaque single-packet de James Kettle. Toutes
  les requêtes passent sur **une** connexion HTTP/2 ; chacune est envoyée en
  entier sauf sa dernière trame, puis toutes les trames finales sont libérées
  ensemble et regroupées dans **un seul segment TCP**. Le serveur les reçoit donc
  sans quasiment aucune gigue entre elles — bien plus serré que tout ce que
  permet HTTP/1.1. Toutes les requêtes doivent viser le même hôte, et le serveur
  doit parler HTTP/2 (ALPN `h2` en HTTPS). C'est le mode à privilégier.
- **Synchronisation dernier octet (HTTP/1.1)** — ouvre toutes les connexions,
  envoie tout sauf le dernier octet de chaque requête, puis libère le dernier
  octet de toutes ensemble via une barrière.
- **Parallèle** — tire toutes les requêtes d'un coup.

Les écarts de statut ou de longueur entre réponses signalent une course exploitable.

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

## HTTP/2 amont et HTTP/3

- **HTTP/2 amont** : option *HTTP/2 amont* (Paramètres). Quand elle est active et
  que le serveur cible propose `h2` (ALPN), le proxy lui parle en HTTP/2 ;
  sinon il reste en HTTP/1.1. Désactivée par défaut, car le HTTP/1.1 préserve la
  requête **octet par octet** (utile pour envoyer des requêtes volontairement
  malformées). Le mode Race single-packet parle lui aussi HTTP/2 à la cible.
- **HTTP/3 (QUIC)** : comme les proxys d'interception du marché, Open Suite ne
  fait pas de MITM direct du HTTP/3 (QUIC/UDP n'est pas tunnelable via `CONNECT`).
  À la place, l'option *HTTP/3 (QUIC)* retire l'en-tête **`Alt-Svc`** des
  réponses (activée par défaut) : le client ne bascule pas en HTTP/3 derrière le
  proxy et tout le trafic reste **interceptable** en HTTP/1.1 ou HTTP/2.

## Limites

- **Collaborator** : le logiciel gère le domaine wildcard et le DNS ; l'IP
  publique, le VPS et la délégation DNS du domaine restent à votre charge (voir
  « Déploiement public »).
- **Non encore portés** : la récupération depuis une origine **uniquement**
  HTTP/3 (rare — ces serveurs offrent aussi h2), l'enregistrement/rejeu de macros
  de session, et un magasin d'extensions pré-faites.

## Support de cours

Un support de formation complet (concepts + 12 TP, ~1 journée) accompagne le
projet dans [`docs/`](docs/) : le [cours](docs/cours-open-suite.md), les
[diapositives Marp](docs/diapositives-open-suite.md) et une
[cible vulnérable](docs/lab/) pour les travaux pratiques.

## Tests

```sh
cargo test
```

## Licence et crédits

GNU AGPL v3.0, comme Open Suite dont ce projet est un travail dérivé.
Open Suite est développé par ses [contributeurs](https://github.com/open-web-security/open-suite/blob/main/CONTRIBUTORS.md).
Portage Rust : Pascal Sené — [etichack.com](https://etichack.com).
