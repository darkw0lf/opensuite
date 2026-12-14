# Open Suite — Test de sécurité web avec un proxy d'interception

**Support de cours — niveau approfondi, ~1 journée**
Concepts + travaux pratiques · Pascal Sené — [etichack.com](https://etichack.com)

---

## Avertissement légal et déontologique

Les techniques enseignées ici ne doivent être employées que sur des systèmes
dont vous êtes propriétaire **ou** pour lesquels vous disposez d'une
**autorisation écrite** (mandat de test d'intrusion, convention, programme de
bug bounty). Tester une application sans autorisation est un délit (en France,
art. 323-1 et suivants du Code pénal). Tous les travaux pratiques de ce cours se
font sur un **labo local** fourni avec le support (`docs/lab/`), sur votre propre
machine.

## Objectifs pédagogiques

À l'issue de la journée, le stagiaire sait :

- expliquer le rôle d'un **proxy d'interception** dans un test de sécurité web ;
- installer et configurer Open Suite, y compris l'interception **HTTPS** ;
- définir un **périmètre** et intercepter/modifier des requêtes à la volée ;
- rejouer et modifier des requêtes (**Repeater**), encoder/décoder des données
  (**Decoder**), comparer des réponses (**Comparer**) ;
- lancer un **scan** (passif et actif) et interpréter les problèmes remontés ;
- mener une attaque par **fuzzing** (Intruder), analyser l'aléa d'un jeton
  (Sequencer), détecter une faille **hors-bande / SSRF** (Collaborator) ;
- exploiter une **condition de course** (Race), étendre l'outil (**Extensions**) ;
- structurer une démarche de test et produire un **rapport**.

## Prérequis

- Bases HTTP (méthodes, en-têtes, codes de statut, cookies).
- Notions de ligne de commande.
- Aucune connaissance préalable de l'outil n'est requise.

## Matériel

- Un poste Linux, macOS ou Windows.
- Open Suite (binaire, AppImage, ou compilé — voir le README du projet).
- Python 3 pour le labo cible.
- Un navigateur (Chromium/Edge/Firefox) pour le trafic de test.

## Déroulé de la journée

| Horaire | Séquence |
|---|---|
| 09:00 | Partie 1 — Fondamentaux : proxy-first, installation, prise en main (TP 1) |
| 10:30 | Partie 2 — Outils manuels : Proxy, Cible, Repeater, Decoder, Comparer (TP 2-5) |
| 12:30 | Pause déjeuner |
| 14:00 | Partie 3 — Automatisation : Scanner, Intruder, Sequencer (TP 6-8) |
| 15:30 | Partie 3 (suite) : Collaborator, Race, Extensions (TP 9-11) |
| 16:45 | Partie 4 — Méthodologie, rapport, CI, questions |

---

# Partie 1 — Fondamentaux

## 1.1 La méthodologie « proxy-first »

Un test de sécurité d'application web consiste à **observer et manipuler** le
dialogue HTTP entre le navigateur et le serveur. L'outil central est un **proxy
d'interception** : il se place entre le navigateur et le serveur, voit passer
toutes les requêtes et réponses, et permet de les **lire, modifier, rejouer et
attaquer**.

```
Navigateur  ⇄  [ Open Suite : proxy ]  ⇄  Serveur cible
                     │
                     └─ historique, interception, scanner, repeater, intruder…
```

Tout le reste (scanner, répéteur, intruder…) s'appuie sur ce flux capturé.
D'où le terme **proxy-first** : on configure d'abord le proxy, puis on navigue
normalement dans l'application ; l'outil enregistre la surface d'attaque, et on
travaille ensuite sur ce qui a été capturé.

Open Suite est un atelier libre (licence AGPL-3.0). **OpenSuite-rs** en est le
portage en Rust : un seul binaire, sans Java, avec un proxy HTTP/1.1 et HTTP/2,
une interface locale (fenêtre d'application ou navigateur) et un scanner dont
les contrôles sont écrits en Rust.

## 1.2 Architecture et installation

Open Suite se lance de trois façons :

- **Version graphique** : `opensuite gui` (ou double-clic sur `opensuite-gui`).
  L'interface s'ouvre dans sa propre **fenêtre d'application**.
- **Version terminal** : `opensuite run` — démarre le serveur et affiche l'URL
  de l'interface à ouvrir dans un navigateur.
- **Sans interface (CI)** : `opensuite scan <url>` — crawl + audit automatique,
  rapport, code de sortie.

Deux ports par défaut :

- **8080** — le *proxy* (c'est lui que le navigateur de test utilise) ;
- **8090** — l'*interface* web locale (tableau de bord, outils).

Les données (autorité de certification, projets) sont stockées dans un dossier
utilisateur (`~/.local/share/opensuite-rs/` sous Linux).

## 1.3 L'interception HTTPS et la CA

Pour lire le trafic **HTTPS**, le proxy doit déchiffrer le TLS. Il agit en
**« homme du milieu » maîtrisé** : il génère une **autorité de certification
(CA)** à son premier lancement, et forge à la volée un certificat pour chaque
domaine visité. Le navigateur n'accepte ces certificats que si la **CA d'Open
Suite est installée** dans son magasin de confiance.

> C'est le point qui bloque le plus les débutants : sans la CA installée, les
> sites HTTPS afficheront une erreur de certificat.

L'interface présente ses onglets dans cet ordre : **Tableau de bord**, **Cible**,
**Proxy**, **Intruder**, **Répéteur**, **Sequencer**, **Race**, **Décodeur**,
**Comparateur**, **Collaborator**, **Extensions**, **Journal**, **Paramètres**.

### TP 1 — Mise en place (30 min)

1. **Lancer le labo cible** dans un terminal :
   ```sh
   cd docs/lab && python3 cible-vulnerable.py
   ```
   Il écoute sur `http://127.0.0.1:9001/`.
2. **Lancer Open Suite** : `opensuite gui` (ou `run`).
3. **Configurer le navigateur** de test pour utiliser le proxy `127.0.0.1:8080`.
   (Firefox : Paramètres → Réseau → Configuration manuelle ; ou une extension
   de bascule de proxy type FoxyProxy.)
4. **Installer la CA** : à travers le proxy, visitez `http://opensuite/` et
   téléchargez le certificat, puis importez-le dans les autorités de confiance
   du navigateur. Vérifiez qu'un site HTTPS s'ouvre sans erreur.
5. **Générer du trafic** : naviguez sur `http://127.0.0.1:9001/`, cliquez sur
   quelques liens. Observez l'onglet **Proxy → Historique** se remplir.

**Objectif validé** si l'historique montre vos requêtes et que le HTTPS passe
sans alerte.

---

# Partie 2 — Les outils manuels

## 2.1 Proxy : historique et interception

L'onglet **Proxy** a deux usages :

- **Historique** : la liste de tout ce qui transite (méthode, URL, statut,
  longueur, type MIME, titre…). On filtre par texte/regex, par périmètre, on
  masque les fichiers statiques, on surligne et commente les entrées.
- **Interception** : quand elle est active, chaque requête (et/ou réponse) qui
  correspond aux **règles d'interception** est **mise en pause** ; on peut
  l'éditer puis la **transférer** ou l'**abandonner**.

Les **règles d'interception** utilisent un vocabulaire riche (domaine, IP,
protocole, méthode, URL, extension de fichier, cookie, en-tête, corps, nom/valeur
de paramètre, code de réponse, type de contenu, titre de page), combiné en
chaîne ET/OU. Par défaut, les fichiers statiques (images, CSS, JS…) ne sont pas
interceptés.

La **correspondance et remplacement** (match/replace) applique automatiquement
des substitutions sur chaque message : réécrire un en-tête (ex. forcer un
`User-Agent`), retirer la `Content-Security-Policy`, modifier le corps…

### TP 2 — Intercepter et modifier (20 min)

1. Onglet **Proxy** → activer **l'interception des requêtes**.
2. Dans le navigateur, soumettez le formulaire de connexion du labo
   (`/login`, utilisateur/mot de passe quelconques).
3. La requête `POST /login` est retenue. **Modifiez** la valeur du champ `user`
   dans l'éditeur, puis **Transférer**.
4. Vérifiez dans l'historique que c'est bien la valeur modifiée qui est partie.
5. Désactivez l'interception. Ajoutez une règle de **match/replace** qui
   remplace l'`User-Agent` par celui d'un mobile ; rechargez une page et
   confirmez la substitution dans l'historique.

## 2.2 Cible : plan du site et périmètre

L'onglet **Cible** présente le **plan du site** (arborescence hôtes → chemins)
reconstruit à partir du trafic, et le **périmètre** (*scope*).

Le **périmètre** est essentiel : il délimite ce sur quoi on a le droit de
travailler. On y ajoute des règles d'inclusion/exclusion, par préfixe d'URL
(avec ou sans sous-domaines) ou en mode avancé (regex protocole/hôte/port/
fichier). Une fois le périmètre défini, on peut filtrer l'historique, limiter
l'analyse passive et cantonner le scan à ce périmètre.

### TP 3 — Définir le périmètre (10 min)

1. Onglet **Cible** → ajoutez `http://127.0.0.1:9001/` au périmètre (Inclure).
2. Revenez à l'historique et activez le filtre **Périmètre** : seules les
   requêtes vers le labo restent affichées.
3. Dans le plan du site, dépliez l'arborescence et repérez les points d'entrée
   avec paramètres (`/search`, `/user`, `/file`…).

## 2.3 Repeater : rejouer et modifier une requête

Le **Répéteur** rejoue une requête autant de fois qu'on veut, en la modifiant à
chaque envoi — l'outil de base pour **comprendre et exploiter** une faille à la
main. On y accède par clic droit sur une entrée d'historique → *Envoyer au
répéteur*. Il gère plusieurs onglets, un historique précédent/suivant, la mise à
jour automatique du `Content-Length`, et la copie en commande `curl`.

### TP 4 — Injection SQL à la main (25 min)

1. Dans l'historique, clic droit sur `GET /user?id=1` → **Envoyer au répéteur**.
2. Dans le Répéteur, remplacez `id=1` par `id=1'` et **Envoyez** : observez le
   message d'erreur SQL renvoyé (preuve d'injection).
3. Essayez `id=0 OR 1=1` : la réponse liste **tous** les utilisateurs.
4. Allez plus loin : `id=0 UNION SELECT name, role FROM users` pour extraire des
   colonnes. Notez comment chaque envoi affine la compréhension de la requête
   côté serveur.
5. Copiez la requête en `curl` (bouton dédié) — utile pour un rapport ou un PoC.

## 2.4 Decoder : encoder, décoder, hacher

Le **Décodeur** transforme des données : URL, HTML, Base64/Base64url, hexa,
octal, binaire, gzip/deflate/brotli, et hachages MD5/SHA-1/SHA-2. Le **décodage
intelligent** devine et empile automatiquement les couches d'encodage.

### TP 5a — Décoder en cascade (10 min)

1. Onglet **Décodeur**, collez : `JTNDc2NyaXB0JTNF`.
2. Lancez le **décodage intelligent** : l'outil détecte du Base64 puis du
   URL-encoding et révèle `<script>`. Observez la chaîne d'étapes appliquées.

## 2.5 Comparer : différences entre deux réponses

Le **Comparateur** calcule la différence entre deux contenus, mot à mot ou octet
à octet. Indispensable quand une faille se détecte à une **petite variation**
de réponse (longueur, un mot, un champ) entre deux requêtes.

### TP 5b — Vrai/faux d'une injection aveugle (10 min)

1. Depuis l'historique/répéteur, envoyez deux variantes au **Comparateur** :
   la réponse à `id=1 AND 1=1` et celle à `id=1 AND 1=2`.
2. Comparez : visualisez ce qui change entre la condition vraie et fausse —
   c'est le signal exploité par une injection SQL **booléenne**.

---

# Partie 3 — Automatisation et attaques

## 3.1 Scanner

Le **scanner** combine deux familles de contrôles :

- **Contrôles passifs** : analysés sur tout le trafic du périmètre, **sans rien
  envoyer**. Ils détectent : en-têtes de sécurité absents (HSTS, CSP,
  anti-clickjacking, `X-Content-Type-Options`), divulgation de versions,
  attributs de cookies manquants (`Secure`, `HttpOnly`, `SameSite`), CORS
  permissif, messages d'erreur / traces, listage de répertoire, IP internes,
  mot de passe en clair ou dans l'URL, contenu mixte, JWT faibles…
- **Contrôles actifs** : envoient des **charges d'attaque** dans chaque point
  d'injection : XSS réfléchi, injection SQL (par erreur et booléenne), traversée
  de répertoires, injection de template (SSTI), injection de commande,
  redirection ouverte, injection CRLF.

Le scan **explore** d'abord la cible (liens, redirections, formulaires) dans le
périmètre, puis **audite** chaque requête ayant des paramètres. Quatre
intensités règlent la profondeur et le nombre de charges : **Lightweight**,
**Fast**, **Balanced**, **Deep**.

> ⚠️ L'audit actif envoie de vraies attaques : jamais hors périmètre autorisé.

### TP 6 — Scanner le labo (20 min)

1. Onglet **Tableau de bord** → nouveau scan, URL `http://127.0.0.1:9001/`,
   intensité **Balanced**, exploration + audit cochés.
2. Suivez la progression (pages explorées, requêtes, problèmes).
3. Parcourez les problèmes : triez par sévérité, ouvrez une entrée **XSS** et
   une **injection SQL**, lisez le *détail*, la *preuve* et la *remédiation*.
4. Repérez les problèmes **passifs** (cookie sans `HttpOnly`, divulgation de
   version via `Server`/`X-Powered-By`) qui n'ont nécessité aucune attaque.
5. Un faux positif ? Supprimez-le. Un cas à rejouer ? *Envoyer au répéteur*.

## 3.2 Intruder — le fuzzing

L'**Intruder** envoie automatiquement une requête en **variant une ou plusieurs
positions** avec des listes de charges (*payloads*). On marque les positions, on
choisit un **type d'attaque**, un **jeu de charges**, d'éventuels **traitements**
(préfixe, suffixe, encodage, hachage), et des règles de **grep** pour repérer les
réponses intéressantes.

Les quatre types d'attaque :

| Type | Positions | Usage typique |
|---|---|---|
| **Sniper** | 1 jeu, une position à la fois | tester un paramètre avec une liste |
| **Battering ram** | 1 jeu, même valeur partout | même charge dans plusieurs champs |
| **Pitchfork** | N jeux en parallèle | paires corrélées (user+id) |
| **Cluster bomb** | N jeux, produit cartésien | toutes les combinaisons (user×mdp) |

On lit les résultats comme un tableau : statut, longueur, mots, et colonnes
**grep** qui cochent les réponses contenant un motif cherché (une erreur SQL, un
nom d'utilisateur…).

### TP 7 — Fuzzing d'un paramètre (25 min)

1. Depuis `GET /user?id=1`, envoyez à l'**Intruder**.
2. Marquez `id` comme position, type **Sniper**, jeu de charges :
   `1`, `2`, `3`, `1'`, `0 OR 1=1`, `99999`.
3. Ajoutez un **grep-match** sur `error` et sur `alice`.
4. Lancez : repérez la ligne `1'` (statut 500, erreur SQL) et les lignes qui
   renvoient des noms. Triez par longueur pour isoler les réponses anormales.
5. Variante **Cluster bomb** : fuzzez `user` × `pw` sur `POST /login` pour
   illustrer un *credential stuffing* (sans le faire sur un vrai service !).

## 3.3 Sequencer — qualité de l'aléa

Le **Sequencer** mesure l'**entropie** de jetons (identifiants de session,
jetons CSRF…). Un jeton prévisible peut être deviné et mène à l'usurpation de
session. L'outil collecte un grand nombre de jetons et estime l'aléa **position
par position** (entropie de Shannon), puis donne les **bits effectifs** par
rapport au maximum théorique.

### TP 8 — Analyser un cookie (15 min)

1. L'endpoint `/token` du labo pose un cookie `TOKEN` de la forme
   `SESS-xxxxxx a` (préfixe fixe + 6 hexa aléatoires + suffixe fixe).
2. Collectez-en plusieurs (ou collez une liste dans le Sequencer).
3. Analysez : l'outil montre que les positions de préfixe/suffixe ont une
   entropie **nulle** et que seules 6 positions sont aléatoires → l'entropie
   effective est bien inférieure à la longueur du jeton. Concluez sur la
   prévisibilité.

## 3.4 Collaborator — détection hors-bande (SSRF, injections aveugles)

Certaines failles ne se voient pas dans la réponse : le serveur effectue une
**action réseau en arrière-plan**. Le **Collaborator** est un serveur
d'interactions **hors-bande** (*out-of-band*, OOB) : il fournit des adresses à
**jeton unique** ; si la cible les contacte (HTTP ou DNS), l'interaction est
journalisée et attribuée à son jeton — preuve d'une **SSRF**, d'une **XXE** ou
d'une **injection aveugle**.

Open Suite intègre ce mécanisme au scanner : quand le Collaborator est actif, il
plante son adresse dans les paramètres ressemblant à des URL et dans des en-têtes
propices (`Referer`, `X-Forwarded-Host`…) ; tout rappel devient un problème
**« Interaction hors-bande (SSRF) »** (CWE-918). Le serveur DNS répond en
**wildcard** et journalise chaque résolution, ce qui capte aussi les
exfiltrations purement DNS.

> Pour un vrai test hors-bande sur Internet, le serveur doit être **joignable
> publiquement** (VPS + IP fixe, domaine délégué en DNS wildcard) — voir la
> section « Déploiement public » du README. En local, il capte tout ce qui
> atteint son adresse d'écoute.

### TP 9 — SSRF via le Collaborator (20 min)

1. Onglet **Collaborator** → activez-le (écoute HTTP locale, ex. `127.0.0.1:8070`).
2. Générez un payload : copiez l'URL à jeton proposée.
3. Dans le Répéteur, appelez `GET /fetch?url=<URL_du_collaborator>`.
4. Revenez sur l'onglet **Collaborator** : une **interaction HTTP** apparaît,
   preuve que le labo est allé chercher l'URL (SSRF).
5. Variante automatique : relancez un scan avec le Collaborator actif et
   retrouvez le problème SSRF levé sur `/fetch`.

## 3.5 Race — conditions de course

Une **condition de course** (*race condition*) survient quand deux requêtes
quasi simultanées exploitent une fenêtre entre une vérification et une action
(double utilisation d'un code promo, dépassement d'une limite…). L'onglet
**Race** envoie un lot de requêtes avec un minimum d'écart entre elles, selon
trois modes :

- **Single-packet (HTTP/2)** — l'attaque *single-packet* : toutes les requêtes
  sur **une** connexion HTTP/2, dernières trames libérées ensemble dans **un
  seul segment TCP**. Le plus précis ; nécessite une cible HTTP/2.
- **Synchronisation dernier octet (HTTP/1.1)** — toutes les connexions ouvertes,
  tout envoyé sauf le dernier octet, puis libération groupée.
- **Parallèle** — tout envoyé d'un coup.

On repère une course exploitable aux **écarts de statut ou de longueur** entre
les réponses.

### TP 10 — Lancer une rafale (10 min)

1. Envoyez une requête `POST /login` du labo vers l'onglet **Race**.
2. Dupliquez-la en 10 exemplaires, mode **Synchronisation dernier octet**.
3. Lancez et observez l'écart temporel réduit entre les réponses. (Le labo n'est
   pas réellement vulnérable à la course ; l'exercice porte sur la **mécanique**
   d'envoi synchronisé.)

## 3.6 Extensions — étendre l'outil

Les **Extensions** sont des scripts dans le langage [Rhai](https://rhai.rs),
exécutés dans un **bac à sable** (aucun accès fichier, réseau ou système). Un
script définit des *hooks* optionnels :

```rust
fn process_request(raw)  { http_set_header(raw, "X-Test", "1") }   // modifie les requêtes
fn process_response(raw) { raw }                                   // modifie les réponses
fn passive_check(req, resp) {                                      // lève des problèmes
    let issues = [];
    if http_header(resp, "Server").contains("/") {
        issues.push(#{ name: "Version serveur exposée", severity: "Low", detail: "…" });
    }
    issues
}
```

Les scripts disposent d'une petite bibliothèque (`http_header`, `http_set_header`,
`http_body`, `url_encode`, `base64_encode`, `md5`, `sha256`…) et de rien d'autre.

### TP 11 — Écrire une extension (15 min)

1. Onglet **Extensions** → nouvel script : un `process_request` qui ajoute un
   en-tête `X-Pentester: <votre nom>` à chaque requête.
2. Activez-le, rechargez une page, vérifiez l'en-tête dans l'historique.
3. Ajoutez un `passive_check` qui lève un problème quand la réponse contient le
   mot `password`. Validez sur une page du labo.

---

# Partie 4 — Méthodologie et restitution

## 4.1 Démarche d'un test web

1. **Cadrage** : périmètre autorisé, comptes de test, fenêtre d'intervention.
2. **Reconnaissance et cartographie** : naviguer l'application proxy activé,
   construire le plan du site, définir le périmètre dans l'outil.
3. **Analyse passive** : lire ce que le scanner remonte sans rien envoyer
   (en-têtes, cookies, fuites d'information).
4. **Test point par point** : pour chaque paramètre, formulaire, en-tête — à la
   main (Repeater) et/ou automatiquement (Scanner, Intruder).
5. **Hors-bande** : activer le Collaborator pour les failles aveugles (SSRF…).
6. **Logique métier** : conditions de course (Race), contrôle d'accès, jetons
   (Sequencer).
7. **Validation** : reproduire chaque faille, écarter les faux positifs,
   construire un PoC (requête `curl`, capture).
8. **Restitution** : rapport priorisé par risque.

## 4.2 Projet, rapport et intégration continue

- **Projet** : l'état complet (historique, problèmes, périmètre, règles, onglets)
  s'enregistre dans un fichier projet, chargé/sauvegardé automatiquement avec
  l'option `--project`.
- **Rapport** : export **HTML** (synthèse par sévérité + détail avec
  requête/réponse) et **JSON** (pour outillage).
- **CI / DevSecOps** : la commande sans interface s'intègre dans un pipeline :
  ```sh
  opensuite scan https://staging.exemple.fr/ --tier fast \
    -H "Cookie: session=…" --html rapport.html --json rapport.json --fail-on high
  ```
  Le code de sortie vaut **2** si un problème atteint la sévérité de `--fail-on`,
  ce qui permet de **bloquer une mise en production**.

### TP 12 — Produire le rapport (10 min)

1. Depuis le tableau de bord, ouvrez le **rapport HTML** du scan du TP 6.
2. Téléchargez-le, parcourez la synthèse par sévérité et le détail d'un problème.
3. Bonus : relancez le scan en ligne de commande avec `--html` et comparez.

## 4.3 Bonnes pratiques

- Toujours travailler **dans le périmètre** autorisé ; utiliser l'exclusion pour
  les fonctions dangereuses (déconnexion, suppression de compte).
- L'audit actif peut **modifier des données** : prévenir le client, préférer un
  environnement de pré-production.
- Garder la **traçabilité** (projet enregistré) pour reproduire et prouver.
- Ne jamais exposer le proxy ou le Collaborator sur un réseau non maîtrisé.

---

# Annexes

## A. Aide-mémoire — commandes

| Commande | Effet |
|---|---|
| `opensuite gui` | Interface en fenêtre d'application |
| `opensuite run` | Serveur + URL de l'interface (terminal) |
| `opensuite run --project p.json` | Charge/sauvegarde un projet |
| `opensuite scan <url> --tier fast` | Scan sans interface |
| `opensuite scan … --fail-on high` | Code de sortie 2 si sévérité atteinte |
| `opensuite scan … --collab-http 0.0.0.0:80 --collab-domain oob.exemple.fr` | Scan avec détection hors-bande |
| `opensuite ca --out ca.pem` | Exporte le certificat de la CA |

## B. Aide-mémoire — onglets

Tableau de bord · Cible · Proxy · Intruder · Répéteur · Sequencer · Race ·
Décodeur · Comparateur · Collaborator · Extensions · Journal · Paramètres.

## C. Failles du labo (corrigé des TP)

| Endpoint | Faille | Charge d'exemple |
|---|---|---|
| `/search?q=` | XSS réfléchi | `<script>alert(1)</script>` |
| `/user?id=` | Injection SQL | `1'` · `0 OR 1=1` · `0 UNION SELECT name,role FROM users` |
| `/file?name=` | Traversée de répertoires | `secret.txt` |
| `/hello?name=` | SSTI | `{{7*6}}` → `42` |
| `/ping?host=` | Injection de commande | `127.0.0.1;id` |
| `/go?next=` | Redirection ouverte | `https://exemple-malveillant/` |
| `/fetch?url=` | SSRF | URL du Collaborator |

## D. Pour aller plus loin

- **OWASP Top 10** et **OWASP Web Security Testing Guide (WSTG)** — la référence
  méthodologique.
- **OWASP Juice Shop**, **DVWA**, **PortSwigger Web Security Academy** — labos
  plus riches pour s'entraîner.
- Dépôt du projet : <https://github.com/darkw0lf/opensuite>.

## E. Évaluation (QCM express)

1. Pourquoi faut-il installer la CA d'Open Suite dans le navigateur ?
2. Quelle est la différence entre un contrôle passif et un contrôle actif ?
3. Quel type d'attaque Intruder teste **toutes les combinaisons** de deux jeux
   de charges ?
4. Qu'est-ce qu'une interaction **hors-bande** et quel module la détecte ?
5. Que signifie un code de sortie `2` pour `opensuite scan --fail-on high` ?

---

*Support de cours — Open Suite. Pascal Sené, etichack.com. Diffusé avec le
projet sous licence AGPL-3.0. L'outil est un portage Rust libre d'Open Suite.*
