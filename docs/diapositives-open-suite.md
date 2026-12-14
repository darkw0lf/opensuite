---
marp: true
theme: default
paginate: true
title: Open Suite — Test de sécurité web
author: Pascal Sené — etichack.com
---

<!-- _paginate: false -->

# Open Suite
## Test de sécurité web avec un proxy d'interception

Formation — niveau approfondi · ~1 journée
Pascal Sené — **etichack.com**

---

## Avertissement

- Tester une application **sans autorisation écrite** est un **délit**.
- Tous les TP se font sur un **labo local** (`docs/lab/`), sur votre machine.
- L'audit actif envoie de **vraies attaques** : jamais hors périmètre.

---

## Objectifs de la journée

- Comprendre la méthodologie **proxy-first**
- Installer et configurer Open Suite (dont **HTTPS**)
- Intercepter, rejouer, modifier des requêtes
- Scanner (passif + actif) et lire les résultats
- Fuzzing, aléa des jetons, **SSRF hors-bande**, course, extensions
- Structurer une démarche et produire un **rapport**

---

## Programme

1. **Fondamentaux** — proxy-first, installation, prise en main
2. **Outils manuels** — Proxy, Cible, Repeater, Decoder, Comparer
3. **Automatisation** — Scanner, Intruder, Sequencer, Collaborator, Race, Extensions
4. **Méthodologie** — démarche, rapport, CI

---

# Partie 1 — Fondamentaux

---

## La méthodologie « proxy-first »

```
Navigateur ⇄ [ Open Suite : proxy ] ⇄ Serveur cible
```

- Le proxy voit **tout** le dialogue HTTP(S)
- On navigue normalement → l'outil **enregistre la surface d'attaque**
- Tous les autres outils travaillent sur ce flux capturé

**Open Suite** : atelier libre (AGPL). **OpenSuite-rs** : portage Rust, un seul
binaire, proxy HTTP/1.1 **et HTTP/2**.

---

## Lancer l'outil

- **GUI** : `opensuite gui` → fenêtre d'application
- **Terminal** : `opensuite run` → URL de l'interface
- **CI** : `opensuite scan <url>` → audit automatique

Deux ports : **8080** = proxy · **8090** = interface

---

## Interception HTTPS : la CA

- Pour lire le HTTPS, le proxy **déchiffre** le TLS (MITM maîtrisé)
- Il génère une **autorité de certification (CA)** et forge un certificat par domaine
- ⚠️ Il faut **installer la CA** dans le navigateur, sinon erreurs de certificat
- Téléchargement : `http://opensuite/` à travers le proxy

---

## TP 1 — Mise en place

1. Lancer le labo : `cd docs/lab && python3 cible-vulnerable.py`
2. Lancer Open Suite (`gui`)
3. Régler le navigateur sur le proxy `127.0.0.1:8080`
4. Installer la **CA** (`http://opensuite/`)
5. Naviguer sur le labo, voir l'**historique** se remplir

---

# Partie 2 — Les outils manuels

---

## Proxy : historique & interception

- **Historique** : tout le trafic (méthode, URL, statut, longueur, type…)
  - filtres texte/regex, périmètre, surlignage, commentaires
- **Interception** : met en pause requêtes/réponses selon des **règles**
  - éditer → **Transférer** ou **Abandonner**
- **Match/replace** : substitutions automatiques (en-têtes, corps)

**TP 2** : intercepter un `POST /login`, modifier un champ, transférer.

---

## Cible : plan du site & périmètre

- **Plan du site** : arborescence hôtes → chemins
- **Périmètre (scope)** : ce sur quoi on a le droit de travailler
  - inclusion/exclusion, par préfixe ou regex
  - filtre l'historique, borne l'analyse et le scan

**TP 3** : ajouter le labo au périmètre, filtrer l'historique.

---

## Repeater : rejouer & modifier

- Rejoue une requête, modifiée à chaque envoi
- L'outil de base pour **exploiter une faille à la main**
- Onglets, historique, mise à jour du `Content-Length`, export `curl`

**TP 4** — Injection SQL : `id=1'` → erreur · `id=0 OR 1=1` → tous les users
· `id=0 UNION SELECT name, role FROM users`

---

## Decoder & Comparer

**Décodeur** : URL, HTML, Base64, hexa, gzip/brotli, MD5/SHA… + décodage
intelligent (empile les couches).

**Comparateur** : diff mot à mot / octet à octet — repère les **petites
variations** (injection booléenne).

**TP 5** : décoder `JTNDc2NyaXB0JTNF` → `<script>` ; comparer `AND 1=1` vs `AND 1=2`.

---

# Partie 3 — Automatisation et attaques

---

## Scanner

- **Passif** (sans rien envoyer) : en-têtes manquants (HSTS, CSP…), cookies,
  versions, CORS, erreurs/traces, contenu mixte, JWT faibles…
- **Actif** (charges d'attaque) : XSS, SQLi (erreur + booléenne), traversée,
  SSTI, injection de commande, redirection ouverte, CRLF
- Explore puis audite · 4 intensités : Lightweight → Deep

**TP 6** : scanner le labo, trier par sévérité, lire détail + remédiation.

---

## Intruder — le fuzzing

Varier des **positions** avec des listes de charges + **grep**.

| Type | Idée |
|---|---|
| Sniper | une position à la fois |
| Battering ram | même charge partout |
| Pitchfork | jeux corrélés en parallèle |
| Cluster bomb | toutes les combinaisons |

**TP 7** : fuzzer `id` de `/user`, grep sur `error`/`alice`.

---

## Sequencer — aléa des jetons

- Mesure l'**entropie** d'un jeton (session, CSRF)
- Un jeton prévisible → usurpation de session
- Entropie **position par position**, bits effectifs vs maximum

**TP 8** : analyser le cookie `TOKEN` du labo (préfixe/suffixe fixes → faible).

---

## Collaborator — hors-bande (SSRF)

- Certaines failles ne se voient **pas dans la réponse** (action réseau cachée)
- Serveur **OOB** à jetons uniques : HTTP **et** DNS wildcard
- Intégré au scanner : plante l'adresse dans les params URL et en-têtes
  → rappel = problème **SSRF** (CWE-918)
- Public : VPS + domaine délégué ; local : capte ce qui l'atteint

**TP 9** : `GET /fetch?url=<collaborator>` → interaction journalisée.

---

## Race — conditions de course

- Fenêtre entre une vérification et une action (code promo, limite…)
- Trois modes :
  - **Single-packet (HTTP/2)** — le plus précis, un seul segment TCP
  - **Dernier octet (HTTP/1.1)** — libération groupée
  - **Parallèle**
- Signal : écarts de statut/longueur entre réponses

**TP 10** : rafale de 10 `POST /login` en synchronisation dernier octet.

---

## Extensions — étendre l'outil

Scripts **Rhai** en bac à sable (ni fichier, ni réseau). Hooks :

```rust
fn process_request(raw)  { http_set_header(raw, "X-Test", "1") }
fn passive_check(req, resp) { /* lève des problèmes */ }
```

**TP 11** : ajouter un en-tête `X-Pentester` ; lever un problème sur `password`.

---

# Partie 4 — Méthodologie

---

## Démarche d'un test web

1. Cadrage (périmètre, comptes, fenêtre)
2. Reconnaissance & cartographie
3. Analyse passive
4. Test point par point (Repeater, Scanner, Intruder)
5. Hors-bande (Collaborator)
6. Logique métier (Race, jetons)
7. Validation (PoC, faux positifs)
8. Restitution

---

## Projet, rapport, CI

- **Projet** : état complet enregistré (`--project`)
- **Rapport** : HTML (synthèse + détail) et JSON
- **CI / DevSecOps** :

```sh
opensuite scan https://staging/ --tier fast \
  --html rapport.html --fail-on high
```

Code de sortie **2** si une faille atteint la sévérité → **bloque la prod**.

---

## Bonnes pratiques

- Rester **dans le périmètre**, exclure les fonctions dangereuses
- L'audit actif peut **modifier des données** → préprod, prévenir le client
- Garder la **traçabilité** (projet)
- Ne jamais exposer proxy/Collaborator sur un réseau non maîtrisé

---

<!-- _paginate: false -->

# Questions ?

Dépôt : **github.com/darkw0lf/opensuite**
Pascal Sené — **etichack.com**

*Open Suite — portage Rust libre, licence AGPL-3.0*
