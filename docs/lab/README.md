# Labo de travaux pratiques — cible vulnérable

Petite application web **volontairement vulnérable** servant de cible pour les
travaux pratiques du cours Open Suite. Aucune dépendance : Python 3 standard.

> ⚠️ **Usage strictement local.** Cette cible contient de vraies failles.
> Ne la lancez que sur `127.0.0.1`, jamais sur un réseau accessible à autrui.

## Lancer le labo

```sh
# HTTP seul
python3 cible-vulnerable.py          # http://127.0.0.1:9001/

# Pour aussi avoir du HTTPS (utile pour l'interception TLS) :
openssl req -x509 -newkey rsa:2048 -nodes -keyout srv.key -out srv.pem \
    -days 30 -subj "/CN=localhost"
python3 cible-vulnerable.py          # + https://127.0.0.1:9443/
```

## Failles présentes

| Endpoint | Paramètre | Faille | Pour le module |
|---|---|---|---|
| `/search` | `q` | XSS réfléchi | Scanner, Intruder |
| `/user` | `id` | Injection SQL | Scanner, Intruder, Repeater |
| `/file` | `name` | Traversée de répertoires (`secret.txt`) | Scanner, Repeater |
| `/hello` | `name` | SSTI (`{{7*6}}`) | Scanner |
| `/ping` | `host` | Injection de commande | Scanner |
| `/go` | `next` | Redirection ouverte | Scanner |
| `/fetch` | `url` | SSRF | Collaborator |
| `/login` | `user`,`pw` | Formulaire POST | Proxy, Repeater, Race |
| `/token` | — | Pose un cookie `TOKEN` faible | Sequencer |

Le serveur renvoie aussi des en-têtes volontairement bavards
(`Server`, `X-Powered-By`) et un cookie de session sans attributs `Secure`,
`HttpOnly` ni `SameSite` — de quoi exercer les contrôles passifs.
