#!/usr/bin/env python3
"""
Cible web VOLONTAIREMENT VULNÉRABLE — labo de travaux pratiques pour Open Suite.

⚠️  À N'UTILISER QUE SUR VOTRE PROPRE MACHINE, en local (127.0.0.1).
    Cette application contient des failles réelles (XSS, injection SQL, SSRF,
    traversée de répertoires, SSTI, injection de commande, redirection ouverte).
    Ne l'exposez JAMAIS sur un réseau accessible à autrui.

Lancement :
    python3 cible-vulnerable.py
    -> HTTP  sur http://127.0.0.1:9001/
    -> HTTPS sur https://127.0.0.1:9443/  (certificat auto-signé srv.pem/srv.key)

Pour le HTTPS, générez d'abord le certificat :
    openssl req -x509 -newkey rsa:2048 -nodes -keyout srv.key -out srv.pem \\
        -days 30 -subj "/CN=localhost"

Aucune dépendance : bibliothèque standard Python 3 uniquement.
"""

import html
import os
import re
import sqlite3
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LAB_DIR = "/tmp/opensuite-lab"
os.makedirs(LAB_DIR, exist_ok=True)
with open(os.path.join(LAB_DIR, "lisez-moi.txt"), "w") as f:
    f.write("Fichier public du labo. Le vrai secret est dans secret.txt\n")
with open(os.path.join(LAB_DIR, "secret.txt"), "w") as f:
    f.write("FLAG{traversee_de_repertoire_reussie}\n")

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users(id INT, name TEXT, role TEXT)")
db.executemany(
    "INSERT INTO users VALUES(?,?,?)",
    [(1, "alice", "admin"), (2, "bob", "user"), (3, "carol", "user")],
)
db_lock = threading.Lock()

HOME = """<!doctype html><html lang=fr><head><meta charset=utf-8>
<title>Labo Open Suite</title></head><body>
<h1>Boutique de démonstration (vulnérable)</h1>
<ul>
<li><a href="/search?q=chaussures">Recherche</a> — XSS réfléchi</li>
<li><a href="/user?id=1">Profil utilisateur</a> — injection SQL</li>
<li><a href="/file?name=lisez-moi.txt">Télécharger un fichier</a> — traversée de répertoires</li>
<li><a href="/hello?name=visiteur">Message d'accueil</a> — SSTI</li>
<li><a href="/ping?host=127.0.0.1">Outil ping</a> — injection de commande</li>
<li><a href="/go?next=/">Redirection</a> — redirection ouverte</li>
<li><a href="/fetch?url=http://127.0.0.1:9001/">Aperçu d'URL</a> — SSRF</li>
</ul>
<form method="post" action="/login">
  <input name="user" placeholder="utilisateur">
  <input type="password" name="pw" placeholder="mot de passe">
  <button>Connexion</button>
</form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def params(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if self.command == "POST":
            n = int(self.headers.get("Content-Length", 0) or 0)
            q.update(parse_qs(self.rfile.read(n).decode(errors="replace")))
        return u.path, {k: v[0] for k, v in q.items()}

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        path, p = self.params()
        try:
            self.route(path, p)
        except Exception as e:  # noqa: BLE001 — on expose les erreurs volontairement
            self.send(500, f"<html><pre>Erreur serveur : {html.escape(str(e))}</pre></html>")

    def route(self, path, p):
        if path == "/":
            return self.send(200, HOME, extra=[("Set-Cookie", "SESSIONID=ab12cd34; Path=/")])

        if path == "/search":
            # XSS réfléchi : la valeur est réinjectée sans encodage
            q = p.get("q", "")
            return self.send(200, f"<html><title>Recherche</title><body>Résultats pour : {q}</body></html>")

        if path == "/user":
            # Injection SQL : paramètre concaténé dans la requête
            uid = p.get("id", "1")
            with db_lock:
                rows = db.execute(f"SELECT name, role FROM users WHERE id = {uid}").fetchall()
            body = "".join(f"<p>{n} ({r})</p>" for n, r in rows)
            return self.send(200, f"<html><title>Profil</title><body>{body}</body></html>")

        if path == "/file":
            # Traversée de répertoires : chemin construit depuis l'entrée
            name = p.get("name", "lisez-moi.txt")
            with open(os.path.join(LAB_DIR, name)) as fh:
                return self.send(200, f"<html><pre>{html.escape(fh.read())}</pre></html>")

        if path == "/hello":
            # SSTI minimale : évaluation d'une expression {{ a*b }}
            name = p.get("name", "")
            rendered = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}",
                              lambda m: str(int(m.group(1)) * int(m.group(2))), name)
            return self.send(200, f"<html><body>Bonjour {rendered}</body></html>")

        if path == "/ping":
            # Injection de commande : entrée passée à un shell
            host = p.get("host", "127.0.0.1")
            out = subprocess.run(f"echo ping vers {host}", shell=True,
                                 capture_output=True, text=True).stdout
            return self.send(200, f"<html><pre>{html.escape(out)}</pre></html>")

        if path == "/go":
            # Redirection ouverte : destination non validée
            return self.send(302, "", extra=[("Location", p.get("next", "/"))])

        if path == "/fetch":
            # SSRF : le serveur va chercher l'URL fournie par l'utilisateur
            target = p.get("url", "")
            try:
                urllib.request.urlopen(target, timeout=3).read(128)
                return self.send(200, "<html><body>Aperçu récupéré.</body></html>")
            except Exception as e:  # noqa: BLE001
                return self.send(200, f"<html><body>Échec : {html.escape(str(e)[:120])}</body></html>")

        if path == "/login":
            return self.send(200, "<html><body>Bienvenue.</body></html>")

        if path == "/token":
            # Jeton de session à (mal) analyser avec le Sequencer
            import random
            tok = "SESS-" + "".join(random.choice("0123456789abcdef") for _ in range(6)) + "a"
            return self.send(200, "<html><body>ok</body></html>", extra=[("Set-Cookie", f"TOKEN={tok}; Path=/")])

        self.send(404, "<html><body>404 introuvable</body></html>")


def main():
    http_srv = ThreadingHTTPServer(("127.0.0.1", 9001), Handler)
    print("Labo Open Suite : http://127.0.0.1:9001/")
    try:
        import ssl

        if os.path.exists("srv.pem") and os.path.exists("srv.key"):
            https_srv = ThreadingHTTPServer(("127.0.0.1", 9443), Handler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain("srv.pem", "srv.key")
            https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
            threading.Thread(target=https_srv.serve_forever, daemon=True).start()
            print("              https://127.0.0.1:9443/")
        else:
            print("(HTTPS désactivé : générez srv.pem/srv.key — voir l'en-tête du fichier)")
    except Exception as e:  # noqa: BLE001
        print(f"HTTPS indisponible : {e}")
    print("Ctrl-C pour arrêter.")
    try:
        http_srv.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt.")


if __name__ == "__main__":
    main()
