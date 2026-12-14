# Support de cours — Open Suite

Matériel de formation sur Open Suite (test de sécurité web avec un proxy
d'interception). Orientation **mixte** (concepts + travaux pratiques), niveau
**approfondi**, prévu pour **~1 journée**.

| Fichier | Contenu |
|---|---|
| [`cours-open-suite.md`](cours-open-suite.md) | Le cours complet : théorie de chaque module + 12 TP guidés |
| [`diapositives-open-suite.md`](diapositives-open-suite.md) | Les diapositives (format Marp) à projeter |
| [`lab/`](lab/) | Cible web volontairement vulnérable pour les TP |

## Projeter / exporter les diapositives

Les diapositives sont au format **[Marp](https://marp.app)** (du Markdown qui se
rend en diapositives). Deux façons de les afficher :

- **VS Code** : installez l'extension *Marp for VS Code* → aperçu en direct et
  export **PDF / PPTX / HTML** depuis l'éditeur.
- **Ligne de commande** :
  ```sh
  npx @marp-team/marp-cli diapositives-open-suite.md --pdf    # -> PDF
  npx @marp-team/marp-cli diapositives-open-suite.md --pptx   # -> PowerPoint
  npx @marp-team/marp-cli diapositives-open-suite.md --html   # -> HTML autonome
  ```

## Lancer le labo des TP

```sh
cd lab
python3 cible-vulnerable.py      # http://127.0.0.1:9001/
```

Voir [`lab/README.md`](lab/README.md) pour le HTTPS et la liste des failles.

---

*Diffusé avec le projet sous licence AGPL-3.0. Auteur : Pascal Sené — etichack.com.*
