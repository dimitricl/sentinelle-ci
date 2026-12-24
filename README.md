# sentinelle-ci

GitHub Action qui analyse un dépôt et signale les **secrets**, les **erreurs de Dockerfile**
et les **dépendances vulnérables**. Python standard uniquement, aucun code du dépôt analysé n'est exécuté.

C'est un garde-fou simple, **pas un remplaçant de Gitleaks ou Trivy**.

## Utilisation

Créez `.github/workflows/sentinelle.yml` :

```yaml
name: sentinelle
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: dimitricl/sentinelle-ci@v1
        with:
          fail-on: high
```

## Capture

![Résumé du job Sentinelle CI sur le dépôt de démonstration](https://raw.githubusercontent.com/dimitricl/sentinelle-ci/main/docs/capture.png)

## Entrées

| Entrée | Défaut | Rôle |
|---|---|---|
| `path` | `.` | Dossier à analyser, à l'intérieur du dépôt |
| `fail-on` | `high` | `low`, `medium`, `high`, `critical` ou `none` |
| `fail-on-incomplete` | `false` | `true` : échec (code 2) si l'analyse est incomplète |
| `ignore-file` | `.sentinelle-ignore` | Fichier d'exclusions, relatif à `path` |

## Sorties

| Sortie | Contenu |
|---|---|
| `findings-count` | Nombre de résultats, hors exclusions |
| `highest-severity` | `none`, `unknown`, `low`, `medium`, `high` ou `critical` |
| `incomplete` | `true` ou `false` |
| `report-path` | Chemin de `sentinelle-report.json` |

S'ajoutent des annotations sur les fichiers et un tableau dans le résumé du job.
Codes de sortie : `0` OK, `1` seuil atteint, `2` erreur de configuration ou analyse incomplète
avec `fail-on-incomplete: true`. Le rapport et les sorties sont écrits même en cas d'échec.

## Règles

| Règle | Gravité | Détection |
|---|---|---|
| SEC001 | high | Clé d'accès AWS |
| SEC002 | high | Jeton GitHub |
| SEC003 | critical | Clé privée PEM (en-tête suivi d'un corps base64) |
| SEC004 | high (medium si la valeur contient des espaces) | Valeur à forte entropie dont le nom de variable contient le mot password, passwd, pwd, secret, token ou apiKey |
| SEC005 | high | Identifiants avec mot de passe dans une URL (`schéma://utilisateur:<mot-de-passe>@hôte`) |
| DOCK001 | medium | Image sans tag ou en `latest` |
| DOCK002 | medium | Image finale sans `USER` ou en root |
| DOCK003 | high | Secret dans `ENV` ou `ARG` |
| DOCK004 | medium | `ADD` avec une URL |
| DOCK005 | high | `curl` ou `wget` exécuté par un shell |
| DEP001 | selon OSV ; `low` pour un avis d'information RustSec | Dépendance vulnérable ; npm : mention `(dev)` et `(indirecte)` |
| DEP002 | unknown | Dépendance non vérifiable |

SEC005 ignore les variables (`${...}`), les gabarits et les masques. Une gravité `unknown` est affichée mais ne fait échouer qu'avec `fail-on: low`.
Les valeurs secrètes sont masquées (4 caractères au plus, aucun pour les clés privées et les mots de passe).

Si [OSV](https://osv.dev) reste injoignable (3 essais), le résultat est « analyse incomplète »,
jamais « aucune vulnérabilité ». Les noms et versions des dépendances sont envoyés à l'API OSV.

## Exclusions

Dans `.sentinelle-ignore`, une ligne par exclusion au format `RULE_ID:chemin`.
Le chemin est relatif à la racine du dépôt et accepte les motifs glob (`*` couvre aussi les `/`).

```
# clés de test
SEC003:tests/fixtures/*
DOCK001:docker/*.Dockerfile
```

Le nombre de résultats ignorés est affiché.

## Faux identifiants de test

Les fichiers de test ne sont pas exclus automatiquement : un vrai secret peut s'y trouver.
Après vérification, excluez la règle pour le fichier concerné seulement, dans `.sentinelle-ignore` :

```
# identifiants factices des tests
SEC005:tests/test_login.py
```

## Limites connues

- Runners Linux (testé avec `ubuntu-latest`) ; `python3` 3.11 ou plus doit être en tête du `PATH`.
- Analyse de l'état courant des fichiers, pas de l'historique Git.
- Fichiers de plus de 1 Mo, binaires, liens symboliques, `.git`, `node_modules`, `venv`, `.venv`
  et dossiers de cache ignorés.
- Fichiers de dépendances lus : `requirements.txt` (versions fixées avec `==`, sans suivre `-r`),
  `package-lock.json` (`lockfileVersion` 2 ou 3), `uv.lock` et `Cargo.lock`. Pas de `pyproject.toml`,
  `yarn.lock` ni `pnpm-lock.yaml`. Les dépendances Git, URL ou de registre Cargo privé ne sont pas vérifiées.
- L'analyse est déclarée incomplète si les fichiers de dépendances d'un dossier ne donnent aucune version vérifiable.
- Certains avis RustSec n'ont pas de gravité exploitable : ils s'affichent en `unknown`.
- SEC004 lit le nom mot par mot : les noms collés (`dbpassword`, `authtoken`) sont détectés,
  mais pas le pluriel `tokens`, pour ne pas signaler les compteurs.
- Les résultats comptent une alerte par faille, et non par paquet : un paquet peut en avoir des dizaines.
- « Analyse incomplète » s'évalue par dossier : une version vérifiée dans un dossier couvre ses autres
  fichiers de dépendances, même non figés.
- DOCK005 ne suit qu'un tube direct vers le shell (pas `curl … | tee f | sh`, ni un téléchargement puis une exécution).
- La détection générique de secrets produit des faux positifs et des oublis.
- Les Dockerfile sont analysés ligne par ligne, sans interpréter les variables ni les heredocs.

## Licence

MIT
