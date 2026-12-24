# Changelog

## 1.1.0

**Changement de comportement** : un dépôt qui passait avec `@v1` peut maintenant échouer.

- SEC004 (secret générique) passe de `medium` à `high` : il fait échouer l'action par défaut.
- Nouvelle règle SEC005 (`high`) : identifiants avec mot de passe dans une URL.
- DOCK005 détecte aussi `/bin/bash`, `/usr/bin/env bash`, `sudo` avec options
  et les URL entre guillemets contenant `&` ou `;`.
- DOCK003 reconnaît `pwd`.
- Les secrets sont désormais cherchés aussi dans `requirements.txt`.

## 1.0.0

Première version : détection de secrets, contrôle des Dockerfile, dépendances
vulnérables via OSV (requirements.txt, package-lock.json v2/v3).
