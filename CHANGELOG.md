# Changelog

## 1.1.1

- SEC004 : une valeur entre guillemets contenant des espaces passe en `medium`
  (libellés d'interface). Une phrase de passe réelle avec des espaces ne fait donc
  plus échouer l'action par défaut.
- SEC004 : les mots de passe entre guillemets contenant des parenthèses sont détectés.
  Sans guillemets, ils restent ignorés pour ne pas signaler du code.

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
