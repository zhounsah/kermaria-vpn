# Installation des skills Codex — 13 novembre 2026

Demande : installer Graphify et des compléments pour mieux exploiter le contexte, limiter les tokens inutiles et améliorer la qualité des résultats.

## Résultat vérifié

Installation personnelle sous `C:\Users\zhounsah\.codex\skills`, utilisable dans les autres projets. Six skills sont présents et leur format a été validé avec le script officiel `skill-creator/scripts/quick_validate.py`.

| Skill | Utilisation attendue | Source |
|---|---|---|
| `graphify` | Cartographier le code et retrouver des relations avant de lire les sources pertinentes | [Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) |
| `context-optimization` | Réduire les informations inutiles et raisonner sur le coût total d'une tâche | [Agent Skills for Context Engineering](https://github.com/muratcankoylan/Agent-Skills-for-Context-Engineering/tree/9ff0c99108b36d3b886defd825d8ac1f47dba374/skills/context-optimization) |
| `context-compression` | Préparer des résumés de reprise préservant décisions, fichiers, contraintes et actions restantes | [Même dépôt](https://github.com/muratcankoylan/Agent-Skills-for-Context-Engineering/tree/9ff0c99108b36d3b886defd825d8ac1f47dba374/skills/context-compression) |
| `filesystem-context` | Conserver les sorties volumineuses dans des fichiers et n'en charger que les extraits utiles | [Même dépôt](https://github.com/muratcankoylan/Agent-Skills-for-Context-Engineering/tree/9ff0c99108b36d3b886defd825d8ac1f47dba374/skills/filesystem-context) |
| `systematic-debugging` | Reproduire, rechercher la cause, formuler une hypothèse et vérifier une correction ciblée | [obra/superpowers](https://github.com/obra/superpowers/tree/22f0b463e7a5e579904dd6211a520321035526f7/skills/systematic-debugging) |
| `verification-before-completion` | Exiger une preuve récente adaptée avant d'annoncer un succès | [Même dépôt](https://github.com/obra/superpowers/tree/22f0b463e7a5e579904dd6211a520321035526f7/skills/verification-before-completion) |

`grill-me`, `grilling` et `llm-council` étaient déjà installés ; ils ont été conservés.

## Procédure et versions

La CLI officielle `graphifyy` était déjà installée par `uv` en version **0.9.53**. Aucune mise à niveau du paquet n'a été effectuée. La commande `graphify install --platform codex` a installé le skill correspondant et ses huit références dans le profil Codex.

Les cinq autres skills ont été installés avec `install-skill-from-github.py`, depuis des révisions précises :

- Context Engineering : `9ff0c99108b36d3b886defd825d8ac1f47dba374`.
- Superpowers : `22f0b463e7a5e579904dd6211a520321035526f7`.

Les paquets de skills sélectionnés ont été installés individuellement. Le mécanisme général `using-superpowers` n'a pas été ajouté.

## Validation et preuves

- Validation de format : **6/6** avec `quick_validate.py` ; empreintes SHA-256 conservées.
- Graphify : extraction AST locale de deux fichiers Python fictifs, **4 nœuds et 5 relations**.
- `graphify query greet --budget 600 --graph …` : code de sortie **0**, fonction retrouvée avec sa source.
- `graphify explain greet --graph …` : code de sortie **0**, import et appel visibles avec les emplacements sources.
- Cette vérification utilise l'extraction Python, la construction du graphe et la CLI de recherche. Elle ne valide pas le workflow complet d'un agent Codex sur Kermaria VPN.
- Le Python de Graphify n'inclut pas PyYAML ; le validateur de format a été exécuté avec le Python système, qui dispose déjà de cette dépendance. Aucune dépendance supplémentaire n'a été installée.

Preuves conservées dans [preuves/skills_20261113](preuves/skills_20261113/) : `verification.json`, `baseline.json`, `preservation.json`, `verify_install.py`. Le script de vérification peut être copié dans un nouveau dossier temporaire du projet et exécuté avec le Python de l'environnement `uv` de Graphify. Il attend le Python système sur le PATH pour la validation YAML.

## Usage et limites

Les skills seront disponibles au prochain tour. Exemples d'invocation : `$graphify`, `$context-optimization`, `$context-compression`, `$filesystem-context`, `$systematic-debugging`, `$verification-before-completion`. Si la liste n'est pas actualisée, redémarrer Codex.

La [documentation officielle OpenAI](https://learn.chatgpt.com/docs/build-skills) décrit un chargement progressif : métadonnées de découverte, puis instructions du skill choisi, puis ressources utiles. Les skills doivent être sélectionnés selon la tâche ; les charger tous systématiquement consommerait davantage de contexte.

Les skills apportent des méthodes et des outils. Ils ne modifient pas les capacités intrinsèques du modèle, le cache interne ou les quotas de Codex. Les recommandations d'optimisation d'un moteur d'inférence ne s'appliquent que lorsque ce moteur est effectivement sous notre contrôle. Aucun pourcentage d'économie n'a été mesuré ici.

Pour Graphify, commencer par une extraction de code locale et ciblée lorsqu'un graphe est justifié. La lecture sémantique de documents ou médias peut consommer des tokens. Les relations extraites ou inférées doivent être confrontées aux sources avant une conclusion de correction, de sécurité ou de fonctionnement réseau. Un graphe périmé doit être actualisé.

Les skills communautaires restent subordonnés aux instructions de l'utilisateur et de l'environnement : ils n'autorisent aucune écriture automatique dans les mémoires personnelles, aucun changement en production, ni contournement d'une validation requise. `systematic-debugging` cite également le skill optionnel `superpowers:test-driven-development`, qui n'a pas été installé dans ce lot ; une reproduction ou un test adapté peut être réalisé avec les outils et consignes du projet.

## Périmètre préservé et nettoyage

HEAD observé : `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`, branche `main`, avec des modifications préexistantes. Les empreintes de `AGENTS.md`, `backlog/LOTS_CODEX.md` et `docs/ETAT_IMPLEMENTATION.md` sont identiques avant et après installation. Aucun développement VPN n'a été engagé ; l'état d'implémentation du produit reste inchangé.

Aucun hook Git ou Codex, aucune consigne globale et aucun service HOME.BZH n'ont été configurés. Les fichiers temporaires de `.tmp/skills-install-20261113` ont été supprimés individuellement après conservation des sources et preuves utiles, puis les dossiers vides ont été retirés. Volume logique retiré : **10 065 octets**, sans mesure de gain net sur le volume disque. L'absence du dossier temporaire a été vérifiée.
