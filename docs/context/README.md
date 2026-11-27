# Référentiel permanent Kermaria VPN

Kermaria VPN doit permettre de remplacer progressivement SoftEther dans HOME.BZH, avec une administration Windows/AD maîtrisable au quotidien et un client simple. L’expérience HOME.BZH sert à qualifier un produit autonome dont l’installation vierge reste neutre. Le propriétaire décide des choix structurants et du passage en production. Son ChatGPT apporte le contexte fonctionnel et architectural. Codex développe, intègre, vérifie et consigne les résultats.

| Document | Contenu |
|---|---|
| [Vision produit](PRODUCT_VISION.md) | Usages, ergonomie et principes d’arbitrage |
| [Exigences](REQUIREMENTS.md) | Contrats fonctionnels, réseau, sécurité et exploitation |
| [Infrastructure HOME.BZH](INFRASTRUCTURE.md) | Contexte d’intégration privé, à vérifier au moment d’une intervention autorisée |
| [Décisions](DECISIONS.md) | Arbitrages, historique et propositions à examiner |
| [Critères de recette](ACCEPTANCE_TESTS.md) | Scénarios et critères de réussite |
| [État du projet](PROJECT_STATE.md) | Constats datés, preuves, limites et blocages |
| [Plan de conformité](CONFORMANCE_PLAN.md) | Écarts sourcés, scénarios associés, ordre de traitement et décisions attendues |
| [Consignes d’import d’origine](IMPORTER.md) | Provenance et mode de partage du dossier fourni |

Les documents du 27 novembre 2026 proviennent de l’archive `Kermaria-VPN-Contexte-Codex.zip`, SHA-256 `c6d4403255e322da1e69f804729f2f7bbf33d157a56846b29e8af0d1b8db91de`. Les observations initiales ont été conservées dans l’état du projet. Le mandat V1 du 24 novembre et son [suivi d’implémentation](../SUIVI_MISSION_V1.md) complètent le périmètre, notamment pour la HA. Les identifiants de recette de ce dossier sont propres à [cette matrice](ACCEPTANCE_TESTS.md).

## Entretien à chaque changement significatif

1. Avant le lot, relever les exigences et scénarios concernés, les versions cibles et les éventuels arbitrages. Une nouvelle instruction explicite du propriétaire prévaut sur une décision historique. Documenter la date, la raison et l’impact d’un arbitrage dans le registre.
2. Pendant le lot, archiver les preuves exploitables sous [docs/evidence](../evidence/) ou référencer leur emplacement privé. Relever les versions serveur et client, la cible, les commandes, le résultat attendu et observé, les refus exercés, les limites et le retour arrière s’il y a lieu.
3. À la clôture, actualiser [l’état](PROJECT_STATE.md) et les lignes concernées du [plan](CONFORMANCE_PLAN.md). Actualiser les critères et le registre si le contrat évolue. Réouvrir les scénarios touchés lorsque leur ancienne preuve ne couvre plus le chemin livré.
4. Pour une revue avec le référent ChatGPT, partager le diff pertinent ou les décisions et résultats expurgés. La synchronisation entre le chat et Git est manuelle.

Ce dossier appartient au dépôt privé. Les configurations, binaires et installateurs commerciaux restent indépendants de ces documents. Les secrets, clés privées, jetons et identifiants de service restent dans les systèmes prévus à cet effet.
