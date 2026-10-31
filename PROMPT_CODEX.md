# Instruction de lancement à Codex — Kermaria VPN

Tu prends en charge le **développement logiciel initial** de Kermaria VPN, en utilisant le dossier présent comme spécification contractuelle. Lis entièrement `AGENTS.md`, `docs/*.md` et `backlog/LOTS_CODEX.md` avant de modifier le dépôt.

## Mission
Créer dans ce dépôt une première implémentation exploitable **en laboratoire isolé** d'un moteur VPN autonome, incluant une base de commutateur Ethernet virtuel multi-hubs L2 en Rust, un transport sécurisé, un serveur, un agent client Windows, une API d'administration et l'ossature de la console Web avec l'identité graphique des maquettes. Préparer un chemin réaliste vers des cartes virtuelles Windows créées à la demande (pilote distinct, signé pour la production).

Le produit n'est **pas** un wrapper SoftEther, OpenVPN, Tailscale ou strongSwan. Son protocole natif et sa logique de hubs seront développés ici. Il est permis et obligatoire d'utiliser des bibliothèques éprouvées de cryptographie, QUIC/TLS, HTTP, JSON, etc. Le support IKEv2 standard constitue un composant distinct et doit être étudié sans masquer son coût technique.

## Consignes d'exécution
1. Inspecte d'abord le dépôt. S'il est vide, crée un monorepo selon `docs/ARCHITECTURE.md`.
2. Lance les lots **A (socle)**, **B (switch L2)**, **C (transport/protocole)** et **D0 (étude du pilote)**. Tu peux paralléliser les tâches indépendantes, puis intégrer les changements.
3. Conçois des interfaces et tests de sorte que le moteur de commutation fonctionne **sans pilote Windows**, avec des ports réseau virtuels en mémoire. Cela permet des tests automatiques sous Linux et Windows.
4. Implémente progressivement un échange de vraies trames Ethernet entre deux processus de test sur un réseau **strictement isolé**. Pas de bridge vers le réseau domicile par défaut.
5. Fournis une CLI de laboratoire (`kermaria-lab`) pour lancer un hub, connecter deux ports virtuels et examiner la table MAC.
6. Crée les projets WinUI 3, Web API, Web UI **après** avoir fixé un schéma API versionné, avec maquettes comme référence graphique.
7. Prépare un `README.md` de build, des tests automatisés, un rapport de faisabilité du pilote, une matrice risques/dépendances et un compte rendu clair de ce qui fonctionne et de ce qui manque.
8. Au fur et à mesure, crée des tickets et pull requests/commits logiques si l'environnement le permet ; sinon livre des modifications traçables dans le dépôt.

## Interdictions et protections
- Ne jamais exécuter d'action en écriture sur SRV-24, SRV-25, SRV-01/02, UCG-Fiber, DNS, Active Directory ou les services SoftEther ; **ne pas tenter** un déploiement production.
- Ne désactive jamais Secure Boot, HVCI/intégrité mémoire, signature de pilote, pare-feu ni vérification TLS pour contourner une difficulté.
- Ne copie aucun code SoftEther ou pilote tiers sans analyse de sa licence et de ses obligations. Ne distribue aucun pilote non signé comme 'prêt à installer'.
- N'invente jamais une implémentation IKEv2 ou un failover HA complet si ce n'est pas testé et réellement fonctionnel.
- Aucune clé privée ou identifiant en dur. Pas de mode admin caché ; pas de commande distante arbitraire, pas de confiance dans le SSID seul.
- Si une exigence ne peut pas être implémentée, documente précisément le blocage et propose un prototype ou un test de faisabilité.

## Livrable attendu de cette première passe
- Code Rust compilable (protocole versionné, hub Ethernet virtuel, FDB MAC, filtrage de base, tests unitaires).
- Tests d'intégration autonomes sur réseau simulé + première liaison chiffrée client/serveur de labo si réalisable dans l'environnement.
- Spécification de pilote Windows et une preuve de faisabilité isolée, sans installation en production.
- Squelettes de service Windows, console Web, client graphique lorsque les outils sont présents ; sinon interfaces/API + guide de build Windows.
- CI, scripts de build/test, backlog mis à jour, rapport `docs/ETAT_IMPLEMENTATION.md` listant les fonctionnalités démontrées vs non réalisées.

**N'arrête pas le travail au stade du planning** : développe et teste réellement les lots sans attendre une validation supplémentaire, tant que tu restes en laboratoire et dans le dépôt. Ne revendique pas une compatibilité Windows Server 2025 sans preuve.
