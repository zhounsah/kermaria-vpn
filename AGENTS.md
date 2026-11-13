# Kermaria VPN — instructions permanentes Codex

## Finalité
Livre le résultat demandé dans la mission active, avec une preuve adaptée au résultat. Le code, les tests exécutés, l'état Git et l'état réel des systèmes concernés priment sur les anciens comptes rendus. Les documents de phase et les anciennes sessions sont des références historiques, pas des blocages automatiquement encore valides.

## Autonomie
Tu es responsable de l'exécution technique et de l'intégration. Dans le périmètre expressément autorisé par la mission, choisis les moyens adaptés : modifier le code, compiler, tester, lancer les services et essais prévus, créer des branches/worktrees, intégrer des commits, corriger les échecs et déléguer à des sous-agents lorsque cela apporte un réel gain. Ne redemande pas l'autorisation pour chaque opération courante, réversible et déjà couverte par la mission.

Ne réaudite pas sans raison un état déjà vérifié et inchangé. Privilégie une expérience qui tranche un blocage à un nouveau rapport. Ne crée pas de faux moteur, de fausse télémétrie ou de faux résultat `Connected`.

## Contexte
Décision active du 14 novembre 2026 : le transport principal est SSL-VPN propriétaire, TLS 1.3 sur TCP 443, avec mTLS. Le développement QUIC/UDP est suspendu ; conserver son code intégralement. Les preuves QUIC historiques ne qualifient pas TLS/TCP. Finaliser les phases 11/12 selon cette priorité, sans clôture avant recette native L2/L3, Windows, révocation, reconnexion et HA. WSS, traversée de proxy, OpenVPN et SSTP nécessitent leurs propres preuves de capacité et d'interopérabilité. Référence : `docs/REORIENTATION_SSL_TLS_20261114.md`.

Au début d'une mission, confirme rapidement le dépôt et le worktree réels (`git rev-parse --show-toplevel`, branche, `git status --short`). Consulte seulement les sources utiles à l'objectif. Préserve les modifications non liées et ne réinitialise pas globalement un worktree. Les sous-agents ont des périmètres de modification indépendants ; le responsable principal intègre et valide l'ensemble.

## Frontières d'exécution
La mission active définit exactement les machines, réseaux, services et opérations autorisés. Les VM de laboratoire `KVP*` explicitement identifiées peuvent être administrées selon cette mission, y compris depuis leur hôte Hyper-V ; cela n'autorise pas les modifications globales de l'hôte ou des autres VM. Toute intervention sur la production HOME.BZH, `KERMARIA-SRV-24/25`, les postes réels, les GPO, VLAN ou SoftEther exige un périmètre de production distinct et explicite, avec vérification de la cible, de l'impact et du retour arrière.

N'expose pas les secrets ni les clés privées. N'invente pas de cryptographie et ne désactive pas une protection pour faire passer un test. Ne contourne pas un refus de politique d'exécution par un autre canal ou une reformulation équivalente. Signale une autorisation externe manquante une fois, puis avance sur les travaux indépendants permis. Arrête une action irréversible, hors périmètre ou sans retour arrière crédible jusqu'à clarification de son autorisation.

## Validation et communication
Distingue code compilé, tests simulés, essais natifs et fonctionnement de bout en bout. La preuve d'une connexion repose sur les états effectifs et le trafic observé, pas sur un acquittement ou un service `Running`. Exécute les tests concernés par les changements et corrige les régressions attribuables à ces changements.

Retour final bref : résultat obtenu, commit/worktree, preuves et commandes significatives, éventuel blocage exact, prochaine action décisive. N'actualise les documents d'état que lorsque leur information change réellement.

- Pour les nouveaux travaux locaux, créer les worktrees, builds, caches propres au projet et artefacts temporaires sous le dossier du projet. Mettre les rapports Markdown dans `docs/` et les identifiants locaux dans un dossier exclu de Git avec ACL restreintes. Ne plus utiliser `%LOCALAPPDATA%\KermariaVPN` comme espace de build.
- En fin de lot, vérifier les sources et preuves à conserver, puis nettoyer les sorties de build temporaires du lot. Pour le dépôt de livraison local, conserver le dernier MSI vérifié. Vérifier les dépendances et l'espace réellement libéré. Sur VM, identifier précisément les ressources du lot et appliquer le périmètre et les autorisations prévus pour leur retrait.


## D├®monstration explicitement s├®par├®e
Mode UI-MOCK historique conserv├® : seulement avec ui_mock=LAB_ONLY, donn├®es fictives, sans appel VPN. Sans ce mode, console Web r├®elle. Client Kermaria.Client fictif et client Kermaria.L3Active.Client r├®el restent s├®par├®s.
