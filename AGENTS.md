# Kermaria VPN — instructions permanentes Codex

## Invariant commercial : coeur neutre et personnalisable (prioritaire)

**Principe non negociable : Kermaria VPN est un produit logiciel commercial generique.** Codex developpe les moteurs, les interfaces, les mecanismes et les outils d'extension. L'administrateur cree et implemente lui-meme ses organisations, hubs, politiques, ACL, routes, DNS, DHCP, plans IP, VLAN, certificats, automatismes et modules. Codex ne cree pas ces objets metier a sa place, sauf dans des fixtures de test independantes et explicitement designees.

### Installation vierge : zero configuration metier
- Aucun hub, tenant metier, tunnel, client inscrit, pool IP, VLAN, route, ACL metier, DNS, bridge, regle ou automatisme ne doit etre cree ou active automatiquement.
- Le coeur dispose d'une console de configuration initiale, de l'authentification des administrateurs, de la gestion des modules et d'une persistance fiable. En l'absence de configuration et d'autorisation, le trafic VPN est refuse par defaut.
- Tous les parametres reseau et identites sont configurables a l'execution via console Web, API ou CLI, avec validation, versionnement, journalisation, distribution, droits et retour arriere. Modification sans recompilation ; pas de hub, ACL, organisation, route, VLAN, port ou adresse forces.
- L2/L3, hubs, DHCP/DNS, routage, ACL, PKI, clients intelligents et transports sont des capacites et contrats extensibles. Les modules doivent pouvoir etre actives, desactives et mis a jour selon leurs dependances ; l'administrateur choisit les briques et leur configuration.
- La securite de base reste obligatoire : authentification, certificats optionnels via fournisseurs PKI configurables, validation des signatures/politiques, controle de revocation, anti-rejeu, isolation, droits explicites, refus par defaut. Ne jamais coder en dur les valeurs d'une autorite, d'une organisation ou d'un destinataire ; separez l'ancrage de confiance et les objets d'exploitation administrables.

### Neutralite des binaires et des livrables
- Aucune mention, valeur, IP, domaine, SID, MAC, nom de machine, nom de VLAN, certificat, service ou chemin personnel de environnements du developpeur ou d'un tiers ne doit etre integre dans les binaires, installateurs, manifestes de distribution, exemples actifs, profils par defaut et onboarding commercial.
- Les parametres historiques de qualification restent seulement dans des fixtures LAB clairement separees, non distribuees, et dans les archives de preuve. Les noms et les numeros de ports employes pour un banc ne deviennent pas des constantes commerciales.
- Un client vierge ne doit pas se connecter automatiquement a l'infrastructure du concepteur. Aucune operation de production ou promotion de fixture en configuration active lors du nettoyage.
- Definition of Done : installation neuve et neutre, creation des objets uniquement par un administrateur, runtime parametrable sans recompilation, absence de reference proprietaire dans les artefacts distributables, preuves de tests et revues de securite.

### Consolidation et nettoyage du depot
- Racine officielle unique : `C:\Users\zhounsah\Documents\Dev\Kermaria VPN` sur `main`. Les worktrees et branches annexes ne sont que des espaces temporaires de developpement.
- Inventorier toutes les branches, commits distincts, etats des worktrees et fichiers non suivis. Preserver explicitement les changements locaux de `main` avant toute fusion. Integrer les travaux pertinents avec merges/cherry-picks suivis, resolutions verifiees et tests. Ne pas copier les outputs de build depuis chaque worktree.
- Supprimer les branches terminees UNIQUEMENT si elles sont integrees, recouvrables et inactives, avec preuve de verification et approbation explicite avant suppression massive ou destruction de donnees non fusionnees. Pas de `git reset --hard`, pas de `git clean -fdx`, pas de purge globale de l'historique ou des checkpoints. Aucun secret dans Git.
- Utiliser les skills Codex installes `graphify` pour cartographier completement le projet, `filesystem-context` pour gerer les grands inventaires, `review-agent` pour les diffs reels et `verification-before-completion` avant toute affirmation de neutralite, de merge ou de suppression reussis.



## Finalité
Livre le résultat demandé dans la mission active, avec une preuve adaptée au résultat. Le code, les tests exécutés, l'état Git et l'état réel des systèmes concernés priment sur les anciens comptes rendus. Les documents de phase et les anciennes sessions sont des références historiques, pas des blocages automatiquement encore valides.

## Autonomie
Tu es responsable de l'exécution technique et de l'intégration. Dans le périmètre expressément autorisé par la mission, choisis les moyens adaptés : modifier le code, compiler, tester, lancer les services et essais prévus, créer des branches/worktrees, intégrer des commits, corriger les échecs et déléguer à des sous-agents lorsque cela apporte un réel gain. Ne redemande pas l'autorisation pour chaque opération courante, réversible et déjà couverte par la mission.

Ne réaudite pas sans raison un état déjà vérifié et inchangé. Privilégie une expérience qui tranche un blocage à un nouveau rapport. Ne crée pas de faux moteur, de fausse télémétrie ou de faux résultat `Connected`.

## Contexte

## Précisions actives du 16 novembre 2026
Le client choisit L2 ou L3 à la connexion ; un hub serveur ne fixe pas ce choix. Le serveur vérifie les autorisations explicites du mode demandé. L’authentification VPN peut utiliser les identifiants utilisateur vérifiés auprès d’Active Directory ; un fournisseur PKI et un certificat client ne sont pas obligatoires pour ce mode. TLS authentifie toujours le serveur et protège les identifiants ; les politiques signées, la révocation, l’anti-rejeu, l’isolation et le refus par défaut restent obligatoires. Le mode historique mTLS est conservé en option. L’installation du service moteur est une action explicite de l’administrateur, sans création automatique d’objets métier.

Décision historique du 14 novembre 2026 (authentification précisée ci-dessus le 16 novembre) : le transport principal est SSL-VPN propriétaire, TLS 1.3 sur TCP 443, avec mTLS. Le développement QUIC/UDP est suspendu ; conserver son code intégralement. Les preuves QUIC historiques ne qualifient pas TLS/TCP. Finaliser les phases 11/12 selon cette priorité, sans clôture avant recette native L2/L3, Windows, révocation, reconnexion et HA. WSS, traversée de proxy, OpenVPN et SSTP nécessitent leurs propres preuves de capacité et d'interopérabilité. Référence : `docs/REORIENTATION_SSL_TLS_20261114.md`.

Au début d'une mission, confirme rapidement le dépôt et le worktree réels (`git rev-parse --show-toplevel`, branche, `git status --short`). Consulte seulement les sources utiles à l'objectif. Préserve les modifications non liées et ne réinitialise pas globalement un worktree. Les sous-agents ont des périmètres de modification indépendants ; le responsable principal intègre et valide l'ensemble.

## Frontières d'exécution
La mission active définit exactement les machines, réseaux, services et opérations autorisés. Les VM de laboratoire `KVP*` explicitement identifiées peuvent être administrées selon cette mission, y compris depuis leur hôte Hyper-V ; cela n'autorise pas les modifications globales de l'hôte ou des autres VM. Toute intervention sur les infrastructures reelles, machines de production, GPO, VLAN ou services VPN tiers exige un perimetre explicite et distinct, avec verification de la cible, de l impact et du retour arriere. un périmètre de production distinct et explicite, avec vérification de la cible, de l'impact et du retour arrière.

N'expose pas les secrets ni les clés privées. N'invente pas de cryptographie et ne désactive pas une protection pour faire passer un test. Ne contourne pas un refus de politique d'exécution par un autre canal ou une reformulation équivalente. Signale une autorisation externe manquante une fois, puis avance sur les travaux indépendants permis. Arrête une action irréversible, hors périmètre ou sans retour arrière crédible jusqu'à clarification de son autorisation.

## Validation et communication
Distingue code compilé, tests simulés, essais natifs et fonctionnement de bout en bout. La preuve d'une connexion repose sur les états effectifs et le trafic observé, pas sur un acquittement ou un service `Running`. Exécute les tests concernés par les changements et corrige les régressions attribuables à ces changements.

Retour final bref : résultat obtenu, commit/worktree, preuves et commandes significatives, éventuel blocage exact, prochaine action décisive. N'actualise les documents d'état que lorsque leur information change réellement.

- Pour les travaux locaux, utiliser par defaut la racine officielle sur main, apres verification et preservation des fichiers locaux. Ne creer un worktree que pour un besoin reel de parallelisme ou isolation; jamais de worktree dans un autre worktree. A la fin du lot, integrer les commits verifies dans main, archiver les preuves uniques et retirer les worktrees devenus inutiles. Ranger les caches regenerables dans des dossiers identifiables, les nettoyer apres usage, et publier les binaires dans Releases/ a la racine. Ne plus utiliser %LOCALAPPDATA%\KermariaVPN comme espace de build.
- En fin de lot, vérifier les sources et preuves à conserver, puis nettoyer les sorties de build temporaires du lot. Pour le dépôt de livraison local, conserver le dernier MSI vérifié. Vérifier les dépendances et l'espace réellement libéré. Sur VM, identifier précisément les ressources du lot et appliquer le périmètre et les autorisations prévus pour leur retrait.


## D├®monstration explicitement s├®par├®e
Mode UI-MOCK historique conserv├® : seulement avec ui_mock=LAB_ONLY, donn├®es fictives, sans appel VPN. Sans ce mode, console Web r├®elle. Client Kermaria.Client fictif et client Kermaria.L3Active.Client r├®el restent s├®par├®s.
