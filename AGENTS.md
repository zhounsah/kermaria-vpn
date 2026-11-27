# Kermaria VPN — instructions permanentes Codex

## Mission et gouvernance

Construire un VPN Windows autonome et administrable en entreprise pour remplacer progressivement SoftEther dans HOME.BZH. HOME.BZH est le premier environnement cible et guide la recette. Le produit commercial reste générique. SoftEther VPN Server Manager sert de référence fonctionnelle et ergonomique. La console Web constitue l’interface principale, en français et en anglais.

Le propriétaire décide des choix structurants et du passage en production. Son ChatGPT est le référent fonctionnel et architectural. Codex développe, intègre, instruit les arbitrages à partir du code et produit les preuves. Une instruction explicite récente du propriétaire prévaut sur un historique. Consigner les divergences et faire arbitrer toute modification structurante des exigences, du modèle de confiance ou de la topologie.

## Référentiel permanent

Consulter [l’index](docs/context/README.md) et les documents utiles à la mission. La vision, les exigences, les décisions approuvées et les critères de recette décrivent la cible. L’état du projet et les preuves datées décrivent ce qui a été constaté. À chaque changement significatif, actualiser l’état et le plan de conformité, ainsi que les décisions et critères affectés. Conserver la trace des décisions remplacées. Le contexte d’infrastructure est privé et documentaire. L’exclure des distributions et partages publics.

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

## Exigences actives

- Le client choisit L2 ou L3 à la connexion. Le serveur vérifie les droits explicites du mode demandé. L’installation du service moteur requiert une action de l’administrateur.
- Un compte local Password se crée avec un identifiant et un mot de passe. Le profil standard Password et l’authentification AD n’imposent ni certificat client ni empreinte. Le certificat client dépend du type d’authentification ou d’une stratégie explicitement activée. TLS authentifie toujours le serveur et protège les identifiants. Le mode mTLS reste disponible.
- Les opérations courantes s’effectuent sur les objets du produit depuis la console. L’application des droits se fait depuis le parcours de gestion et se confirme par observation du moteur. Les détails de confiance et de signature relèvent de l’administration avancée. Les signatures, l’anti-rejeu, la révocation, l’isolation et le refus par défaut restent obligatoires.
- TLS 1.3/TCP est prioritaire. TCP 443 est la cible lorsque la coexistence le permet et le port reste configurable. Le développement QUIC/UDP est suspendu et le code est conservé. Finaliser les phases 11/12 avec une recette Windows native L2/L3, révocation, reconnexion et HA. WSS, traversée de proxy, OpenVPN et SSTP ont leurs propres critères. Voir le [registre des décisions](docs/context/DECISIONS.md) et la [réorientation du 14 novembre](docs/REORIENTATION_SSL_TLS_20261114.md).
- KVD2 et l’achat d’un certificat EV ne sont pas des prérequis. Qualifier les pilotes tiers signés et leurs droits de redistribution. La preuve du trunk exige des trames 802.1Q observées sur une carte physique. Préserver Secure Boot, HVCI et la vérification TLS pendant les essais.
- Réutiliser les contrats et chemins de production existants. Documenter le coût, la migration et les garanties avant de proposer une refonte, un chemin parallèle ou un changement du modèle de confiance.

Au début d'une mission, confirme rapidement le dépôt et le worktree réels (`git rev-parse --show-toplevel`, branche, `git status --short`). Consulte seulement les sources utiles à l'objectif. Préserve les modifications non liées et ne réinitialise pas globalement un worktree. Les sous-agents ont des périmètres de modification indépendants ; le responsable principal intègre et valide l'ensemble.

## Frontières d'exécution
La mission active définit les machines, réseaux, services et opérations autorisés. Les VM de laboratoire `KVP*` explicitement identifiées peuvent être administrées selon cette mission, y compris depuis leur hôte Hyper-V dans la limite de ces VM. Toute intervention sur l’infrastructure réelle, AD/GPO, les interfaces physiques, les routes, les VLAN, SSTP ou les services VPN tiers exige un périmètre explicite et distinct, avec vérification de la cible, de l’impact et du retour arrière. L’exposition publique des services de gestion relève d’une décision du propriétaire.

N'expose pas les secrets ni les clés privées. N'invente pas de cryptographie et ne désactive pas une protection pour faire passer un test. Ne contourne pas un refus de politique d'exécution par un autre canal ou une reformulation équivalente. Signale une autorisation externe manquante une fois, puis avance sur les travaux indépendants permis. Arrête une action irréversible, hors périmètre ou sans retour arrière crédible jusqu'à clarification de son autorisation.

## Validation et communication
Distingue implémenté, compilé, testé sur fixture, observé nativement et validé de bout en bout. Pour valider une fonctionnalité, exécute le scénario réel et ses refus attendus sur le périmètre visé. La preuve d’une connexion repose sur les états effectifs et le trafic observé. La preuve d’application compare la demande et l’état du moteur. Exécute les tests concernés et corrige les régressions attribuables au changement. Consigne date, versions, environnement, commandes, observation, verdict et limites avec les liens vers les preuves.

Retour final bref : résultat obtenu, commit/worktree, preuves et commandes significatives, éventuel blocage exact, prochaine action décisive. N'actualise les documents d'état que lorsque leur information change réellement.

- Pour les travaux locaux, utiliser par defaut la racine officielle sur main, apres verification et preservation des fichiers locaux. Ne creer un worktree que pour un besoin reel de parallelisme ou isolation; jamais de worktree dans un autre worktree. A la fin du lot, integrer les commits verifies dans main, archiver les preuves uniques et retirer les worktrees devenus inutiles. Ranger les caches regenerables dans des dossiers identifiables, les nettoyer apres usage, et publier les binaires dans Releases/ a la racine. Ne plus utiliser %LOCALAPPDATA%\KermariaVPN comme espace de build.
- En fin de lot, vérifier les sources et preuves à conserver, puis nettoyer les sorties de build temporaires du lot. Pour le dépôt de livraison local, conserver le dernier MSI vérifié. Vérifier les dépendances et l'espace réellement libéré. Sur VM, identifier précisément les ressources du lot et appliquer le périmètre et les autorisations prévus pour leur retrait.


## Démonstration explicitement séparée

Le mode historique UI-MOCK utilise uniquement `ui_mock=LAB_ONLY`, des données fictives et aucun appel VPN. La console Web réelle est le mode par défaut. Le client de démonstration `Kermaria.Client` et le client réel `Kermaria.L3Active.Client` restent séparés.
