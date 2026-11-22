# Adaptateurs L2/L3 et administration des postes — plan validé

Date de conception : 10 novembre 2026. État courant : voir PASSATION_RECETTE_ADAPTATEURS_CHAT.md. Les sections historiques ci-dessous décrivent des jalons successifs ; elles ne remplacent pas la passation actuelle.

## Base vérifiée et portée

Dépôt principal, branche `main`, HEAD observé `47346a82`. La reprise phase 10 et son état distinguent PnP/IPC validés en laboratoire et données NDIS non validées. `UnavailableAdapterProvider` ne fournit aucune ouverture réussie ; `VpnProfile` est un profil utilisateur local sans autorité machine. Les interfaces simulées ne prouvent aucune connexion. Le client actif plus récent décrit par l'utilisateur (identité machine, Always On, reconnexion) doit être retrouvé et comparé avant toute modification du moteur : son équivalence avec ce checkout n'est pas démontrée.

Le document non suivi `Kermaria_VPN_Integration_Modele_SoftEther_2026-11-09.md` et les autres travaux existants sont préservés. Ce plan n'autorise aucune mutation HOME.BZH, installation de pilote ou nouvelle campagne VM.

## Décisions fonctionnelles

- Fenêtre WPF « Adaptateurs réseau VPN » obligatoire : nom, type L2/L3, état réel, adresses, diagnostics, profils affectés et actions selon permissions. Sélecteur de carte compatible dans chaque profil. Parcours inspiré de la gestion SoftEther ; aucune revendication de compatibilité protocolaire générale.
- Cartes persistantes, type immuable, identité logique Kermaria stable ; GUID Windows observé séparément. Recréation après suppression externe avec restauration des affectations et signalement des écarts.
- Plusieurs profils par carte, une session active par carte. Connexions simultanées sur cartes différentes si routes et DNS compatibles ; conflit refusé explicitement. Suppression/réaffectation active : action explicite « Déconnecter puis appliquer ».
- Console admin : inventaire, cartes, profils, affectations, connexion/déconnexion, Always On, permissions, résultats et audit. Délégations séparées : usage/mode de trafic, gestion des cartes, profils/affectations et Always On. Aucun droit privilégié déduit de l'affichage d'un bouton.
- Enrôlement explicite et identité machine révocable. Canal de gestion persistant authentifié bidirectionnel ouvert par le client, indépendant du tunnel ; commandes poussées par le serveur. Pas de port entrant client requis par ce choix.
- Configuration centrale versionnée, états demandé/en attente/appliqué/en échec, retour d'exécution obligatoire. Opérations différées hors ligne, rapprochement des états au retour.
- Always On : tunnel machine avant session et maintenu après ouverture de session, sans tunnel utilisateur ajouté. Pas d'ACL supplémentaire propre à la préconnexion ; conserver authentification, autorisation du hub, isolation et politique serveur existantes. Ne pas interpréter le VLAN comme une autorisation universelle.
- L2 : DHCP par défaut ou IP statique administrée. Cible déclarée par l'utilisateur : SRV-17 DHCP, UCG-Fiber relais ; chemin, bridge et portée DHCP à vérifier, sans valeurs actives de production.
- L3 : adresse, routes et DNS autorisés fournis centralement ; retrait des paramètres appartenant à la session à sa fermeture.
- Modes réseaux autorisés/tout Internet sélectionnables par l'utilisateur dans les permissions centrales ; choix persistant au niveau machine, visible par l'admin. Reconnexion sans blocage Internet hors VPN ; aucune option de blocage prévue.

## Dérogation et récupération

- Un mot de passe alphanumérique commun au parc, défini depuis l'admin et synchronisé par canal authentifié ; minimum 12 caractères, temporisation progressive, aucun secret dans les journaux. Conserver un vérificateur protégé localement pour usage hors ligne, pas une copie lisible ; bibliothèques cryptographiques éprouvées uniquement. Ce mot de passe n'authentifie ni tunnel ni console admin distante.
- Rotation versionnée avec réception par poste ; hors ligne, ancienne version utilisable jusqu'à synchronisation. Audit : poste, identité Windows observée, motif, opération, valeurs avant/après expurgées, durée et résultat. Le secret partagé ne prouve pas l'identité humaine.
- Dérogation : déconnexion/suspension reconnexion, profil déjà provisionné, affectation compatible, IP/DNS/routes VPN et mode de trafic, selon droits autorisés. Aucun contournement des droits serveur. Création/suppression de cartes non ajoutées aux droits de dérogation retenus ; délégation normale distincte.
- Durée par défaut d'une heure ; défaut et maximum configurables par poste/groupe depuis l'admin, expiration obligatoire, redémarrage sans prolongation.
- **Toute nouvelle configuration centrale valide reçue met fin immédiatement à toute dérogation**, même sans conflit de paramètres. Même version retransmise : pas de changement. Hors ligne : expiration locale ou application à réception ; aucune annulation distante instantanée prétendue.
- À expiration/annulation : dernière configuration centrale valide reçue. Bouton local sans mot de passe « Annuler la dérogation et réappliquer la configuration centrale ». Le service et le canal de gestion restent actifs lorsque le VPN est désactivé.
- Code de secours distinct par poste, préparé/synchronisé avant panne, usage unique persistant après reboot, renouvellement suivi après utilisation. Sans réseau, aucune distribution serveur instantanée possible.
- Interface de dérogation après ouverture de session ; accès Windows local de secours à préparer. Pas d'intégration à l'écran de connexion dans ce périmètre.

## Lots d'implémentation et dépendances

| Lot | Travail et points d'intégration | Dépendances et preuve attendue |
|---|---|---|
| AG00 | Identifier checkout et version réellement actifs, politique machine, Always On et fournisseur L3 ; cartographier écarts avec ce HEAD | Premier préalable ; chemins, commits et preuves reproductibles, sans mutation distante |
| AG01 | Contrats versionnés : ManagedAdapter, MachineProfile, Enrollment, DesiredConfiguration, ObservedState, ManagedOperation, OverridePolicy ; identité organisation/poste, révisions et générations | AG00 ; validation type/carte, références, transitions et migration sans transformer les profils locaux en autorisations |
| AG02 | Enrôlement, canal de gestion et commandes typées dans service/API ; authentification, autorisation serveur, révocation, anti-rejeu, idempotence durable et audit | AG01 ; faux serveur, mauvais poste/organisation, ordre périmé, doublon après crash, perte réseau et reconnexion ; aucun shell arbitraire |
| AG03 | Configuration désirée/observée, stockage machine protégé, application sérialisée et réconciliation après panne | AG02 ; reprise sur crash, version périmée refusée, état en attente distinct du succès, suppression externe détectée |
| AG04 | Fournisseurs L2/L3 dans `windows/client/Kermaria.Agent`, cycle de vie par identité exacte ; packaging et signatures séparés | AG01, AG03 et moteur qualifié ; deux cartes, reboot, retrait, échecs partiels, coexistence NIC physiques ; L2 bloqué tant que données NDIS non prouvées |
| AG05 | Affectations, réservation exclusive, routes/DNS, conflits, Always On machine et choix de trafic persistant | AG03–AG04 ; connexion avant session, exclusivité concurrente, nettoyage ciblé, panne et reconnexion sans blocage Internet |
| AG06 | Dérogation, secret commun/rotation, secours à usage unique, expiration et priorité centrale | AG02–AG03 ; hors ligne, reboot, recul horloge, rotation, replay secours, changement central sans conflit, restauration échouée signalée |
| AG07 | Fenêtre WPF et propriétés des profils ; écrans Web postes/cartes/politiques/opérations dans `server/web`, API dans `server/control-api` | AG01–AG06 pour commandes réelles ; maquettes intermédiaires LAB_ONLY, refus autorisation côté service/API, états accessibles et sans faux succès |
| AG08 | Recette isolée complète et documentation opérateur/récupération | Tous ; preuves natives indexées et écarts explicites avant toute déclaration de livraison |

## Critères de recette et retour arrière

Créer, renommer, supprimer et recréer réellement L2/L3 ; conserver identité/affectations après reboot ; prouver trafic L2 et L3 bidirectionnel, DHCP de laboratoire et DNS/routes, sans accès direct contournant le tunnel. Vérifier Always On avant session, fonctionnement après session, modes de trafic, conflits et non-altération des NIC physiques.

Prouver commande admin et résultat client, application différée, permissions locales, dérogation hors ligne, secours consommé une seule fois, expiration locale, réception de nouvelle politique annulant immédiatement la dérogation et restauration sans mot de passe. Injecter erreurs d'application : ne jamais annoncer un retour réussi si la configuration n'est pas rétablie. Vérifier borne temporelle malgré reboot/changement horloge avec primitives système et stockage protégés à concevoir dans AG06.

Avant toute intervention native autorisée : inventorier identités exactes et paramètres possédés par Kermaria, définir retrait ciblé et récupération locale. Revenir uniquement sur les ressources créées/modifiées par l'opération ; ne pas restaurer silencieusement une politique centrale révoquée. Réseau DHCP réel, signature, HVCI, Windows Server 2025 et performances restent à vérifier sur les cibles prévues.

## État initial du document

Plan et décisions documentés. Aucun contrat nouveau compilé, aucune fonctionnalité nouvelle testée, aucun pilote compilé/installé, aucune modification HOME.BZH. Prochaine étape : AG00, puis AG01 sur la base de code réellement destinée au produit.


## État actuel de l’implémentation

Les contrôles ci-dessous sont locaux. Le dernier scénario ciblé utilise les bibliothèques et des observations construites. Les builds .NET et Web ne démontrent pas le trafic ou le cycle de vie Windows d’une carte.

| Lot | État du code | Preuve actuelle et reste à faire |
|---|---|---|
| AG00 | Base du client 0.7 identifiée ; chantier déplacé dans le projet | Commits et chemins recensés ; V0.7 conservée |
| AG01 | Contrats versionnés et validation implémentés | Compilation et scénario ciblé réussis |
| AG02 | Enrôlement distinct, canal machine et commandes typées raccordés | Boucle WebSocket locale vérifiée ; authentification TLS native et déploiement à qualifier |
| AG03 | Journal, reprise des ordres et ressources après échec partiel implémentés | Reprise après réouverture et rapprochement ciblé vérifiés ; résistance native au crash à qualifier |
| AG04 | Wintun et miniports L2 LAB_ONLY raccordés ; création et retrait source disponibles | Source .NET compilée ; variante pilote gérée sans build WDK, signature ni installation |
| AG05 | Affectations, réservations, droits réseau signés, Always On et choix IPv4 raccordés | Scénario logiciel réussi ; pré-logon, DHCP/coexistence, NAT et retrait natifs à qualifier |
| AG06 | Suspension, profil temporaire, autre carte, routes, DNS et mode temporaire raccordés | Vérificateurs, priorité centrale et permissions vérifiés localement ; changement d’adresse encore lié au profil provisionné |
| AG07 | Fenêtre WPF, propriétés des profils et console Web raccordées | Builds réussis ; parcours avec service déployé à vérifier |
| AG08 | Recette courte et récupération documentées | Recette native autorisée et qualification finale à réaliser |

La création L2 peut exiger un nouvel enrôlement pour le LUID observé. Le service rapporte cet état et attend la correction avant d’annoncer une configuration appliquée. IPv6 et la coexistence DHCP avec d’autres sessions restent incomplets.

Le nettoyage d’AppData a été préparé avec copies vérifiées des documents, identifiants, sources modifiées et du dernier MSI recensé. Sa suppression a été refusée par la politique d’exécution. Le dossier reste présent à ce relevé. Le compte rendu local est dans `docs/NETTOYAGE_APPDATA_20261111.md` du dépôt principal.

Les sections d’avancement qui suivent conservent les jalons de construction du lot.
## Avancement du 11 novembre 2026

AG00 vérifié sur le poste de travail. AG01 implémenté dans une bibliothèque commune et validé par un scénario local unique. Le calcul du rapprochement d'AG03 est disponible pour les cartes déjà identifiées par une future source d'inventaire fiable. Le canal authentifié AG02, le stockage et l'exécution d'AG03, puis AG04–AG08 restent à livrer. Voir [l'état d'implémentation](ETAT_IMPLEMENTATION.md#adaptateurs-administrés-l2l3--11-novembre-2026).

### Raccordement du canal de gestion

L'API et le service Tunnel compilent avec un canal WSS facultatif. L'enrôlement administré s'appuie sur un certificat machine déjà approuvé, une identité d'enrôlement propre aux adaptateurs et une date d'expiration. L'API permet d'enrôler, révoquer, publier une configuration et mettre un ordre en attente. Le journal client distingue la réception, le résultat d'exécution et la reprise après interruption. Le scénario local valide le protocole en boucle locale avec un exécuteur simulé. Le déploiement, le handshake mTLS natif et les fournisseurs de cartes n'ont pas été essayés.

Le service refuse les mutations natives tant que le fournisseur est indisponible. Restent l'inventaire Windows, l'exécuteur natif, les affectations et conflits en service, les dérogations et les écrans. Voir [configuration et limites du canal](../shared/Kermaria.ManagedAdapters/README.md#canal-de-gestion).

### Observations et fournisseur de cartes L3 de laboratoire

Le serveur conserve la dernière observation du poste et sa date de réception. Le statut du canal, l'état d'application et la présence Windows de la carte sont distincts. Le fournisseur Wintun est compilé et désactivé par défaut. Un UUID SMBIOS explicite active son cycle de vie sur la VM Hyper-V de laboratoire correspondante. Son périmètre actuel est la création, le renommage, le retrait et le rapprochement de cartes L3 seules. Les connexions, les profils, les routes, le DNS, le L2 et les dérogations restent à raccorder. Aucun essai Windows natif n'a été exécuté.

### Fenêtre locale et règles de coexistence

La fenêtre WPF « Adaptateurs réseau VPN » lit par IPC authentifié les noms, types, états Windows, adresses observées et profils affectés. Elle indique explicitement une gestion absente ou un inventaire indisponible. Elle est compilée en lecture seule. Le sélecteur de carte par profil et les actions locales restent à réaliser.

Les règles de coexistence contrôlent les réservations, les recouvrements de préfixes et les DNS. Le choix de trafic autorisé est conservé dans le journal et retiré lorsqu'une nouvelle politique le révoque. Ces règles sont validées dans le scénario local et attendent le raccordement à l'exécuteur de sessions. Le mode DHCP ou Tout Internet exige encore une qualification de coexistence.

### Sessions L3 directes et démarrage machine

Le fournisseur de laboratoire accepte les profils d'accès machine déjà provisionnés, en IPv4 /30 direct. Il conserve la carte entre deux sessions, contrôle l'exclusivité, vérifie les recouvrements d'adresses et de transport et publie la génération de session observée. La déconnexion cible cette génération et vérifie le retrait des paramètres associés. Un profil Always On appliqué peut être lancé depuis le service sans ouvrir la session Windows. Les connexions locales historiques sont écartées quand ce fournisseur LAB_ONLY est explicitement activé afin que les deux contrôleurs ne se concurrencent pas sur le même poste.

Le démarrage automatique conserve l’identifiant de la session machine et la génération de sa carte. À la réception d’une révision centrale qui retire l’affectation ou modifie la connexion, le service annule cette session dès l’enregistrement de la révision. Le rapprochement attend la confirmation du nettoyage avant de libérer la réservation ou de tenter une autre connexion machine. Un changement de libellé ou de délégation locale conserve le tunnel. Le contrôle ciblé `--managed-alwayson-revocation` exerce la réception de la révision, l’annulation et le nettoyage sur doubles. Le démarrage avant ouverture de session et la reconnexion sur un tunnel Windows admis restent à qualifier.

Les routes supplémentaires, DNS administrés, Tout Internet et DHCP ne sont pas pris en charge par ce fournisseur. La connexion réelle, le pré-logon, le retrait et la coexistence n'ont pas été qualifiés sur une VM.

### Console Web des postes

La rubrique Clients affiche l'inventaire des postes enrôlés, la dernière observation, les cartes, profils et résultats d'ordres. La capacité dépend du listener de gestion activé et des droits du rôle. Les actions comprennent l'enrôlement, la révocation, la publication du document JSON, la mise en attente d'une application et les ordres de connexion ou déconnexion. La déconnexion cible l'identifiant de session observé. Le build TypeScript/Vite et l'API Release sont réussis. Le parcours Web n'a pas été essayé avec un service déployé.

### Dérogation locale de suspension

La console HTTPS peut définir le mot de passe du parc et émettre un code de secours par poste. Le serveur conserve des vérificateurs salés et les transmet sur le canal machine selon les révisions de politique. Le service les conserve sous DPAPI dans le compte du service. La fenêtre WPF accepte le mot de passe ou le code pour la suspension. L'agent journalise l'autorisation avec le SID Windows observé, consomme durablement le code avant effet et distingue suspension confirmée et fermeture à confirmer.

La dérogation prend fin à la première échéance UTC ou monotone, au redémarrage du service si son repère monotone est perdu, à l'annulation locale ou à l'acceptation d'une nouvelle révision centrale. Un doublon de révision conserve l'échéance. L'annulation déclenche la reprise du profil Always On déjà appliqué si les conditions le permettent. Une configuration centrale encore en attente nécessite son ordre d'application. Les changements locaux de profil, d'affectation, d'IP, de DNS, de routes et de mode de trafic restent hors de ce parcours.

Le scénario local unique couvre les vérificateurs, la temporisation, le secours à usage unique, l'expiration, la révision centrale prioritaire et l'accusé de réception sur boucle locale. Le parcours natif hors ligne, le coffre DPAPI du service et la restauration de trafic n'ont pas été exercés.

### Routes et DNS L3

Les profils L3 de laboratoire acceptent les routes IPv4 privées et les DNS de leur configuration centrale quand le profil d'accès préprovisionné reçoit un droit réseau signé compatible. Chaque route est vérifiée à chaque renouvellement du droit. Le filtre effectif et le gestionnaire de routes utilisent le sous-ensemble demandé. Le retrait vérifie aussi la disparition des routes de session. Le mode Tout Internet reste indisponible avec le format de droit réseau actuel, qui borne l'accès aux préfixes privés.

Le [scénario natif court](RECETTE_ADAPTATEURS_GERES.md) est prêt pour une VM et une installation explicitement autorisées. Le sélecteur WPF de carte par profil, le cycle produit L2 et DHCP, le mode Tout Internet, les dérogations autres que la suspension et la recette native restent ouverts.

### Sélecteur de carte par profil dans WPF

La fenêtre des adaptateurs expose les cartes compatibles quand la révision machine est appliquée et délègue la gestion des affectations. Le service vérifie de nouveau la délégation, la carte observée et l'affectation précédente. Une session active exige l'action « Déconnecter puis appliquer » sur la génération observée. Le choix local est journalisé pour la révision appliquée et remonte dans l'observation de la console Web. Quand une nouvelle révision centrale est appliquée, ses affectations reprennent la priorité. Un ordre arrivé avec une affectation périmée est refusé sans connexion sur une autre carte.

Les builds WPF, service, API et Web ainsi que le scénario local ciblé ont réussi. Le clic WPF et la réaffectation d'une carte réelle restent à qualifier en VM. Le sélecteur utilise la délégation normale. L'affectation temporaire par mot de passe de dérogation reste à implémenter.

### Dérogation pour un profil provisionné

La fenêtre WPF expose « Connecter temporairement » quand la politique appliquée autorise l’usage d’un profil provisionné. L’agent vérifie le profil, sa carte présente, la révision et le vérificateur local avant d’engager la connexion. Le tunnel conserve les contrôles ordinaires d’admission et de coexistence. Le journal lie la dérogation au profil exact et le service lie sa fermeture à l’identifiant de cette session. L’échéance monotone et l’échéance UTC, l’annulation et la réception d’une nouvelle révision centrale signalent la fermeture de cette seule session. La reprise de la politique centrale attend que le nettoyage de la session temporaire soit confirmé.

Le service, l’API et le WPF compilent. Le scénario local ciblé couvre un profil inconnu, une révision périmée et la différence entre une nouvelle révision et un doublon sur le canal. La connexion et la fermeture natives restent à vérifier. L’affectation temporaire à une autre carte, les changements locaux d’IP/DNS/routes et le mode de trafic sous dérogation restent ouverts.

### Carte de session temporaire

Le WPF propose les cartes présentes, libres et de type compatible lors de la connexion temporaire d’un profil provisionné. Le choix d’une autre carte exige le droit de dérogation `AssignCompatibleAdapter` en plus de `UseProvisionedProfile`. Le service revérifie la disponibilité et la politique. Le choix reste lié à la session de dérogation et ne modifie pas l’affectation ordinaire du profil. La console distingue cette session et peut demander sa fermeture par son identifiant et sa génération exacts.

Le scénario local ciblé couvre le refus sans délégation, la conservation de l’affectation ordinaire et le rejet d’une connexion ordinaire ou d’une déconnexion visant une autre session. Les builds du service, du WPF, de l’API et du Web réussissent. Le cycle natif Windows reste à qualifier.

### Routes et DNS sous dérogation

Lors d’une connexion temporaire, le WPF permet de remplacer les routes ou les DNS si la politique accorde aussi `ChangeNetworkSettings`. Les paramètres sont réservés dans le journal pour cette session. La politique centrale et le profil ordinaire restent intacts. Pour un profil L3 à droit réseau signé, le service contrôle que chaque préfixe demandé est inclus dans un préfixe signé et que chaque DNS appartient aux routes retenues. Il répète ces contrôles à chaque renouvellement du droit. L’adresse d’interface reste celle du profil provisionné et liée à l’admission du tunnel.

Le scénario local couvre le refus sans délégation, le refus de changer l’adresse liée au profil, le rejet d’un préfixe qui dépasse le droit signé et le rejet d’un DNS hors du sous-ensemble retenu. Il reste à qualifier la configuration et le retrait réels des routes et DNS sous Windows. La modification d’adresse sous dérogation exige une adresse autorisée par l’admission du relais. Le L2 avec DHCP et le mode Tout Internet restent ouverts.

### Mode Tout Internet IPv4

Le choix WPF est enregistré par profil pour sa prochaine connexion, lorsque la révision appliquée autorise `SelectTrafficMode`. La dérogation peut aussi choisir un mode pour sa seule session si la politique accorde `ChangeTrafficMode`. La console distingue le choix enregistré du mode d’une session observée.

Le relais ne signe la sortie IPv4 publique que si le rattachement protégé du poste contient `allowInternetEgress: true` et que la politique réseau du poste autorise toujours son accès. La passerelle exige son propre opt-in pour ce pair. Le client conserve les règles privées signées et ne capte les préfixes publics que lorsque le mode le demande et que le droit le permet. Les préfixes spéciaux sont exclus, et les points de contrôle IPv4 du mode restent joignables via des routes d’exception suivies. La passerelle reste soumise à la préparation de son NAT. [Registre IPv4 de l’IANA](https://www.iana.org/assignments/iana-ipv4-special-registry/) · [Vérification de route Windows](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getbestroute)

La passerelle, l’API, l’agent et les clients compilent. Le scénario local vérifie le droit signé, le filtrage client/passerelle, la préférence et la dérogation séparées. Le chemin NAT, le routage Windows, le retrait des routes et les paramètres DNS effectifs restent à qualifier sur le scénario natif. Ce mode traite IPv4. L’extension à IPv6, la dérogation d’adresse IP et le L2 avec DHCP restent ouverts.

### Ethernet L2 sur miniport préinstallé

Le service Tunnel peut maintenant observer et prendre en charge un miniport LAB_ONLY préinstallé. Le fichier protégé du canal accepte `lab_ethernet_bindings` avec `adapter_id`, `instance_hex` et `mac_hex` pour chaque carte logique. Un UUID SMBIOS de VM reste obligatoire. Le profil d’accès doit provenir du manifeste machine L2 existant, autoriser SYSTEM et correspondre au LUID, à l’identité noyau et au MAC observés. Le démarrage requiert le jeton effectif du service `KermariaVpnTunnel` et réutilise l’admission DATA_TRIAL.

En DHCP, le service confirme la présence d’une adresse IPv4 préférée obtenue par DHCP, l’état Up et l’accusé d’admission. Il conserve la configuration Windows du miniport et exige un segment sans passerelle IPv4. Pour une adresse statique, il vérifie l’état préconfiguré de Windows, les DNS déclarés et l’absence de routes étrangères au sous-réseau. Les réservations L2 et L3 sont contrôlées ensemble et le service refuse les recouvrements de chemins de contrôle. Une coexistence avec DHCP reste refusée tant que le modèle de conflit repose sur les préfixes déclarés. La création, le renommage et le retrait PnP des miniports restent à raccorder.

Une variante source WDK isolée `KermariaVpnLabManagedDataTrial` sélectionne le SID exact du service Tunnel au lieu de celui de l’ancien service pilote. Les options sont `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true` et `KvpLabManagedTunnelService=true`. Le fichier INF source et les chemins de build sont distincts. Le choix du SID n’est pas configurable à l’exécution. La configuration du service et le jeton résultant doivent être vérifiés dans la VM autorisée. [SID de service Windows](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)

Le service, le WPF et l’API compilent. Le scénario local couvre la compatibilité de deux réseaux L2/L3 statiques, le contrôle du chemin de transport et le refus de coexistence DHCP non vérifiable. Le projet WDK a été lu et son XML vérifié. La variante n’a été ni compilée sous WDK, ni signée, ni installée. DHCP sur le segment de test, trafic natif mixte et retrait restent à qualifier.

### Renommage et retrait d’un miniport Ethernet

Pour un miniport préinstallé, le rattachement protégé peut aussi contenir `pnp_instance_id` et `windows_interface_id`, avec `allow_rename` et `allow_removal` séparés. Ces droits exigent le jeton du service Tunnel et le même nœud racine, GUID Windows, identifiant noyau et MAC observés. Une carte non présente mais toujours connue de PnP, ou dont le GUID reste visible, est indisponible. Elle ne permet pas de conclure au retrait.

Le renommage utilise le GUID Windows confirmé. Le retrait passe par `DIF_REMOVE` sur le seul nœud réseau racine feuille, après fermeture de sa session si nécessaire. Le service vérifie ensuite la disparition du nœud et de l’interface. Le paquet du magasin de pilotes reste en place. Une fermeture non confirmée ou une identité modifiée arrête l’opération. [Retrait d’un périphérique avec SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/using-setupapi-to-uninstall-devices-and-driver-packages) · [Inventaire des nœuds non présents](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_locate_devnodew)

Le service compile. Le scénario local vérifie que le rapprochement cible le GUID exact pour renommer ou retirer et refuse le renommage actif sans déconnexion explicite. Les appels SetupAPI et le changement d’alias restent à exercer en VM. La création et la recréation automatiques doivent encore provisionner le paquet signé, l’identité du nouveau nœud et un profil machine enrôlé pour le LUID et le MAC correspondants.

### Création et recréation Ethernet avec paquet préparé

Un rattachement LAB_ONLY peut autoriser la création via `create_package` avec `published_inf`, `inf_sha256`, `sys_sha256` et `cat_sha256`. Le paquet géré doit déjà être préparé dans le magasin de pilotes Windows. Le service vérifie ces empreintes et laisse Windows appliquer sa politique de signature. Le nœud PnP racine est déterminé par `adapter_id` et doit correspondre à `pnp_instance_id` dans le rattachement protégé. En mode création, le GUID Windows est observé après installation. L’identité noyau et le MAC proviennent du rattachement protégé, puis le service vérifie que le nouveau miniport correspond au paquet sélectionné. [Sélection d’un pilote pour un périphérique précis](https://learn.microsoft.com/en-us/windows/win32/api/newdev/nf-newdev-diinstalldevice) · [Emplacement de l’INF dans le magasin Windows](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupgetinfdriverstorelocationw)

La recréation vérifie d’abord l’absence du nœud. Un nœud déjà présent ou non présent mais toujours enregistré ne déclenche pas de seconde création. Un profil dont le LUID ne correspond plus reste en attente d’un nouvel enrôlement sur la VM. Une application ordonnée rapporte alors `ethernet_enrollment_required`. Après enrôlement, l’opérateur peut soumettre un nouvel ordre sans recréer le miniport. Si une interruption laisse une inscription PnP incomplète, le service conserve le nœud pour diagnostic. La recette native devra notamment vérifier ce cas et le retour arrière.

Le service compile et le scénario local couvre la recréation du même identifiant logique avec un nouveau GUID Windows et le refus de recréer tant qu’une session reste réservée. Aucun paquet n’a été ajouté, installé ou chargé. La validation WDK, la signature, le cycle natif et le réenrôlement après changement de LUID restent à réaliser dans le laboratoire autorisé.

### Reprise après application partielle

Le journal conserve désormais les identités et générations des cartes impliquées dans un ordre d’application avant tout effet natif. Un échec conserve cette liste après réouverture. Le rapprochement suivant observe aussi ces ressources et peut demander leur retrait si elles ne sont plus dans la configuration désirée. Seule une application entièrement confirmée efface la liste. La console et le WPF signalent les cartes dont le retrait reste à vérifier.

Le scénario ciblé reproduit un échec d’application, la réouverture du journal et une nouvelle révision supprimant la carte créée par la tentative échouée. Il vérifie le GUID visé et la conservation de la dernière révision réellement appliquée. Le cycle après crash Windows reste à qualifier.

### Coexistence fondée sur un bail DHCP observé

Le contrôle des sessions peut utiliser un instantané DHCP pris sur l’interface Windows et lié à la session, à la génération de carte et à l’identifiant de l’échantillon. Il vérifie les adresses préférées issues de DHCP, les routes et les DNS réellement présents. La configuration centrale reste en mode DHCP. Le contrôle de coexistence utilise uniquement une vue temporaire du réseau observé.

Une session supplémentaire peut être autorisée après acquisition d’un bail vérifiable sur le miniport L2. Avant cette acquisition, la coexistence reste refusée. Le service revérifie périodiquement les réseaux, DNS et chemins de contrôle des sessions actives. Il demande l’arrêt de la session DHCP si son bail devient incompatible ou invérifiable. La fenêtre réelle de détection et le retrait natif restent à mesurer. Une nouvelle session DHCP ne peut donc pas encore être établie en parallèle d’autres sessions sans bail préalable vérifiable.

Le scénario ciblé accepte un réseau DHCP distinct du réseau L3, refuse un relevé d’une autre session ou génération et refuse un bail renouvelé qui recouvre le réseau L3. Le service compile. L’acquisition DHCP, le renouvellement, la continuité L3 et la fermeture native restent à qualifier dans le laboratoire.

### Validation WDK réelle

Le 11 novembre, la variante gérée a été compilée en Release x64 dans la VM WDK existante. MSBuild, InfVerif et Inf2Cat rendent 0. Le catalogue reste NotSigned. Le [relevé exact](PREUVE_WDK_ADAPTATEURS_GERES_20261111.md) conserve les références de source et empreintes. Le chargement, le trafic et le retour arrière attendent la signature acceptée et l’accès au client de laboratoire.
