# Kermaria VPN — périmètre validé et reprise

Date : 18 novembre 2026 (Europe/Paris).
Statut : périmètre expressément confirmé par l'utilisateur après entretien Q1–Q26. Document de référence pour la conversation suivante.

## Décisions de reprise

- Un compte local créé dans un hub peut se connecter dès l'application par l'administrateur. Le serveur applique les droits correspondants automatiquement.
- Le compte hérite des droits de ses groupes. Un refus l'emporte en cas de conflit. La console indique le droit effectif et son origine.
- Le client propose un mode simple qui sélectionne automatiquement la carte TAP et un mode avancé qui mémorise une association manuelle par connexion au hub.
- Le pont reste désactivé tant que l'administrateur n'a pas sélectionné et appliqué une interface. Le DHCP existant ou les réglages Windows fournissent l'adresse.

Ces décisions décrivent le comportement attendu. L'état d'implémentation et les preuves de recette sont suivis séparément.

## Précision prioritaire du 19 novembre : fonctionnement SoftEther

Instruction utilisateur : « En fait, il faut le même fonctionnement que SoftEther VPN ».

Le parcours principal est la création directe d'une connexion dans le client : nom de connexion, serveur DNS ou IP, port, hub, méthode d'authentification, compte et carte Ethernet virtuelle. Le client choisit L2/L3 selon les capacités configurées et autorisées. En L2, l'adressage vient du DHCP distant ou des réglages Windows normaux.

L'administrateur crée le hub, les utilisateurs/groupes, leurs méthodes d'authentification et droits, puis le pont explicite vers l'interface choisie. L'utilisateur se connecte avec les renseignements usuels de connexion. Aucun fichier exporté, rattachement à une organisation, certificat machine ou passage administrateur récurrent n'est un prérequis universel au mode utilisateur/mot de passe. Les droits locaux d'utilisation du client sont délégués explicitement lors de sa configuration initiale.

La vérification du serveur reste obligatoire avant la transmission des identifiants. Confiance système pour un certificat accepté, ou approbation explicite d'une autorité privée/d'un certificat avec information vérifiable. Aucun changement de certificat ou d'autorité n'est accepté silencieusement. Le serveur conserve authentification, droits, politiques signées, révocation, isolation et anti-rejeu ; ces mécanismes sont exploités automatiquement dans le parcours normal, sans manipulation de digests ou journaux par l'utilisateur.

L'import/export de profils reste une facilité facultative de distribution. Les commits `362f8839` et `51e8396e` ne réalisent pas encore le parcours direct et ne doivent pas être présentés comme son équivalent. La priorité est de raccorder client et serveur pour cette connexion directe ; une couche graphique qui exige toujours un profil technique préparé ne satisfait pas ce périmètre.

Cette précision réaffirme le modèle d'usage déjà décrit ci-dessous ; elle n'annonce pas une interopérabilité avec le protocole SoftEther. L'installation neutre et les frontières d'exécution restent applicables.

## Objectif prioritaire

Livrer un L2 réellement utilisable : un poste distant rejoint un réseau Ethernet physique à travers un hub Kermaria et un pont explicitement configuré. Le routeur et le DHCP existants fournissent les services IP. Aucun NAT ni DHCP intégré pour la première livraison.

L'analyse complète de SoftEther VPN sert à identifier les correspondances et les écarts utiles. Elle ne doit pas devenir un préalable interminable à la livraison. Les captures fournies montrent la gestion du hub, des utilisateurs et de leurs méthodes d'authentification, des groupes, du serveur RADIUS et des listes de filtrage. Elles sont des références d'usage, pas des instructions d'exécution sur l'infrastructure SoftEther.

## Périmètre fonctionnel confirmé

### Console et hubs

- Navigation centrée sur « Hubs — réseaux Ethernet virtuels ».
- Dans chaque hub : utilisateurs, groupes, authentification, droits, sessions, compteurs, MAC apprises, ponts, connexions en cascade, filtrage facultatif et journaux.
- Au niveau serveur : installation, mises à jour, interfaces d'écoute et certificat serveur.
- Organisations facultatives comme regroupements administratifs ; aucune obligation pour créer le premier hub.
- Administrateur serveur distinct de l'administrateur délégué d'un hub. Le second ne contrôle ni les interfaces physiques, ni les autres hubs, ni l'administration globale.

### Ethernet et pont physique

- Le hub commute les trames des connexions autorisées : échanges entre clients et réseau raccordé, ARP, DHCP et IPv6.
- Aucune liste obligatoire de MAC, d'IP ou de correspondants. Aucune restriction métier cachée.
- Filtrage L2/L3 et isolation des clients facultatifs et administrables. Isolation entre hubs et protection de l'administration obligatoires.
- Aucun accès VPN sans authentification et autorisation explicites. Une fois l'accès accordé, circulation normale dans le hub en l'absence de règles restrictives ; cela ne supprime pas le refus par défaut aux frontières d'accès.
- Pont créé explicitement entre un hub et une interface réseau du serveur, éventuellement une interface VLAN déjà configurée. Aucun pont à l'installation.
- Signaler les risques de boucle Ethernet. Trunks et affectations VLAN dynamiques reportés.
- Le réseau existant fournit routage et DHCP. Le serveur Kermaria n'impose ni passerelle, ni plan IP, ni NAT.

### Utilisateurs et authentification

- Utilisateurs internes et externes possibles.
- Comptes locaux avec mot de passe, AD, RADIUS ou certificat client, selon le choix administrateur et les fournisseurs configurés.
- Ni AD, ni PKI, ni mTLS obligatoires pour tous les comptes. TLS authentifie toujours le serveur et protège la connexion.
- Créer et activer un compte dans le hub applique ses accès au moteur sans publication technique supplémentaire.
- Paramètres communs par groupes ; exceptions individuelles explicites.
- Expiration facultative et limites de sessions simultanées configurables par compte/groupe. Aucune limite arbitraire héritée du LAB.
- Désactiver un compte coupe ses sessions et interdit une nouvelle connexion.

### Client Windows

- Profil : serveur, nom du hub, authentification et carte Ethernet virtuelle choisie.
- Plusieurs profils et cartes ; connexions simultanées vers des réseaux distincts sur des cartes distinctes.
- IP fournie par le DHCP distant ou configurée normalement dans Windows.
- Reconnexion conservant la carte et sa MAC ; aucune obligation d'épingler manuellement chaque MAC dans les droits d'un utilisateur.
- Connexion manuelle, à l'ouverture de session ou au démarrage de la machine ; reconnexion automatique configurable.
- Secrets conservés dans le stockage protégé du système.
- Confiance système pour les certificats serveur ; approbation explicite possible d'une autorité privée ou d'un certificat autosigné. Aucun changement inattendu accepté silencieusement.

### Intersites

- Connexions persistantes entre serveurs Kermaria reliant leurs hubs, comparables aux cascades SoftEther.
- Configuration explicite, reconnexion automatique, état réel visible.
- Ponts physiques configurés séparément à chaque extrémité.

### Application et exploitation

- Parcours normal : modifier, puis « Appliquer ».
- Signatures, versionnement, distribution et contrôles de cohérence automatiques. Digests, checkpoints et fichiers techniques réservés à une vue avancée.
- Conserver signatures, révocation, anti-rejeu, contrôle des droits et journaux ; simplifier leur exploitation sans les désactiver.
- Résultat confirmé par le moteur, ou erreur précise et exploitable.
- Changements courants sans redémarrage global ; interruptions annoncées et limitées aux éléments concernés.
- Sessions réelles : utilisateur, adresse distante, durée, MAC apprises et compteurs ; déconnexion administrative.
- Journaliser les actions sans mots de passe ni clés privées.
- Ne jamais assimiler configuration enregistrée, service Running et trafic fonctionnel.

## Ordre de livraison

1. Priorité absolue : L2 utilisable, serveur et client Windows, transport Kermaria TLS/TCP, hubs, authentification, pont physique, console claire et intersites.
2. Complément minimal demandé : IKEv2/IPsec pour l'accès IP sans client Kermaria, interopérabilité réellement testée avec les clients natifs Windows, macOS et iOS/iPadOS. Ne doit pas retarder le L2.
3. Ensuite : fonctions L3 avancées, HA avec bascule réelle, VLAN avancés.

L'équivalence fonctionnelle avec SoftEther ne promet aucune compatibilité avec son protocole. SSTP, OpenVPN et protocole SoftEther restent à examiner et planifier. QUIC/UDP suspendu, code conservé.

Installation commerciale neutre : aucun hub, compte VPN, pont ou réseau automatiquement créé. Configuration administrable sans recompilation, mises à jour préservant les données, sauvegarde/restauration et retour arrière documentés. Fixtures et identités LAB séparées des livrables.

## Critères de livraison du premier lot L2

1. Installer serveur et client Windows.
2. Créer un hub et un compte local depuis la console.
3. Activer un pont vers l'interface physique choisie.
4. Connecter un poste distant avec le client Kermaria.
5. Obtenir une adresse du DHCP existant à travers le tunnel et le pont.
6. Communiquer avec des équipements réels du réseau raccordé.
7. Observer sessions et trafic réels dans la console.
8. Couper une session, reconnecter, puis désactiver le compte et vérifier l'interruption et le refus ultérieur.
9. Vérifier séparément la cascade réelle entre deux serveurs et leurs réseaux de laboratoire.

L'ARP seul sur une fixture, un handshake TLS ou un état Connected ne suffisent pas à satisfaire ces critères.

## État technique transmis — ne pas confondre avec la cible

### Vérifié localement lors de l'écriture

- Dépôt officiel : `C:\Users\zhounsah\Documents\Dev\Kermaria VPN`, branche `main`, HEAD `c3460e86`.
- Modifications suivies préexistantes à préserver : `backlog/LOTS_CODEX.md`, `docs/ETAT_IMPLEMENTATION.md`, `docs/evidence/uxui-night-20261117/screenshots/README.md`. D'autres fichiers non suivis existent : ne pas les nettoyer globalement.
- Aucun changement de code ou d'infrastructure effectué pour rédiger ce document.

### Derniers constats opérationnels de cette conversation, à rafraîchir seulement si nécessaire

- SRV-25 : serveur 1.0.18 ; moteur `KermariaVpnServerEngine` installé et observé Running, écoute VPN 18443, gestion HTTPS 9443. SSTP/443 reste intact. Cela ne prouve pas un L2 fonctionnel.
- Politique effective de fixture en révision 2. Ancienne MAC autorisée `02:17:11:00:00:02`, différente de la MAC réelle du client LAB `22:3E:DC:AB:DD:34`.
- Correctif pilote `9502abd3` : contrôle production associé au SID du service canonique `KermariaVpnClientTunnel`. Preuves archivées dans `docs/evidence/native-engine-20261117/L2_SID_CORRECTION_20261118.md` et `native-l2-driver-state.json` (commit `c3460e86`).
- Client LAB : VM `KVP-NDIS080-CLIENT-B-20261111` sur SRV-01, GUID VM `095c8116-de1c-4ae7-806b-a2f8145ce849`, ordinateur `KVP-CLIENT-B`. Carte Ethernet 3, GUID `8A4DA761-7FC5-4035-B1DF-C0AC77ED1C32`. Pilote LAB 0.8.1.2 installé ; signature de développement, pas qualification Microsoft. Point de retour `PRE-L2-DRIVER-20261118`.
- Aucun trafic L2 de bout en bout validé. Les anciens pings L3 n'ont pas établi le fonctionnement demandé et ne sont plus la priorité.
- Une revue MAC révision 3 est préparée mais NON publiée : `docs/evidence/native-engine-20261117/l2-mac-review.json`. L'accord spécifique demandé sur cette revue et la reconnexion administrateur n'ont pas été reçus. Le périmètre produit validé n'est pas une approbation de son digest. La revue a une durée limitée : vérifier sa validité avant toute utilisation.
- Ne pas transformer l'épinglage MAC de cette fixture en règle commerciale obligatoire. Évaluer si poursuivre ce banc contribue réellement au critère de livraison avant d'y consacrer davantage de temps.
- Texte erroné imposant mTLS dans `server/web/src/HubAccessManager.tsx` : à corriger en français et anglais, et vérifier les contraintes effectives côté moteur/API.
- `CommercialAdministrationApi.cs` déclare encore des intégrations commerciales indisponibles : réseau, ponts, RADIUS et HA. Clients = sessions effectives, pas inventaire complet. Ne pas présenter tous ces écarts comme une simple absence de qualification ; une intégration produit manque réellement.

## Instructions pour la prochaine conversation

Le présent périmètre est approuvé. Ne pas recommencer l'entretien Q1–Q26 ni demander de nouveau l'accord sur ces choix.

Commencer par une vérification brève du dépôt réel, de HEAD et du WIP. Lire ce document, puis seulement les sources nécessaires. Utiliser les développements existants et identifier les raccordements manquants pour le parcours de livraison ; éviter une nouvelle qualification exhaustive du banc avant de travailler sur le produit.

Établir une correspondance utile SoftEther → Kermaria à partir des captures, de sa documentation officielle et du code existant. Demander des captures ou des décisions uniquement quand l'information n'est pas accessible autrement. Ne pas annoncer une analyse complète avant de l'avoir réalisée.

Respecter AGENTS.md : neutralité commerciale, conservation des travaux locaux, pas de worktree ou branche inutile, pas de faux moteur ou de télémétrie inventée. Tester les changements concernés ; aucune répétition de suites globales sans motif.

Les VM LAB sont largement autorisées pour cette mission ; cela n'autorise pas les modifications globales des hôtes. SRV-25 est dans le périmètre moteur Kermaria. SRV-24 SoftEther reste exclu des interventions ; les captures ne lèvent pas cette exclusion. Ne pas interrompre SSTP/443, modifier une infrastructure physique ou créer un pont sur un réseau réel sans cible, impact, autorisation applicable et retour arrière établis.

Préserver les journaux anti-rejeu, clés et configurations. Ne jamais réinitialiser un journal réel ni relancer un signataire précédemment refusé pour forcer un succès. Un refus d'outil ne doit pas être contourné par un autre canal. Un précédent nettoyage de cinq EXE temporaires de tests a été refusé (« blocked by policy ») : fichiers conservés, aucune nouvelle tentative équivalente.

Pour les détails historiques, consulter à la demande `.codex/native-engine-20261117/STATE.md` (long, privilégier les derniers blocs), `docs/ADMINISTRATION_HTTPS_MGMT_20261117.md` et `docs/evidence/uxui-night-20261117/NATIVE_FIXTURE_PLAN.md`. Les anciens plans L3 et scripts de fixture ne remplacent pas la cible validée ici. Les contrôleurs navigateur et sessions d'authentification historiques peuvent être expirés ; ne pas supposer leur disponibilité et ne pas exposer leurs secrets.

Communication concise : résultat concret, prochain blocage décisif, preuve utile. L'utilisateur a signalé le coût excessif d'une journée de qualification et demande de livrer le produit, pas d'accumuler des rapports.
