# Kermaria VPN Core V0.1 — contrat de livraison

État au 6 novembre 2026 : **jalon ouvert, version non livrable**. Le protocole cible est Kermaria QUIC/TLS 1.3 avec Ethernet L2. `LAB_ONLY` désigne uniquement le laboratoire isolé ; ce marqueur ne constitue ni une preuve de trafic ni une qualification de production.

Dernière [intégration du 6 novembre](CORE_V0_1_INTEGRATION_20261106.md) : tests serveur Windows 16/16, PKI locale 19/19, agent sur doubles PASS et artefacts serveur/client du pilote vérifiés par empreintes. Aucune CA de campagne émise, aucun déploiement VM ni nouvelle connexion native.

## Parcours minimal

1. Installer un serveur Windows et un client Windows depuis deux paquets identifiables par commit, version et empreintes, avec procédure de désinstallation et retour arrière.
2. Initialiser une CA de laboratoire par une voie autorisée, émettre les identités machine sans exporter leurs clés privées, signer une politique Ed25519 hors du Web et provisionner un hub et un profil liés à l'organisation, au port et à la MAC du miniport.
3. Depuis Web Admin, observer la révision signée et réellement appliquée par le moteur Rust ; depuis WPF, demander la connexion par IPC au service SCM. `requested`, `signed`, `applied` et `connected` restent des états distincts.
4. Le service vérifie KVP3/mTLS, l'admission KVL1 et la possession des pompes TX/RX avant de publier `Connected`. Le pilote NDIS signale le lien actif seulement pendant cette admission et le ferme sur révocation, Pause, Halt, expiration ou arrêt du service.
5. Deux VM Windows DEV, sur des segments privés sans chemin direct, échangent ARP puis ICMP 3/3 dans chaque sens. Les compteurs NDIS, les traces du service, les sessions QUIC et les captures aux deux miniports doivent se corréler pour une même génération.
6. La déconnexion, la révocation et l'arrêt du service ferment le lien, drainent TX/RX et restituent l'état réseau initial. Un résultat incertain reste en quarantaine et interdit une nouvelle connexion.

## Portes de validation

| Porte | Preuve requise | État actuel |
| --- | --- | --- |
| G1 — source et paquet | Build WDK de la source exacte, InfVerif, CAT et signature de test sur cible isolée ; hashes serveur/client | Le code pilote `572a00b` a un build DATA_TRIAL Debug/Release exact, puis un SYS de même hash a été observé installé dans QUAL. Les commits NDIS ultérieurs consultés portent sur tests et preuves. Des paquets de composants serveur/client sont construits et vérifiés par empreintes depuis `b0bfbab`, mais ils ne contiennent ni pilote, ni identité, ni politique et déclarent `installable=false` ; une installation complète n'est pas qualifiée. |
| G2 — admission pilote | PnP/SCM, KVL1, SID de service, TX_PULL/RX_PUSH, lien NDIS, Pause/Halt, drainage et Driver Verifier sur le même SYS | DATA_TRIAL PnP OK dans QUAL ; carte `Disconnected`, service ancien mode, aucune admission ni donnée native qualifiée. |
| G3 — identité et administration | PKI reproductible, signatures indépendantes, publication moteur, profil machine, Web → moteur → SCM → WPF | Initialiseur LAB chiffré et outils CSR/CA/CRL/politique intégrés ; 19 tests locaux passent avec le validateur réel `kvp-policy`. L'initialiseur n'a pas émis de CA persistante, les CSR machine, les clés et pins approuvés, l'import VM et la chaîne native complète restent absents. |
| G4 — réseau | ARP/ICMP bidirectionnels entre deux VM Windows isolées, sans chemin direct | Non testé pour Kermaria QUIC/NDIS. |
| G5 — exploitation | Installation vierge, diagnostic, révocation, arrêt, reprise, rollback et état réseau restauré | Non qualifié de bout en bout. |

**GO LAB Core V0.1** exige G1 à G5 sur les artefacts exacts. Les essais Linux L2, les tests .NET/Rust sur doubles, le pilote PnP/IPC fermé et le trafic OpenVPN natif DEV ne satisfont pas G4. **GO production** exige ensuite signature et certification du pilote par cible, Secure Boot/HVCI, Windows Server 2025, sécurité et exploitation qualifiées ; aucun de ces prérequis n'est inféré du GO LAB.

Les [scripts de distribution](../distribution/core-v0.1/README.md) permettent maintenant de copier et retirer les composants sur une VM Hyper-V `KVP-*` identifiée par son UUID SMBIOS et un manifeste vérifié. Le test local couvre les refus et le rollback borné, sans exécuter d'installation en VM. Le paquet client crée un service manuel `--service-lab-pilot` sans le démarrer ; le paquet serveur copie les binaires moteur et CRL sans installer de service. Le CLI pilote est inclus côté client. La [préparation du manifeste machine v2](../lab/core-v0.1/pki/README.md) utilise les seuls certificats publics après émission légitime. Ces opérations ne provisionnent ni pilote, ni PKI, ni profil sur VM et ne satisfont donc pas G5.

## Modules futurs conservés

Les travaux 12.2 à 12.7 restent dans le dépôt : Always On, HA, IKEv2, OpenVPN, SSTP, WireGuard et planification multi-provider. Leurs entrées produit demeurent fermées ou `unavailable` tant qu'une connexion native Kermaria qualifiée et leurs propres preuves ne sont pas disponibles. Ils ne figurent pas dans les critères bloquants Core V0.1. Le moteur QUIC/L2, la politique, le contrat de session et les adaptateurs de transport restent séparés pour permettre leur activation ultérieure.

## Prochaine expérience décisive

Qualifier d'abord l'ownership Pause/Halt du pilote DATA_TRIAL `572a00b` et le service machine sur la cible Windows isolée. Avant tout remplacement/installation, relever dans cette VM l'identité PnP, le SYS/INF courant, le checkpoint, Secure Boot, HVCI, Driver Verifier et le plan de retrait par InstanceId/INF exact. La première preuve réseau attendue est une trame de la pile Windows corrélée du miniport au serveur QUIC, suivie de sa remise RX. Un refus de l'outil d'exécution ou une incertitude d'ownership referme cette expérience ; les autres chantiers indépendants peuvent continuer.

Lecture seule du 6 novembre 2026 sur l'hôte Hyper-V : `KVP-P10-NDIS-QUAL-01` (UUID `40900de7-8bf6-434e-8575-e626c52ecd14`) est démarrée, Secure Boot `Off`, vSwitchs `Private`. Dans l'invité, `Kermaria VPN Ethernet LAB_ONLY` est PnP `OK` mais `Ethernet 2` est `Disconnected` à 0 bps ; INF `oem1.inf`, service pilote `KermariaVpnLab`, SYS DriverStore SHA-256 `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E`, identique au build Release `572a00b`. Le service `KermariaVpnLabAgent` est `Running` avec `--service-lab`, et non `--service-lab-pilot`. Ce relevé n'atteste pas les effets TX/RX, l'identité mTLS, HVCI, une révocation ni un rollback. Le checkpoint `KVP-S11-2-ROUTE-ONLY-PRE-20261105` existe sur l'hôte ; son contenu et sa restaurabilité n'ont pas été requalifiés dans cette lecture.

Le collecteur [Get-CoreV01NativeReadiness.ps1](../scripts/Get-CoreV01NativeReadiness.ps1) reproduit ce prévol en lecture seule. Il refuse les noms hors `KVP-*` et une VM dont une interface n'est pas sur un vSwitch `Private`. Il exige un `PSCredential` invité fourni localement, ne lit pas le contenu du manifeste et ne déclenche aucune installation. Son exécution sur QUAL le 6 novembre a aussi confirmé l'**absence de manifeste machine** dans `ProgramData\KermariaVpnLab\profiles.json`, `TESTSIGNING=Yes`, VBS `0`, aucun service de sécurité Device Guard actif et les flags Driver Verifier `0x00000000`. Ce sont des observations instantanées, sans essai DATA_TRIAL sous Verifier. L'absence de manifeste explique pourquoi le mode machine ne peut pas être activé simplement en changeant l'argument SCM.

Une lecture des magasins `LocalMachine\Root` et `LocalMachine\My` filtrée sur « Kermaria » n'a trouvé aucune identité explicitement `LAB_ONLY` sur QUAL ; elle a trouvé une CA HOME.BZH existante. Cette CA n'est pas une autorité de la recette Core et ne doit pas être réutilisée pour le laboratoire. Le nouvel émetteur [PKI LAB_ONLY](../lab/core-v0.1/pki/README.md) exige une CA de laboratoire indépendante déjà créée et protégée, puis un CSR émis sur le client. Ni cette CA ni le CSR machine n'ont été provisionnés sur QUAL dans ce travail.

Références : [reprise phase 10](REPRISE_AGENT_PHASE10.md), [contrat d'administration](CONTRAT_SPRINT_11_1.md), [état d'implémentation](ETAT_IMPLEMENTATION.md).
