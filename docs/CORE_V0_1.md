# Kermaria VPN Core V0.1 — contrat de livraison

État au 6 novembre 2026 : **jalon ouvert, version non livrable**. Le protocole cible est Kermaria QUIC/TLS 1.3 avec Ethernet L2. `LAB_ONLY` désigne uniquement le laboratoire isolé ; ce marqueur ne constitue ni une preuve de trafic ni une qualification de production.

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
| G1 — source et paquet | Build WDK de la source exacte, InfVerif, CAT et signature de test sur cible isolée ; hashes serveur/client | Le code pilote `572a00b` a un build DATA_TRIAL Debug/Release exact et non signé ; les commits NDIS ultérieurs consultés portent sur tests et preuves. CAT, signature, paquet Core V0.1 et installation de cette variante restent absents. |
| G2 — admission pilote | PnP/SCM, KVL1, SID de service, TX_PULL/RX_PUSH, lien NDIS, Pause/Halt, drainage et Driver Verifier sur le même SYS | PnP/IPC du candidat ancien prouvés, données et lien refusés ; DATA_TRIAL non qualifié sur Windows réel. |
| G3 — identité et administration | PKI reproductible, signatures indépendantes, publication moteur, profil machine, Web → moteur → SCM → WPF | Contrats et bancs partiels ; chaîne native complète non prouvée. |
| G4 — réseau | ARP/ICMP bidirectionnels entre deux VM Windows isolées, sans chemin direct | Non testé pour Kermaria QUIC/NDIS. |
| G5 — exploitation | Installation vierge, diagnostic, révocation, arrêt, reprise, rollback et état réseau restauré | Non qualifié de bout en bout. |

**GO LAB Core V0.1** exige G1 à G5 sur les artefacts exacts. Les essais Linux L2, les tests .NET/Rust sur doubles, le pilote PnP/IPC fermé et le trafic OpenVPN natif DEV ne satisfont pas G4. **GO production** exige ensuite signature et certification du pilote par cible, Secure Boot/HVCI, Windows Server 2025, sécurité et exploitation qualifiées ; aucun de ces prérequis n'est inféré du GO LAB.

## Modules futurs conservés

Les travaux 12.2 à 12.7 restent dans le dépôt : Always On, HA, IKEv2, OpenVPN, SSTP, WireGuard et planification multi-provider. Leurs entrées produit demeurent fermées ou `unavailable` tant qu'une connexion native Kermaria qualifiée et leurs propres preuves ne sont pas disponibles. Ils ne figurent pas dans les critères bloquants Core V0.1. Le moteur QUIC/L2, la politique, le contrat de session et les adaptateurs de transport restent séparés pour permettre leur activation ultérieure.

## Prochaine expérience décisive

Qualifier d'abord l'ownership Pause/Halt du pilote DATA_TRIAL `572a00b` sur la cible Windows isolée, puis préparer le paquet signé de **cette source exacte** pour la VM jetable explicitement ciblée. Avant toute installation, relever dans cette VM l'identité PnP, le SYS/INF courant, le checkpoint, Secure Boot, HVCI, Driver Verifier et le plan de retrait par InstanceId/INF exact. La première preuve réseau attendue est une trame de la pile Windows corrélée du miniport au serveur QUIC, suivie de sa remise RX. Un refus de l'outil d'exécution ou une incertitude d'ownership referme cette expérience ; les autres chantiers indépendants peuvent continuer.

Références : [reprise phase 10](REPRISE_AGENT_PHASE10.md), [contrat d'administration](CONTRAT_SPRINT_11_1.md), [état d'implémentation](ETAT_IMPLEMENTATION.md).
