# V2-13 — coexistence, non-régression et retour du premier pilote

## Autorisation et état observé

Ce document prépare un changement futur. Il n'autorise aucune activation sur SRV-25 ou RDC-07. Une nouvelle autorisation doit nommer les machines, les paquets et empreintes, la fenêtre, les profils, les certificats de confiance et le retour accepté. Computer Use reste arrêté. Les suppressions déjà refusées et les checkpoints qui les contourneraient restent exclus.

Lectures ciblées du 8 novembre 2026, conservées sous `mission-v2-13/evidence` :

- SRV-25 : Windows Server 2025 Standard ; `KermariaVpnControlApiProdStandby` est `Running / Auto` et écoute uniquement sur `127.0.0.1:5089`. Les ports UDP 500/4500 sont déjà utilisés ; ils ne font pas partie du candidat QUIC. Aucun de ces services n'a été modifié.
- RDC-07 : `SEVPNCLIENT` est `Running / Auto`. Les ports UDP 500/4500 sont déjà utilisés. La lecture limitée n'a pas trouvé de service nommé OpenVPN ; cela ne prouve pas l'absence d'un client portable, d'une interface ou d'un processus OpenVPN. Le point demandé sera contrôlé de façon ciblée avant la fenêtre, sans arrêter ni reconfigurer le VPN existant.
- Les ports 4433/UDP, 5443/TCP et 18080/TCP n'étaient pas observés dans ces relevés. Leur disponibilité devra être relue juste avant activation ; un instantané n'est pas une réservation de port.

Le candidat V2-13 est d'abord installé sur trois VM neuves nommées `KVP-V213-*`, depuis les images Windows, sans restauration des VM V2-12. Leur réseau est privé, sans passerelle et sans DNS. Les lectures et activations de ces VM ne constituent pas un déploiement sur les originaux.

## Séparation prévue

| Ressource | Existant conservé | Candidat actif prévu |
|---|---|---|
| Administration SRV-25 | `PROD_STANDBY`, Windows Auth, loopback 5089 | `KermariaVpnControlApiCandidate`, loopback 5090, authentification et droits séparés |
| Distribution client | Aucun endpoint machine de PROD_STANDBY | HTTPS/mTLS 5443, accessible sur le transport sans tunnel, aucune route administrative sur ce listener |
| Transport VPN | SoftEther/OpenVPN laissés à leur configuration | QUIC UDP 4433 explicitement configuré ; aucun usage de 500/4500, aucun pont physique |
| CRL | Aucune modification AD CS de production | Publication HTTP signée 18080 ; chemins, racine et durée explicites ; ancre préproduction distincte |
| Programme passif serveur | `C:\Program Files\KermariaVPNProdStandby` | API sous `C:\Program Files\KermariaVPN\ControlApiCandidate`, relais actif sous sa racine dédiée |
| Données passives serveur | `C:\ProgramData\KermariaVPNProdStandby` | données candidates sous une racine explicite séparée, aucun journal partagé |
| Client passif RDC-07 | MSI UpgradeCode `{1AA3B8BD-0FA4-4AB2-9192-E25A26BC2128}` | MSI actif UpgradeCode `{765DFBBE-AB8C-4849-BB07-126909B0BE96}`, services et raccourcis distincts |
| Interfaces et routes client | Interfaces, routes, DNS et services SoftEther/OpenVPN conservés | une interface Wintun au GUID stable par profil, uniquement la paire IPv4 signée ; pas de route par défaut ni NRPT |

Les adresses de test `10.254.213.0/29` et les noms `.candidate.invalid` ne sont pas des valeurs de production. Le dossier approuvé du pilote doit fournir l'IP d'écoute, le nom TLS/SAN, le point de distribution hors tunnel et la portée du profil. Une règle NAT, DNS, VLAN, GPO ou pare-feu d'infrastructure n'est pas implicitement autorisée par l'installation du logiciel.

Le client n'écoute pas sur un port TCP/UDP administratif public. Son contrôle local garde l'authentification SYSTEM/administrateur, le challenge et l'exclusion des jetons réseau. L'accès à l'administration du serveur passe par un canal d'administration déjà autorisé vers le loopback ; aucun reverse proxy public ne sera créé pendant le pilote sans périmètre distinct.

## Dossier requis avant décision de pilote

1. Empreintes des paquets candidats, manifeste CMS, chaîne de signature approuvée et distinction entre certificat de laboratoire et confiance du pilote.
2. Résultats natifs sur Windows Server 2025 et Windows 11 vierges : Secure Boot actif, aucun ancien profil/clé au départ, installation, CSR et clé machine non exportable, acceptation du certificat, enrôlement approuvé et association signée.
3. Réponses CRL fraîches depuis le client, renouvellement réel et numéro monotone, persistance après restart, refus sur révocation et indisponibilité selon le délai documenté. Le cache Windows ne doit pas masquer le test négatif.
4. Mandat administratif borné et révocable, renouvellements mTLS autonomes au-delà de l'ancienne limite de 15 minutes, audit et reprise après indisponibilité. Aucun allongement permanent d'un jeton sans contrôle de révocation.
5. Mise à jour réelle distribuée, inventaire et résultat concordants, 3010 et 1641 observés dans les scénarios Windows définis, reboot et réconciliation. Un lancement ambigu reste en revue ; une version ARP seule n'est pas une réussite.
6. Désinstallation et retour sur les VM, avec données préservées ou retirées selon un plan explicite, sans remplacement d'un composant préexistant non détenu par le candidat.

Le GO technique ne vaut pas l'autorisation de modifier les originaux. Tant que ces pièces manquent ou qu'un contrôle d'exécution refuse une opération requise, le verdict du premier pilote reste NO-GO avec motif nommé.

## Contrôles de fenêtre, limités aux ressources concernées

Avant toute modification future, relever les UUID/versions Windows, l'état et les chemins des services nommés, les ports prévus, les versions MSI Kermaria, la santé/authentification de PROD_STANDBY et l'état des sessions SoftEther/OpenVPN utilisées. Capturer uniquement les routes par défaut, les routes du profil candidat et les DNS des interfaces concernées. Ne pas produire un nouvel inventaire général de l'infrastructure.

Avant activation, refuser un port occupé, une racine ou un service déjà présent sans propriétaire confirmé, une ancre non approuvée, une CRL non fraîche ou une identité machine différente du dossier. Le nouveau package doit vérifier l'UUID Windows attendu et Secure Boot ; le mode candidat reste distinct de `LAB_ONLY` et `PROD_STANDBY`.

Après installation sans connexion : mêmes services et sessions existants, même santé passive 5089, aucun tunnel automatique, mêmes routes par défaut et DNS. Après connexion autorisée : admission QUIC vérifiée et trafic du seul profil, aucun changement de passerelle/DNS et aucune activation d'un autre protocole. L'accès à l'updater doit encore fonctionner après déconnexion du tunnel.

Pendant l'update, utiliser la maintenance signée/définie : drainer la session avant MSI, journaliser, traiter le reboot et attendre la version/les services/la santé réels avant accusé. Après reboot, contrôler aussi PROD_STANDBY et les VPN existants sans les redémarrer arbitrairement.

## Retour arrière du pilote

Le premier niveau est applicatif : déconnecter proprement le profil candidat, révoquer son mandat et son identité selon l'état de la PKI, arrêter uniquement les services candidats dont le chemin et le propriétaire sont confirmés, désinstaller leur produit MSI, puis relire ports, interfaces, routes/DNS et services préexistants. Exporter les journaux hors des racines retirées. Ne pas effacer ou réinitialiser les registres anti-rejeu pour refaire un essai.

Le programme et les données sont traités séparément. Les identités, profils et journaux sont conservés par défaut pour reprise ; tout retrait d'ancre de confiance ou de clé demande l'inventaire précis des objets introduits et la preuve qu'aucun autre composant n'en dépend. Les chemins de suppression et les ProductCode doivent être exacts. Une divergence de manifeste ou de propriété interdit le nettoyage aveugle.

Le deuxième niveau réutilise seulement une sauvegarde/restauration expressément acceptée dans la fenêtre. L'export SRV-25 historique documenté par V2-06 n'est pas une preuve actuelle de restauration de l'original ; sa présence et son utilisabilité devront être contrôlées si ce niveau est retenu. Aucune restauration d'original, reconnexion de clone au réseau réel ou suppression antérieurement refusée n'est autorisée par V2-13.

Une ancienne CRL ou un ancien état d'autorité ne doivent pas être restaurés pour annuler une révocation. En cas de perte de l'autorité ou d'état anti-retour ambigu, conserver le refus, puis appliquer une procédure de récupération/rotation approuvée.
