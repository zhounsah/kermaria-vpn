# Intégration Web / WPF 0.8 — mission du 13 novembre 2026

## Résultat de livraison — candidat privé 0.8.4

**Parcours fonctionnel Speed8 démontré avec de vrais services et du trafic. La mission produit complète reste PARTIELLE : les critères P0 dépendant du moteur Rust et le provisionnement intégral d’une machine vierge ne sont pas qualifiés.**

- MSI signé : `Kermaria-VPN-0.8.4.msi`, source binaire propre `c3cecb16384f469410aff72b8bf9d64fcd745741`, SHA-256 `176E90C493C2FC849A5392A86AA5E8AFD56AFEB52A7D3D9C79BFA1C591FBBED5`.
- Console : configuration révisée, application confirmée, observation de session réelle, export de rattachement public et déconnexion native.
- WPF : import par les vrais contrôles UI Automation, mTLS, nouveau journal, refus natif d’un UUID erroné sans persistance, réception puis utilisation des profils attribués. Le certificat et le profil d’accès signé étaient préprovisionnés dans Speed8.
- Trafic final 0.8.4 après réinstallation : ICMP 3/3 par sens ; TCP 32 768 octets échangés/validés par sens de lancement ; UDP 8/8 par sens. Aucun benchmark intensif.
- Coupure physique finale 0.8.4 : adresse retirée pendant la coupure, reprise avec le même PID, ICMP 3/3 puis TCP/UDP vérifiés (`network-recovered-084.json`).
- Reboot 0.8.4 : profil et canal inchangés, reprise autonome réellement observée après le TimeoutException initial MTU, puis Connected et ICMP 3/3. Le premier reboot 0.8.3 a échoué et reste archivé séparément.
- Désinstallation du 0.8.4 connecté : code 0, cinq services retirés, entrée Run retirée, adresse et route VPN absentes, profils/canal conservés. Réinstallation du même MSI : code 0, binaires conformes au manifeste et reprise Always On.

Le pair de données reste le programme Windows QUIC/mTLS LAB_ONLY existant, qualifié sur `35542820`. Le contrôle Rust des organisations/hubs/ports/politiques n’est pas raccordé à ce banc. La révocation du canal de gestion ne constitue pas une preuve de révocation immédiate du plan de données. Le contrat de distribution complète des profils d’accès reste à intégrer avec l’autorité serveur ; les protocoles standards conservent leur contrat propriétaire.

Procédure : [DEMONSTRATION_WEB_WPF_08.md](DEMONSTRATION_WEB_WPF_08.md). Contrats et blocages : [CONTRAT_INTEGRATION_ADMINISTREE_08.md](CONTRAT_INTEGRATION_ADMINISTREE_08.md). Les preuves canoniques se trouvent dans `lab/evidence/v08-web-wpf-20261113` ; les sections suivantes conservent les résultats intermédiaires et ne remplacent pas ce bilan.

## Historique du lot et provenance

Branche `codex/v08-web-wpf-integration-20261113`, worktree `.codex/worktrees/v08-web-wpf-integration`.

## Sources et périmètre

Base exacte `beba93cfa1fef39e4ec31b88f757c6a93c84bc1f` de `codex/managed-adapters-20261111`. Son ancêtre `3fb95089c798b98d986ce50a8b0dd8f249ae26ad` est le HEAD observé de `feat/client-protocols-20261110` : les composants committés WPF et protocoles sont déjà inclus. Aucun cherry-pick global des modifications locales des références.

Reprise sélective de deux corrections Web locales de managed-adapters : import explicite `listenerApi.ts` et `--experimental-transform-types` dans la commande de tests Node 24. Les autres modifications locales de managed-adapters, v0.7, claude-v08 et main sont préservées. Aucun fichier de pilote NDIS, de moteur standard ou du banc NDIS080 modifié.

Le rapport Speed8 du 12 novembre prouve un pair Windows LAB_ONLY KVP3 et non le serveur Rust complet. Son autorisation signée a expiré. Toute nouvelle recette doit avoir des preuves et des empreintes propres.

## Contrat consommé et correction

Le catalogue `shared/Kermaria.ServiceProtocol/VpnProtocols.cs` reste propriétaire des identifiants et statuts des protocoles. WPF valide le catalogue contre cette définition au lieu de l'ancien statut codé en dur `native_lab`.

Quand `managed-adapters.json` configure la gestion centrale, les opérations IPC existantes `ClientInfo`, `ListProfiles`, `Connect`, `Disconnect` et `Status` utilisent le gestionnaire natif administré. `Connect.ProfileId` désigne alors le UUID du profil attribué par la console ; il ne désigne pas librement un profil d'accès. Révision appliquée égale à la révision désirée, absence d'ordre central en attente, permission `use_vpn`, appartenance au poste et protocole Kermaria sont vérifiés côté service. Les profils d'autres organisations et non attribués ne sont pas proposés. Une gestion centrale indisponible échoue fermée.

Les sessions Wintun existantes fournissent les états et le transport observé. WPF utilise l'inventaire service pour les adresses actives. Le superviseur conserve l'impersonation du demandeur et les challenges IPC. Les délais des commandes de connexion sont harmonisés avec le délai natif de 30 secondes et le nettoyage.

Les intentions locales de reconnexion sont en mémoire, annulées par déconnexion locale, déconnexion Web ou changement de révision centrale. Les erreurs d'autorisation ne sont pas retentées. Le démarrage après reboot est piloté par `always_on_profile_id` central persistant. WPF ne remplace pas une connexion Always On imposée : il utilise le workflow de dérogation existant.

La console relit les postes toutes les cinq secondes. Une observation de session exige le canal en ligne, la révision actuelle et les horodatages de réception ET de mesure âgés de moins de 75 secondes. Une ancienne connexion persistée ne devient pas une connexion actuelle.

## Coordination multiprotocole

Aucune nouvelle définition de catalogue ni modification du schéma partagé. La branche consomme le catalogue existant. Le nouveau raccordement des profils centraux concerne le fournisseur administré L3 Kermaria ; les profils natifs existants continuent leur chemin en l'absence de gestion centrale. L'attribution centrale des protocoles standards demande un contrat propriétaire explicite associant le UUID MachineProfile au protocole autorisé et à son fournisseur natif. Ne pas déduire ce protocole du nom affiché ou inventer un second catalogue.

## Recette à effectuer et critères

1. Builds et contrats locaux : agent, WPF, superviseur, Control API et Web ; tests permissions, isolation, révisions, catalogues, fraîcheur.
2. Speed8 : relever l'état natif, préserver configurations et services, renouveler uniquement les documents LAB_ONLY avec la clé existante sans exporter de clé, déployer un commit exact.
3. Console réelle : sélectionner le poste authentifié, publier/appliquer un profil puis constater la révision côté client.
4. WPF : connexion par le superviseur réel, TCP et ICMP bidirectionnels, déconnexion et retrait des adresses/routes, coupure et reconnexion.
5. Redémarrage du client : profils persistants et application Always On uniquement si explicitement configurée par l'administrateur.
6. Installation : MSI reproductible sur sources exactes, gestion des services et WPF, désinstallation bornée. Aucune revendication de distribution publique du NDIS.

Statut initial : EN COURS. Les tests de contrats ne sont pas des preuves de trafic natif. Les résultats seront inscrits séparément dans ce document et `ETAT_IMPLEMENTATION.md`.

## Recette native intermédiaire sur `51bca6a2`

- Quatre vrais services Windows installés/déplacés dans le client Speed8 : Tunnel, Policy, Supervisor et TrayManager. Les chemins précédents des deux services déjà présents sont sauvegardés dans le payload de VM. Updater reste absent, ce qui est affiché honnêtement.
- Bouton WPF Connecter invoqué par UI Automation dans la session interactive existante ; interface Up et `10.254.88.2` observées dans Windows. Ce premier screenshot précède le rafraîchissement des détails de transport et d'adresses ; ces détails ne sont pas inventés.
- ICMP 3/3 par sens ; TCP 32 768 octets par sens de lancement, écho et empreinte vérifiés ; UDP 8/8 par sens. Mesure fonctionnelle, sans benchmark intensif.
- Bouton Web Déconnecter : ordre réellement reçu par le service ; adresse `10.254.88.2` et route `/30` absentes, MTU 65535 restauré. La révision 2 modifiée depuis le formulaire Web a été appliquée, puis une nouvelle connexion WPF a réussi.
- Le navigateur utilise le build React du worktree et le vrai Control API de la VM via un relais HTTP loopback et PowerShell Direct privé. Aucun `page.route`, API fictive ou réponse injectée. Le relais garde le secret de connexion dans `.codex/private-web-qa` sous ACL restreinte ; il n'est pas une configuration de livraison.
- Premier essai de coupure par règle pare-feu UDP ciblée : perte réelle du tunnel et nettoyage observés, mais reprise automatique NON acquise. Windows a retourné une erreur d'authentification ambiguë ; le code a correctement suspendu les tentatives au lieu d'autoriser un repli. `network-first-recovery-failed.json` conserve cet échec. Règle temporaire retirée.
- Correctif en cours : avant une tentative de reprise, constater que l'interface de transport locale est Up. Une interface effectivement arrêtée donne une indisponibilité réseau retentable, sans requalifier les erreurs TLS/certificat. La prochaine recette utilise une véritable désactivation/réactivation de la carte de transport du client, accessible par PowerShell Direct.
- Rupture supplémentaire observée dans le banc de déploiement à plat : le heartbeat TrayManager exige le chemin WPF parent du répertoire host, conforme à l'arborescence du MSI. Le candidat MSI doit servir de déploiement final pour valider ce chemin ; les quatre services Running ne prouvent pas ce heartbeat.

Les preuves intermédiaires sont dans `lab/evidence/v08-web-wpf-20261113`. Le moteur Rust n'est pas configuré dans ce contrôleur : aucune gestion réelle de hubs Rust n'est revendiquée. Le volet historique de hubs simulés est désormais uniquement visible sur demande explicite `?ui_mock=LAB_ONLY`.

## MSI et reprise physique sur `c7b940479f22ca8cb8caa12db7e9ec138bb3d1f8`

MSI signé `Kermaria-VPN-0.8.0.msi`, SHA-256 `F86E3B9ACDFFBC57D71A18A374ACA73B8117F85D560CAA889234E4C29A92B886`, signataire local `77931DA59EA5084AA8538C084B816C2CBFEEA034`. Sources propres, manifeste et 1324 fichiers vérifiés, tables MSI vérifiées pour la version 0.8.0. Les bibliothèques Wintun 0.14.1 et WireGuardNT 1.1 sont les dépendances officielles épinglées déjà prévues par le build. Aucun NDIS Kermaria n’est inclus ni présenté comme distribuable publiquement.

Installation native Speed8 : `msiExit=0`, quatre services automatiques Running, Updater installé manuel Stopped, empreinte du profil d’accès inchangée. WPF installé sous Program Files a réellement connecté le tunnel. L’arrêt puis la réactivation de la carte Ethernet du client ont été effectués dans l’invité uniquement. Le PID Tunnel reste `6672` ; l’adresse est retirée pendant la coupure, puis réinstallée automatiquement. `physical-recovery.json` contient l’événement `local_connection_reconnected`, l’état Connected et ICMP 3/3. Ceci qualifie cette coupure physique bornée ; le filtrage UDP ambigu précédent reste un échec distinct.

Le lot suivant ajoute l’export/import de rattachement public, documenté dans [le contrat partagé](CONTRAT_INTEGRATION_ADMINISTREE_08.md). Il attend sa recette native avant d’être déclaré fonctionnel. Les limites de provisionnement du certificat et du profil d’accès, et la dépendance Rust/CNG du contrôleur, sont explicites dans ce contrat.

## Rattachement 0.8.1 et vérification complémentaire de portée

Le MSI 0.8.1, source `9a203998`, a été installé en mise à niveau avec code retour 0 et conservation du profil. Le fichier de rattachement a été exporté par le vrai Web. Après archivage protégé du précédent répertoire administré, l’appel au vrai superviseur et au WSS/mTLS a enregistré un nouveau canal/journal : `enrollment-service-081.json`, `accepted`, avec `wpfButtonTested=false`. Le bouton du dialogue WPF n’est pas encore qualifié : la première instance n’exposait pas de fenêtre ciblable ; un redémarrage du seul processus WPF a rétabli la lecture UI Automation. La capture `CopyFromScreen` peut rester blanche/stagnante sans console graphique active ; elle ne prouve pas le rendu visuel et n’est pas utilisée comme telle.

Revue du rattachement : le candidat final vérifie aussi la portée de la première configuration effectivement reçue du contrôleur avant toute persistance. Une poignée de main WSS seule ne prouve pas que l’UUID d’enrôlement du fichier correspond au binding serveur. Un fichier à mauvaise portée doit être refusé même avec un vrai certificat machine et un vrai serveur. L’export exige donc une configuration centrale publiée. La sonde ferme le canal sans ACK d’application ni exécution d’ordre, puis le worker normal reçoit et applique la configuration sur ordre administratif.

Le remplacement initial de chemin de l’API a perturbé le miroir CRL attendu par la tâche existante. Le service a été replacé sous son chemin stable Program Files avec sauvegarde de ses anciens binaires ; la tâche existante a rétabli `state=ok`, validation en ligne et HTTP 200. Aucune vérification CRL n’a été affaiblie et aucun certificat n’a été émis.

## Défaut de reboot rencontré et correction avant livraison

Sur le MSI 0.8.3, les fichiers de profils et de canal ont conservé leurs empreintes après reboot et les services ont redémarré, mais le tunnel est resté Idle. Cette campagne est un échec conservé dans `after-reboot-083.json`. Les diagnostics signés en VM sont identifiés comme tels : une DLL de diagnostic ne constitue pas une qualification du MSI.

Le démarrage froid a révélé deux fragilités : un délai interne de validation de politique n’était pas repris par le worker administré ; et le délai de première lecture du MTU IPv4 était classé InvalidDataException permanente. L’empreinte de l’erreur native `C5E70F8F171001B7` correspond exactement au message source « MTU IPv4 Wintun initial indisponible ». La lecture initiale n’avait effectué aucune mutation réseau.

Le candidat corrigé conserve un TimeoutException retentable pour cette première lecture, sans supposer de valeur MTU. Une valeur invalide et une convergence incertaine après mutation restent refusées. La distinction annulation interne/arrêt réel du service est testée. Le worker de rapprochement natif est supervisé ; une terminaison prématurée ne reste plus silencieuse. Les logs exposent types et codes, sans message d’exception potentiellement sensible. La recette de reboot doit être rejouée sur le MSI intégrant ces corrections avant de déclarer ce critère validé.


## Clôture native — 13 novembre 2026, reprise après interruption Codex

La reprise du travail à 06 h 50 Paris a constaté l’expiration normale des autorisations de laboratoire et l’arrêt du pair. Le renouvellement borné a réutilisé la clé existante ; aucune émission de certificat ni modification de CA. L’autorisation alors utilisée expirait le 13 novembre 2026 à 03 h 16 min 57 s, heure de Paris ; celle de la reprise de 06 h 50 est indiquée plus bas. Ce laboratoire n’est pas une preuve de renouvellement autonome illimité des droits d’accès.

La désinstallation 0.8.4 a été exécutée depuis un tunnel actif : code 0, cinq services absents, entrée Run absente, adresse et route `/30` absentes ; les empreintes du profil et du canal sont inchangées. La réinstallation du même MSI retourne 0, restaure quatre services automatiques et l’Updater manuel à l’arrêt, ainsi que l’entrée Run WPF. Le service reprend Always On. Les premières sondes pendant l’acquisition de l’adresse peuvent perdre des paquets ; les probes de clôture effectuées après établissement confirment 3/3 ICMP et TCP/UDP par sens.

Les preuves finales sont `after-reboot-084.json`, `uninstall-084.json`, `reinstall-084.json`, `closeout-*-network.json`, `closeout-tcp-client.json`, `network-outage-084-*.json`, `network-recovered-084.json` et `closeout/web-state.json`. Le reboot final montre une première indisponibilité MTU retentable à 02 h 23 min 18 s puis une connexion autonome à 02 h 23 min 36 s. Le binaire installé correspond au manifeste du MSI ; les DLL de diagnostic intermédiaires sont remplacées.

Le démarrage automatique des services et le retour du tunnel après reboot sont natifs. L’entrée de démarrage du tray à l’ouverture de session est vérifiée dans le MSI et dans le registre ; aucune nouvelle ouverture de session utilisateur n’a été automatisée pour qualifier son exécution. Le rendu pixel WPF reste non qualifié sur la session sans affichage actif ; les boutons ont été réellement actionnés via UI Automation. Le Web est testé avec Edge/Playwright, viewport 1440 × 1000, vrai Control API, aucune réponse injectée, aucun overlay ni erreur d’application relevée.

### État des priorités

| Priorité | État réellement acquis | Critères encore ouverts |
|---|---|---|
| P0 | Administration réelle des postes, rattachement, configuration/applique, déconnexion et observations récentes | Autorité Rust non raccordée : organisations/hubs/ports/politiques Rust et révocation immédiate du plan de données non qualifiés ; diagnostics Web routes/DNS complets non livrés |
| P1 | Rattachement WPF authentifié avec identité provisionnée, profils attribués, connexion réelle, protocole issu du catalogue, erreurs/reprise, Always On et persistance | Provisionnement intégral certificat/profil d’accès pour une machine vierge ; distribution centrale des protocoles standards ; livraison automatique des mises à jour non configurée dans ce banc |
| P2 | Parcours fonctionnel Speed8 réel avec les prérequis existants, TCP/ICMP bidirectionnels, nettoyage, coupure et reboot | Ce résultat ne qualifie pas le moteur Rust complet, le L2, de nouveaux protocoles ou un réseau de production |
| P3 | MSI client signé reproductible par procédure, installations/mises à niveau, désinstallation active puis réinstallation natives | Distribution publique et signature Microsoft du NDIS Kermaria hors qualification ; Windows Server 2025 non testé pour ce parcours |

Les sources des moteurs standards et du pilote NDIS sont inchangées par rapport à la base `beba93cf`. Aucun VLAN, GPO, service ou serveur de production HOME.BZH n’a été modifié par cette mission. Le worktree principal et les références avec modifications locales ont été préservés. Les contrats à transmettre à l’agent multiprotocole sont documentés dans `CONTRAT_INTEGRATION_ADMINISTREE_08.md`.

Nettoyage final : les suppressions récursives des copies temporaires en VM et des sorties locales ont été rejetées par le contrôle automatique (`blocked by policy`), avant exécution. Elles n’ont pas été contournées ; les fichiers sont conservés et aucun espace libéré par ce nettoyage n’est revendiqué. Le relais Web ponctuel est arrêté ; la copie temporaire du jeton demeure dans son dossier exclu de Git sous DACL restreinte. Voir `NETTOYAGE_WEB_WPF_08_20261113.md` et `cleanup-local.json`.

Précision de provenance : les boutons d’import et de connexion WPF ont été actionnés sur le MSI 0.8.2. Les sources UI WPF sont identiques dans le candidat 0.8.4 (diff Git contrôlé). La recette du reboot, du cycle MSI, du trafic et de la coupure finale porte sur les binaires 0.8.4 installés et vérifiés par manifeste.
