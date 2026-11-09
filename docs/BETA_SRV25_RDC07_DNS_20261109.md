# Première vague SRV-25 / RDC-07 — correction DNS du 9 novembre 2026

## État réellement livré

SRV-25 héberge la console/API, le relais QUIC, la publication CRL et la passerelle Windows. Les quatre services concernés sont `Running`, démarrage `Auto`, à la lecture native de 11:59 UTC. La passerelle possède le NAT `KermariaGatewayBetaWave01`, pool `10.244.25.0/24`. Aucun bridge physique, changement de VLAN, GPO ou SoftEther n'a été réalisé.

RDC-07 a reçu le client signé HOME **0.4.2**, par mise à jour MSI locale de 0.4.1, code 0. Sources `c7fc24a70370daf857257061766caf6b637b8388`, MSI SHA-256 `FD5B13B6690DCC55CF851306ED1B47F22B6DB7EC2B47C71A818C7EF5457878B8`. Les clés, certificats et journaux anti-rejeu n'ont pas été réinitialisés. Le poste conserve son état Secure Boot préexistant ; l'exception d'installation a été approuvée dans un manifeste CMS lié à son UUID.

Le catalogue de 15 réseaux, les profils `Tous les VLAN` et `SERVEURS uniquement`, et l'affectation du certificat RDC-07 au premier profil sont des données administratives modifiables, hors des valeurs par défaut du code. Un autre client reste refusé tant qu'il n'a pas d'affectation approuvée. Pour les autres postes de la vague, affecter explicitement le profil SERVEURS uniquement.

Administration : `https://kermaria-srv-25.home.bzh:5090`, authentification Windows pour le groupe Admins du domaine, depuis MGMT `172.16.90.0/24`. La section **Politiques → Accès aux réseaux** permet de modifier catalogue, profils et affectations. Le transport VPN utilise UDP 4433 ; distribution mTLS TCP 5443 ; CRL TCP 18080.

## Incident constaté et correction

Le premier flux TCP de 0.4.1 avait été lié explicitement à l'adresse VPN. Il ne prouvait pas le fonctionnement du poste en usage normal. L'utilisateur a ensuite signalé l'impossibilité de joindre les serveurs et Internet en sortie. Le client a été arrêté et le retour des résolutions DNS internes et Internet a été observé.

Une comparaison native locale, avec arrêt automatique de secours, a observé :

- VPN arrêté : TCP serveur et réponse DNS système reçus.
- VPN sans DNS sur sa carte : nouveau TCP ordinaire expiré, requête DNS non mise en cache expirée, noms interne/Internet indisponibles.
- DNS du poste explicitement configurés sur la seule carte Wintun : TCP ordinaire utilisant `10.244.25.1`, réponse DNS système et résolutions interne/Internet reçus.

La 0.4.2 pérennise cette configuration. Le profil protégé contient `DnsServers`, sans adresses d'infrastructure par défaut dans l'application. Chaque adresse doit appartenir aux préfixes du grant signé, y compris après renouvellement. Le client attend une adresse Windows `Preferred` avant de rendre sa session disponible. Les DNS sont posés uniquement sur Wintun, sans inscription dynamique, puis vérifiés et retirés avant la suppression de l'adresse. Un changement extérieur ambigu reste refusé. Les DNS physiques, NRPT et la route Internet ne sont pas modifiés.

Les opérations locales sur RDC-07 ont utilisé PowerShell local et l'élévation Windows standard, conformément à la correction de l'utilisateur demandant d'éviter le connecteur MCP.

## Scénario natif final de 0.4.2

Un scénario intégré a été exécuté entre **12:56:56 et 12:57:46, heure de Paris** :

1. Connexion du vrai client, état `Connected`, adresse `10.244.25.1/30` `Preferred`, DNS explicites de l'environnement sur la carte détenue.
2. Réponse reçue pour une requête DNS système non mise en cache ; résolution de SRV-25 en `192.168.100.225` et d'un nom Internet.
3. Connexion TCP ordinaire vers `192.168.100.217:445`, avec source choisie automatiquement `10.244.25.1:54963`. Aucune liaison forcée à l'adresse VPN. Cela démontre le chemin réseau vers le port SMB, sans revendiquer une authentification SMB ou un accès à un partage.
4. Réponse HTTPS Internet reçue avec validation système du certificat. Le site de contrôle a répondu **403** : la réception TLS/HTTP est démontrée, pas l'accès autorisé à cette page.
5. Déconnexion demandée, état final `Idle`, aucun adaptateur ni route via la passerelle VPN restant, aucune quarantaine, DNS physiques et route par défaut via `172.16.90.254` inchangés. Résolutions interne et Internet encore reçues après déconnexion.

RDC-07 est volontairement laissé **déconnecté**, avec les services installés et disponibles. Aucun essai supplémentaire de stabilité, reboot, révocation ou autre poste n'a été ouvert.

## Preuves et limites

Dossier local : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\beta-wave-01`.

Preuves principales : `dns-comparison.json`, `dns-upgrade-result.json`, `dns042-native-scenario.json`, `dns042-final-server.json`. Les échecs de préparation et les reprises précédents sont conservés. Les marqueurs de quarantaine antérieurs ont été archivés après contrôle manuel de l'absence de ressources VPN restantes ; aucun journal anti-rejeu n'a été effacé.

Les contrôles de provisioning sur fixtures (157), les tests de grants/codecs, les tests agent et pont sur doubles passent. Ils sont distincts du scénario natif ci-dessus. Le projet de tests du pont a reçu sa référence manquante à `Kermaria.NetworkAccess`.

Cette première vague demeure une bêta IPv4. La stabilité prolongée, les fonctions secondaires et le renouvellement updater ne sont pas qualifiés par ce scénario. Des refus de renouvellement updater ont été observés auparavant et ne sont pas déclarés corrigés ici. La télémétrie du tableau de bord n'est pas raccordée à la passerelle : un état moteur indisponible ne doit pas être remplacé par une valeur fictive.

La politique QUIC courante, révision 6, expire le **16 novembre 2026 à 11:16:48, heure de Paris**. Ne pas la laisser expirer sans renouvellement explicite. Le retour serveur préparé est `C:\KermariaQualification\BetaWave01-20261109\bundle-r3\Rollback-Srv25Beta.ps1`, politique de retour révision 7, sans restauration d'un ancien journal anti-rejeu. Déconnecter le client avant un retour serveur. En cas de nouvelle perte de connectivité du poste, l'arrêt local du service client est le retour immédiat.

## Correction de l'ouverture de la console — 13:32, heure de Paris

La capture utilisateur a montré un HTTP 401 sur la racine de la console. Les fichiers Vite étaient dans `wwwroot-prod-standby`, alors que l'API active utilise `wwwroot`. La racine statique absente empêchait l'enregistrement du middleware de fichiers ; la requête atteignait alors le contrôle d'authentification sans page de connexion chargée.

Les cinq fichiers statiques ont été vérifiés contre le manifeste CMS signé du déploiement, copiés dans la racine attendue et l'API a été relancée. La passerelle a été arrêtée puis redémarrée proprement autour de cette opération. Aucun réglage d'authentification, privilège, clé ou journal anti-rejeu n'a été modifié. Le builder de bundle serveur crée désormais explicitement `api/wwwroot` à partir de la console partagée avant scellement du manifeste.

Vérification HTTP native depuis RDC-07, avec confiance TLS système : racine HTML 200, JavaScript 200, description de déploiement 200/PREPRODUCTION_CANDIDATE, API anonyme 401, connexion Windows 200, API authentifiée 200 avec rôle admin et cookie Secure/HttpOnly. La session technique de vérification a ensuite été fermée, code 204. Aucun contrôle visuel du navigateur de l'utilisateur n'est revendiqué. Preuves : `console-static-repair.json` et `console-static-native-verification.json`, dans le même dossier de campagne.
