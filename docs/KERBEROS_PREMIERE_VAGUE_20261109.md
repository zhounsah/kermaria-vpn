# Kerberos utilisateur — première vague RDC-07 / SRV-25

**Actualisation, 9 novembre à 19:06 Paris : livré et testé nativement en 0.6.1 sur RDC-07 et SRV-25.** Une seule commande de connexion depuis la session non élevée a produit Connected et un accès TCP serveur via le VPN ; l'audit SRV-25 atteste l'émission Kerberos et les renouvellements pour le SID utilisateur prévu. Voir [déploiement réel 0.6.1](DEPLOIEMENT_061_KERBEROS_RDC07_SRV25.md). Les états et le refus de préparation décrits ci-dessous sont l'historique de la première préparation 0.5.2 ; ils ne décrivent pas l'état installé actuel.

État au 9 novembre 2026, 17:20 Paris : **implémenté, compilé et signé ; non installé et non testé nativement**. Source `d732a369bde72dcfaff63f4f733819c1ad3f43fd`. Le client et l'API installés restent en 0.5.1.

## Parcours implémenté en 0.5.2

La commande habituelle **Connecter** conserve l'identité Windows de l'appelant local autorisé. Le service utilise son jeton uniquement pour demander les droits réseau HTTPS par authentification intégrée. La configuration des routes et le transport QUIC continuent de s'exécuter sous l'identité du service. Aucun mot de passe n'est demandé, stocké ou transféré à l'application.

L'API dédiée `/api/v1/client/windows-network-grant` exige HTTPS, un appel natif avec l'en-tête `X-KVPN-Client: 1`, et une identité Windows dont le paquet d'authentification est **Kerberos**. NTLM, une simple étiquette Negotiate, les cookies et les appels navigateur ne satisfont pas ce parcours. Cette route ne crée aucune session administrative.

Le profil client peut définir `WindowsAuthenticationEndpoint`. Le serveur configure les SID des utilisateurs permis dans `allowedWindowsUserSids` pour chaque association de poste. Pour cette première paire, l'utilisateur prévu est HOME\zhounsah, SID se terminant par 1119. Ce SID reste une donnée de configuration et n'est pas codé dans l'application. Le groupe d'ordinateurs autorisés, le certificat AD CS associé, le profil d'accès et la signature des droits restent vérifiés. Quand cette liste est configurée, le point d'accès mTLS historique ne peut plus délivrer des droits clients avec le seul certificat ; l'identité propre de la passerelle est conservée.

L'identité Windows est réutilisée au renouvellement des droits toutes les 30 secondes. Un refus interrompt la session ; aucun repli automatique vers le mode certificat seul n'est introduit. Le jeton est gardé en mémoire pendant la session et libéré à sa clôture. La clé privée du poste reste utilisée par le service pour QUIC, sans donner son accès à l'utilisateur. L'interface affiche le mode Windows / Kerberos configuré ; cela ne constitue pas une preuve d'authentification effective.

## Vérifications exécutées

- Compilation API et agent réussie, sans erreur ni avertissement.
- Tests logiciels de politique : utilisateur autorisé accepté, autre SID et absence d'identité refusés, refus du chemin certificat seul pour un poste exigeant Windows, passerelle préservée, NTLM/Negotiate/SYSTEM/non-authentifié refusés. Ce sont des décisions injectées, sans authentification Windows réelle.
- Suite d'intégration de l'API réussie, y compris authentification administrative, rôles, organisation, audit et idempotence existants.
- Suite agent réussie, comprenant les droits du contrôle local et les scénarios à doubles existants.
- MSI et exécutables API signés par le certificat de signature de code HOME.BZH ; signature Windows `Valid`.

**Aucun test Kerberos natif n'a été exécuté.** L'unique scénario demandé reste à faire après activation coordonnée du client et de l'API : connexion depuis la session normale, preuve serveur Kerberos, accès TCP via VPN, déconnexion et retrait des ressources détenues.

## Artefacts

Racine : `C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107`.

- MSI : `kermaria-vpn-0.5.2\Kermaria-VPN-0.5.2.msi` ; SHA-256 `D1B9278B60A37C6DD6080031318EB2147B157FA15C6075B8BAC041D2C4222A0D`.
- Manifeste : `kermaria-vpn-0.5.2\manifest.json` ; source propre au moment de fabrication.
- API : `kerberos-20261109\api` ; signatures dans `api-signatures.json`.
- Journaux logiciels : `kerberos-20261109\kerberos-policy-tests.log`, `kerberos-api-tests.log`, `kerberos-agent-tests.log`.
- Relevé de livraison : `kerberos-20261109\delivery-state.json`.

## Blocage d'exécution et reprise

Le contrôle automatique a rejeté avant exécution la commande qui devait préparer et signer le script d'installation locale, puis relever l'état serveur. Le motif fourni est uniquement **`blocked by policy`**, sans justification plus détaillée. Cette commande n'a pas été rejouée, ni par un autre outil ni sous une autre formulation. Aucun script d'installation de cette étape n'a été créé par cette commande.

Les lectures suivantes confirment : RDC-07 possède toujours un seul Kermaria VPN 0.5.1, service client Running et updater Stopped ; l'API SRV-25 reste Running sur son module AD CS 0.5.1, associations réseau inchangées depuis 15:21 UTC. Aucune modification AD CS, GPO, VLAN, SoftEther, routes ou journaux anti-rejeu n'a été effectuée pendant ce chantier.

L'activation reste conditionnée à un canal d'exécution autorisé par le contrôle. Elle doit préserver le module API et les configurations précédents, vérifier UUID et signatures, poser l'API et le client 0.5.2, puis activer les deux paramètres de configuration associés. En cas d'échec, arrêter le client ; ne pas supprimer l'exigence Kerberos pour faire passer l'essai. Ne pas remettre à zéro les séquences ou journaux. Les parcours Authentik, compte utilisateur, GPO et renouvellement updater restent hors de ce lot.
