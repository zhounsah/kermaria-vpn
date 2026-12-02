# SSL-VPN — suivi du chantier final

Base : commit `ff0c7375`, branche `qualification/ssl-vpn-final`. Versions réservées pour les candidats de ce chantier : serveur 1.0.55 et client 1.0.17. Aucun MSI de ces versions n'est encore construit dans ce chantier.

Le 2 décembre 2026, lecture Hyper-V sur SRV-01 : les trois VM SSL-P0 SERVER, CLIENT et PEER sont démarrées, raccordées aux commutateurs prévus ; leurs checkpoints historiques sont présents. L'accès PowerShell Direct au client a fonctionné. Ces constats ne qualifient pas un tunnel.

À 16:24:10 UTC, sur le client 1.0.16 du banc, une lecture Windows du TAP identifié par GUID confirme `Disconnected` avec une adresse d'origine DHCP, un serveur DNS et une route de sous-réseau toujours présents. `Confirm-SecureBootUEFI` retourne `True` ; `Win32_DeviceGuard.SecurityServicesRunning` retourne `0`, ce qui ne démontre pas HVCI actif. La commande de lecture est `Invoke-P0Guest.ps1 -Role Client` avec `Get-NetAdapter`, `Get-NetIPAddress`, `Get-DnsClientServerAddress`, `Get-NetRoute`, `Confirm-SecureBootUEFI` et `Get-CimInstance Win32_DeviceGuard` sur le TAP du banc. Aucun réglage de sécurité n'a été changé.

À 16:26:16 UTC, `Invoke-P0ClientService.ps1 -Action Connect -CredentialVariant Rotated -ExpectDenied`, sur le compte de recette précédemment révoqué, retourne `Faulted`, aucun transport et `authorization_denied_or_revoked`. Le [relevé natif](client-revoked-connect-20261202.json) confirme le refus mais ne distingue pas, à lui seul, révocation et autre refus d'autorisation. Le [statut initial](client-status-20261202.json) était déjà en échec.

À 16:35:33 UTC, pour permettre de nouvelles recettes, le compte P0 a été réactivé explicitement dans le hub isolé par `Restore-P0TestAccess.ps1`. La revue a vérifié le seul rattachement L2 attendu et la politique signée de révision 5 a été observée appliquée par le moteur : [relevé](p0-test-access-restored.json). Cette réactivation de laboratoire est une nouvelle opération administrateur, pas un retour arrière du journal de révocation. Aucune session ni trafic nouveau ne découle de ce seul état.

À 16:58:41 UTC, le client 1.0.16 connecté sur r5 a renouvelé par `Invoke-CimMethod Win32_NetworkAdapterConfiguration.RenewDHCPLease` le seul TAP P0 identifié par GUID et MAC, média `Up`, adresse et serveur DHCP préalablement vérifiés. L'heure du bail est passée de 16:50:51 à 16:58:41 UTC, avec code 0 : [relevé](p0-dhcp-renew.json). À 17:01:40 UTC, après relecture du même GUID, de la MAC, de l'interface, de l'adresse, du serveur et de cette heure UTC, `Invoke-CimMethod ... ReleaseDHCPLease` a retourné 0 pendant que le média était encore actif. Le relevé immédiat ne contient plus l'IPv4 du VPN, son DNS ni sa route de sous-réseau : [relevé](p0-dhcp-release.json). Une première tentative s'est arrêtée avant toute mutation à cause d'une comparaison PowerShell UTC/heure locale erronée ; la comparaison a été corrigée en chaîne UTC canonique avant cet essai.

À 17:02:39 UTC, `Invoke-P0ClientService.ps1 -Action Disconnect -ExpectedProfileHash 06933B8243B12883CA5F9DF68EC7A99B4101B09C21B6C1742CD667438DA10F20` a retourné `Idle` et `Disconnected` : [relevé](p0-disconnect-after-release.json). Au contrôle suivant, aucune route ou DNS du réseau VPN n'est présent sur le TAP ; une adresse APIPA et ses routes locales subsistent. Le transport privé reste `Up` et TCP 443 répond : [relevé](p0-after-off.json). Ce scénario est un essai **manuel** du mécanisme, pas un correctif ni une qualification de l'automatisation OFF ; il ne prouve pas l'absence de toute autre modification réseau.

| Périmètre | Verdict actuel | Preuve et travaux restants |
|---|---|---|
| L2 Password | PARTIAL | La [recette précédente](../ssl-vpn-p0-msi-transaction-20261202/RECETTE.md) montre trafic et révocation sur 1.0.54/1.0.16 ; ON graphique complet, reconnexion et restitution complète restent à prouver. |
| OFF et restitution | FAIL | La recette précédente relève DHCP, DNS et route TAP après OFF. Analyse et correctif en cours ; aucune correction native encore vérifiée. |
| Veille, Always On, GPO/MDM LAB | NOT RUN | Recette native à exécuter. |
| L3 Wintun, MTU, performance, stabilité | NOT RUN | Recette native à exécuter. |
| AD, certificats, RADIUS, ACL, VLAN, isolation | NOT RUN | Recette et refus natifs à établir pour chaque mode. |
| Installation, mise à niveau, rollback, désinstallation et interruption | PARTIAL | Des étapes MSI précédentes sont documentées dans la recette liée ; elles ne qualifient pas tous les scénarios ni les futurs candidats. |
| Secure Boot, HVCI, falsification et anti-rejeu | NOT RUN | Vérifications propres au candidat final à produire. |
| Coexistence IPsec | NOT RUN | Banc indépendant en préparation ; intégration et recette communes sous responsabilité du superviseur. |

Coordination : le chantier SSL réserve les trois VM et deux commutateurs SSL-P0. Le chantier IPsec utilise un banc distinct. Aucun déploiement de production.

Le tableau SRV-09 a reçu la seule phrase SSL décrivant l'essai manuel et l'automatisation encore ouverte, après réservation du créneau auprès de LEAD-IPSEC. Le montage effectif est `/opt/kermaria-vpn-progress/docs`, et la version précédente a été conservée dans ce dossier sous `Tableau-avancement-Kermaria-VPN.html.before-ssl-20261202-1705.bak`. La comparaison confirme qu'aucun autre octet n'a changé. Depuis RDC-07, HTTP 200 et SHA-256 `AF77DB8BE69C4C77FC577EAE2022796A8FF31B44B2EBE89B7F6F420F819115B7`. La requête sur `127.0.0.1:18088` depuis l'hôte a été refusée ; elle ne constitue pas un contrôle positif. Créneau rendu au chantier IPsec après communication des empreintes.

Packaging serveur : `server/production-edition/msi/Build-Msi.ps1` exige la branche `main` alors que la mission impose le worktree SSL et réserve l'intégration finale au superviseur. La construction du MSI serveur 1.0.55 est bloquée par cette garde jusqu'à arbitrage du processus commun ; elle n'a pas été contournée. La version client 1.0.17 reste réservée, sans build à ce stade.
