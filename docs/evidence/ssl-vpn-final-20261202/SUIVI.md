# SSL-VPN — suivi du chantier final

Base : commit `ff0c7375`, branche `qualification/ssl-vpn-final`. Versions réservées pour les candidats de ce chantier : serveur 1.0.55 et client 1.0.17. Aucun MSI de ces versions n'est encore construit dans ce chantier.

Le 2 décembre 2026, lecture Hyper-V sur SRV-01 : les trois VM SSL-P0 SERVER, CLIENT et PEER sont démarrées, raccordées aux commutateurs prévus ; leurs checkpoints historiques sont présents. L'accès PowerShell Direct au client a fonctionné. Ces constats ne qualifient pas un tunnel.

À 16:24:10 UTC, sur le client 1.0.16 du banc, une lecture Windows du TAP identifié par GUID confirme `Disconnected` avec une adresse d'origine DHCP, un serveur DNS et une route de sous-réseau toujours présents. `Confirm-SecureBootUEFI` retourne `True` ; `Win32_DeviceGuard.SecurityServicesRunning` retourne `0`, ce qui ne démontre pas HVCI actif. La commande de lecture est `Invoke-P0Guest.ps1 -Role Client` avec `Get-NetAdapter`, `Get-NetIPAddress`, `Get-DnsClientServerAddress`, `Get-NetRoute`, `Confirm-SecureBootUEFI` et `Get-CimInstance Win32_DeviceGuard` sur le TAP du banc. Aucun réglage de sécurité n'a été changé.

À 16:26:16 UTC, `Invoke-P0ClientService.ps1 -Action Connect -CredentialVariant Rotated -ExpectDenied`, sur le compte de recette précédemment révoqué, retourne `Faulted`, aucun transport et `authorization_denied_or_revoked`. Le [relevé natif](client-revoked-connect-20261202.json) confirme le refus mais ne distingue pas, à lui seul, révocation et autre refus d'autorisation. Le [statut initial](client-status-20261202.json) était déjà en échec.

À 16:35:33 UTC, pour permettre de nouvelles recettes, le compte P0 a été réactivé explicitement dans le hub isolé par `Restore-P0TestAccess.ps1`. La revue a vérifié le seul rattachement L2 attendu et la politique signée de révision 5 a été observée appliquée par le moteur : [relevé](p0-test-access-restored.json). Cette réactivation de laboratoire est une nouvelle opération administrateur, pas un retour arrière du journal de révocation. Aucune session ni trafic nouveau ne découle de ce seul état.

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

Coordination : le chantier SSL réserve les trois VM et deux commutateurs SSL-P0. Le chantier IPsec prévoit des noms distincts. Aucune modification du tableau SRV-09 sans coordination ; aucun déploiement de production.
