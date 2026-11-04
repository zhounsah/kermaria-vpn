# Prévol orchestrateur — deuxième miniport et restauration, 4 novembre 2026

Lecture seule à `08:19:34–38 UTC` depuis RDC-07 via PowerShell Direct sur les seules VM LAB_ONLY. Branche `lab/p10-realdata-trial-01`, HEAD initial `71295a1ba42aee2538aa30b1704cea279cd7f400`, arbre propre. Aucun essai QUAL répété.

| Objet | État observé |
| --- | --- |
| QUAL | `KVP-P10-NDIS-QUAL-01`, VMId `40900de7-8bf6-434e-8575-e626c52ecd14`, Running. Cartes d'origine sur `vSwitch-KVP-P10-NDIS-QUAL-01` et LAB_ONLY `KVP-P10D-QUIC-A` sur `vSwitch-KVP-P10-NDIS-TEST`. Service `KermariaVpnLabAgent` Stopped, chemin historique `"C:\Program Files\KermariaVpnLabAgent\Kermaria.Agent.exe" --service-lab`, aucune valeur `Environment`. Pilote Kermaria `Running`, miniport `Disconnected`, IP de données `198.19.10.1` absente, IP de contrôle `198.18.10.3` présente. |
| A | `KVP-P10-NDIS-TEST-01`, VMId `d581af1b-7270-4374-a5db-fe4f71283374`, Running, carte `Carte réseau` sur switch TEST. Le rapport natif antérieur décrit son pilote Scaffold, pas DATA_TRIAL. |
| B | `KVP-P10-CLIENT-B`, VMId `6ccfd791-95fb-407e-8836-0f16d4f20d7e`, Running, carte sur `vSwitch-KVP-P10-B`. Invité `DESKTOP-8KVUBB1`, IP `198.18.20.2/24`, aucune route par défaut, **zéro périphérique PnP et service Kermaria retournés** par les filtres du relevé. Ceci confirme que B n'est pas le second DATA_TRIAL. |
| Relais | `KVP-P10-SERVER`, VMId `c31f4734-7a60-4851-8925-a4c70175a0e1`, Running, cartes sur TEST et B. Le rapport natif établit l'arrêt ciblé du serveur/CRL et la fermeture des sockets de campagne ; aucun listener nouveau n'a été vérifié dans ce relevé hôte. |
| Stockage et images | Volume F: `4 631 767 154 688` octets libres selon `Get-Volume`. `C:\ISO` contient notamment Windows 11 Business 25H2, Windows 11 26H2, Windows Server 2025 et EWDK. La présence d'ISO ne prouve pas leur licence, leur intégrité ni une copie de restauration utilisable. |
| Transit | Les trois dossiers temporaires F: de la campagne précédente sont encore présents. Leur suppression ciblée avait été refusée par le contrôle de sécurité de l'outil ; ne pas utiliser une autre voie pour ce nettoyage. |

Ce prévol ne signe, n'installe ni ne charge aucun pilote et ne qualifie aucun rollback. Il sert de base de comparaison aux trois chantiers délégués. Les agents doivent préserver les VM `KERMARIA-SRV-*` et la production, et distinguer preuve native, build et préparation.
