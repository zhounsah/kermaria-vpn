# Relevé invité A/B du 4 novembre 2026

**Lecture seule, 00:19:40–51 Europe/Paris.** La preuve brute est [overnight-guest-ab-20261104.json](overnight-guest-ab-20261104.json), SHA-256 `9A30C6502FDAD05D8E66F94A0EF39D741690799D8D920577123D31C842A6A162`. Les identifiants DPAPI locaux ont été transmis en mémoire à PowerShell Direct, sans mot de passe archivé. `Get-VM` ciblait chaque VMId ; l'appel invité a réussi dans les deux cas. Aucun ping, changement de réseau, service, pilote ou checkpoint.

| Rôle | VMId | État invité |
| --- | --- | --- |
| A, `KVP-P10-NDIS-TEST-01` | `d581af1b-7270-4374-a5db-fe4f71283374` | `DESKTOP-L13G3A9` ; `Ethernet` Hyper-V `Up`, `198.18.10.2/24` ; Kermaria `Ethernet 2` `Disconnected`, `169.254.254.201/16` ; service `KermariaVpnLabAgent` `Stopped`/`Manual`/`LocalSystem` ; pilote `KermariaVpnLab` `Running` depuis `KermariaVpnLabScaffold.sys` ; PnP `OK`. |
| B, `KVP-P10-CLIENT-B` | `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | `DESKTOP-8KVUBB1` ; seule carte retournée : `Ethernet` Hyper-V `Up`, `198.18.20.2/24` ; aucun service/pilote/périphérique présent nommé Kermaria dans les recherches ciblées. |

Les routes IPv4 retournées pour A et B sont connectées/loopback/multicast, sans route par défaut dans ces réponses. `Get-NetIPInterface` indique `Forwarding Disabled` pour les interfaces retournées en IPv4/IPv6. `Get-NetNat -ErrorAction Stop` échoue **dans A et B** avec `Classe non valide` ; la réponse `Nat: []` est donc une **absence de résultat exploitable, pas une preuve d'absence de NAT**. C'est aussi la cause précise de l'échec du collecteur invité précédent, qui interrompait le relevé sur cette erreur.

Cette lecture ne prouve ni l'absence de tout pont/relais logiciel ni un chemin A↔B impossible. A possède le pilote **Scaffold**, non le DATA_TRIAL de QUAL ; B n'a pas d'adaptateur Kermaria observé. La topologie actuelle ne permet pas de revendiquer l'Ethernet Windows↔Windows. Les versions/hashes détaillés des binaires A restent à relever avant tout choix de qualification. Le résultat ne déclenche pas les essais 10E destructifs.
