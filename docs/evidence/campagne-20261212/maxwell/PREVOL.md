# Prévol et identité des candidats du 12 décembre 2026

Les heures de ce dossier sont en heure de Paris. Les relevés 09 h 17–09 h 20 ont utilisé WinRM Kerberos avec les droits opérateur déjà établis. Le contrôle visait la VM de préproduction SRV-25 et les hôtes Hyper-V SRV-01 et SRV-02. Le rôle d’intégration n’a mandaté aucun exécutant.

## SRV-25, témoin intermédiaire 1.0.69

L’enregistrement Windows Installer est unique, version 1.0.69 et ProductCode `{1975F6E8-C206-4370-9125-2F6F25C7BB5F}`. Le moteur Rust est le processus enfant du service hôte SCM. Les trois exécutables actifs donnent Authenticode Valid et les empreintes exactes du manifeste signé et de l’extraction du cabinet.

| Exécutable | SHA-256 |
| --- | --- |
| Moteur Rust `kvp-server-production.exe` | `7981FB8ED8238274E53F5D4660EF272F47F593244192166A1BA34EEA3EBFD34C` |
| Hôte SCM `Kermaria.ServerProduction.Host.exe` | `00ADF9F568CA1E60A2CAD6D0B9C7FB67F9B6657BBD9DD55AD8C059AF7234174B` |
| API `Kermaria.ControlApi.exe` | `A84A7FD79F705B41B82ED2330F041E1C4FB59E5621F47077A4B66BD721DA0282` |

Le MSI `D9F86E41C9C1A178732CF330C3DD5C47467C440833C233CE39301DC860C7D2EB` possède un reçu d’extraction MATCH de 2 394 fichiers, avec CMS détaché et chaîne vérifiée en ligne. Sa source `530140f74e8589ca600a194d0e819c16b10cb474` inclut le quota opt-in du pont vers le client. Le quota inverse `cbeb8bb1` est postérieur. Le témoin antérieur aux deux correctifs est la 1.0.68 sur banc isolé si le même trajet peut être fourni.

Gestion et moteur Running. Le reçu r6 est appliqué et son SHA-256 est `cea7ddaa2a8d149c5c34076ac57347714b8018b75d47c39a84c2010ca78d369d`. RRAS, SSTP, CRL et le service annexe site-à-site sont actifs. Le relevé instantané trouve zéro TCP établi sur 443, 1723, 9443, 18443 et 2026, zéro écoute UDP 500/4500 et zéro entrée retournée par `netsh ras show client`, code 0. Ethernet 2 est Up à 1 Gbit/s et ses RSC IPv4 et IPv6 sont configurés Enabled, tous deux non opérationnels. Ce relevé quantifie les états à cet instant. Il ne contient pas de connexion VPN cliente ni de trafic.

Secure Boot est On sur la VM SRV-25. Le vTPM est absent et HVCI inactif. Le point ancien 1.0.65/r6 est présent sur SRV-02 et la filiation active correspond à son disque. Le type actuel est Production, tandis que le reçu ancien donne ProductionOnly pour la création du point. Une nouvelle intervention requiert un point frais de la version effectivement en service et un plan compatible avec les services exploités.

## Budget et maintenance isolée

SRV-01 a 23 VM KVP, dont 20 Off. Les trois VM de recette AD isolées déjà Running emploient 6,311 Gio au relevé et réservent 12 Gio au maximum. Il reste 54,364 Gio disponibles sur l’hôte. Le plafond de campagne est 24 Gio mesurés sur le maximum dynamique ou la mémoire configurée de chaque VM impliquée. Une VM de maintenance à 4 Gio porte la projection à 16 Gio. Les deux portent la projection à 20 Gio. Un trio SSL de trois VM à 4 Gio porterait seul la projection à 24 Gio avec les trois VM déjà ouvertes.

Le serveur MSI-FRESH possède 18 checkpoints dont la base 1.0.67 Off et le point 1.0.68 conservé. Le client CLI-MSI-1210 possède les trois checkpoints documentés, dont le point vierge, le point peuplé et le parent de restitution. Les deux VM ont Secure Boot et vTPM, une seule unité de disque et zéro carte attachée. Le contrôle du banc à chaque entrée vérifie les GUID, la filiation, l’absence d’attache et le budget.

La recette privée précédente documente un trio avec Npcap absent côté MSI-FRESH. Le trio historique avec Npcap sur le serveur de développement utilise deux commutateurs Private. Le client de référence et le pair sont des invités séparés. Le quatrième rôle éventuel de diffusion de CRL ne peut pas être ajouté lorsque la projection est déjà de 24 Gio. La preuve de débit 1.0.69 reste ouverte.

## Vérification hors installation des deux MSI

| Candidat | Source | SHA-256 MSI | Fichiers comparés |
| --- | --- | --- | ---: |
| Serveur 1.0.70 | `c26f64a29806fdd916e0f9ade4377f9f70f6462b` | `4422BFE0C57FBD8425FF8ACCCC2BE9BB4AA0EC3696453DC17AA087553F99D7D5` | 2 396 |
| Client 1.0.22 | `c26f64a29806fdd916e0f9ade4377f9f70f6462b` | `A72706461C288C2488DDF0877DFB11605851A4AD3DD84FDDCBD17B8DBDF4EA09` | 1 118 |

Les deux signatures Authenticode et les chaînes de signature du code avec révocation en ligne passent sous le compte opérateur. Le serveur passe le contrôle CMS et ID/chemin/SHA-256 du manifeste et du cabinet. Les commits des deux correctifs unicast sont ancêtres de la source. Le moteur Rust extrait du 1.0.70 a pour SHA-256 `E40731C13CA0C14A30A795E901A1339A51D30ADF585C91F59711CC33239CED37`. La comparaison avec le moteur réellement actif reste à exercer sur un serveur provisionné. Le client passe le contrôle ID/chemin/SHA-256 et les propriétés MSI `EMPTY`, `DENY` et `NO_GO`.

Le premier essai du vérificateur de serveur a passé les contrôles de signature puis s’est arrêté faute de copie de `Package.wxs` dans le dossier de vérification. La copie a été vérifiée contre le blob Git de la source épinglée. Le rejeu a traité les 2 396 entrées. WiX donne WIX1060 pour la table de configuration de service et WIX1059 sur la relation de permission de SERVERFOLDER. Cette décompilation ne qualifie pas la DACL en service.

Les preuves historiques décrivent [SRV-25 et sa r6](../../campagne-20261210/SRV25-RECETTE.md), [le scénario de débit](../../ssl-p1-performance-20261210/PROTOCOLE.md), [le démarrage serveur](../../qualification-infra-20261210/MSI-SERVEUR-DEMARRAGE-20261211.md) et [le banc Windows 11](../../qualification-infra-20261210/CLIENT-WINDOWS11.md).
