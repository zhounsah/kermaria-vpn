# Réactivité et coût CPU du chemin Wintun/QUIC — 9 novembre 2026

## Résultat final — 10 novembre 2026, envoi groupé 6.4 conservé

L'utilisateur a confirmé la reprise, le déploiement de l'envoi groupé après tests, la mesure réelle du débit/CPU et le retour arrière en cas de régression. Le Wi-Fi est conservé. Le moteur signé et la politique 9 sont actifs ; la file de 128 trames et les quotas unicast signés étaient vérifiés avant activation des lots de 32. Les bibliothèques client et passerelle `1.0.6.4`, source `59cbabf7c10c19444a5b725743cc33bfc26b47d1`, sont signées et correspondent aux empreintes préparées. Les lanceurs natifs ne sont pas remplacés et aucune nouvelle version MSI n'est revendiquée.

La mesure finale utilise le `robocopy /J` natif Windows, sans cache, trois fois sur un fichier de données Windows existant de SRV-31, avec suppression des seules copies temporaires protégées après chaque transfert. Aucun contenu du fichier n'est inclus dans les preuves. Le socket SMB est observé de **10.244.25.1 vers 192.168.100.231:445**.

Le Wi-Fi n'a pas été reconfiguré. Les conditions radio ont varié : un relevé ultérieur indique **288 Mbit/s en réception, 144 Mbit/s en transmission et un signal de 67 %**. La première lecture hors tunnel à 97,26 Mbit/s ne constituait donc pas un plafond physique stable.

| Série finale | Octets utiles copiés | Durée complète | Débit utile moyen | CPU tunnel client |
|---|---:|---:|---:|---:|
| Première, 3 × 40 370 176 octets | 121 110 528 | 9,6318473 s | **100,5917 Mbit/s** | 0,9463 % |
| Confirmation, même volume | 121 110 528 | 8,4066844 s | **115,2516 Mbit/s** | 1,3088 % |

Sur la confirmation, Wintun reçoit **126 000 844 octets**. Le CPU du processus tunnel totalise **2 640,625 ms**, soit **22,8626 ms/Mio utile**, sur le poste à 24 processeurs logiques. Mesure serveur sur 10,5491191 s, quatre processeurs logiques : passerelle **2 812,5 ms / 6,6652 %**, moteur Rust enfant réel **4 093,75 ms / 9,7016 %**, wrapper SCM **93,75 ms / 0,2222 %**. Les anciens relevés qui ne mesuraient que le wrapper ne sont pas présentés comme une mesure du CPU Rust.

Le test comparatif avant/après les lots utilise trois copies du même journal avec les mêmes options sans cache. Les volumes ont changé car le journal a grossi pendant les travaux : 29 949 753 octets avant, 35 761 782 après. Les coûts sont donc normalisés par Mio :

| Comparaison avant/après lots | Avant | Après |
|---|---:|---:|
| Débit utile complet | 65,3905 Mbit/s | 74,4029 Mbit/s |
| CPU client par Mio | 47,5933 ms | 22,4490 ms |
| CPU passerelle par Mio | 109,4099 ms | 32,0700 ms |

Le coût CPU par Mio baisse de **52,83 % côté client** et **70,69 % côté passerelle** sur cette comparaison. Aucune régression n'est constatée dans les métriques comparées ; aucun retour arrière de la pose 6.4 n'est donc déclenché. Le dernier état vérifié est `Connected`, deux sessions moteur, `KermariaVpnTunnel`, `KermariaVpnGatewayBeta` et `KermariaVpnQuicL3Active` en service. Le statut final du switch expose `rateLimited=0`, `macFlaps=0` et `dropped=0`, mais **ces compteurs ne comprennent pas les rejets des files de livraison** : des événements `delivery_queue_full` ont été observés en charge. Le seuil est validé en débit moyen sur ces séries, sans qualification globale zéro perte ni garantie de débit minimal instantané en Wi-Fi.

Preuves natives hors Git dans `datapath-perf-20261109` : `batch064-before.json`, `batch064-after.json`, `batch064-large-first.json`, `batch064-large.json`, `batch064-final-client.json`, `batch064-final-server.json`, `batch064-deployment.json`, `batch064-signatures.json`. Les signatures/empreintes installées sont vérifiées pour six fichiers clients et sept fichiers serveur ; les JSON de dépendances sont contrôlés par empreinte, les DLL par empreinte et Authenticode.

Les sauvegardes de la pose 6.4 sont protégées dans `C:\ProgramData\KermariaVPN\Batch064-20261109` sur RDC-07 et `C:\KermariaQualification\Batch064-20261109\before` sur SRV-25. Le script signé `Deploy-Batch064.ps1 -RollbackOnly` restaure les bibliothèques précédentes et reconnecte le tunnel sans changer le moteur/politique 9. Le retour du moteur reste distinct : ancien binaire/configuration et politique compatible signée 10, jamais une ancienne copie du journal anti-rejeu.

## Historique de la première pose et du retour partiel

La pose a été expressément autorisée pour RDC-07 et la passerelle SRV-25, avec reconnexion, tests et retour arrière en cas de régression. Les bibliothèques du client `1.0.6.3` sont signées et leurs empreintes installées correspondent à la candidate ; les lanceurs natifs et la version MSI ne sont pas mis à niveau par cette pose de bibliothèques. Le VPN a été reconnecté et les connexions TCP vers SRV-31:445 et :3389 utilisent `10.244.25.1`.

Le premier relevé comparable de lecture séquentielle plafonnée à trente secondes passe de 0,217 à 0,468 Mbit/s, avec CPU client 4,14 → 0,82 %. Les fenêtres CPU serveur et les volumes diffèrent : passerelle 1,94 → 3,87 % du serveur, coût normalisé sur les octets lus 3 692 → 4 130 ms/Mio. Cette hausse ne permet pas de garantir l'objectif CPU ; la **passerelle a donc été restaurée à la version 1.0.5.1**, empreintes originales confirmées, tandis que le client corrigé est conservé. Les lectures séquentielles SMB peuvent précharger plus de données que le volume retourné à l'application ; ne pas en déduire une capacité QUIC brute ni un multiplicateur universel.

État final de cette première tranche : lecture fraîche avec accès aléatoire de `clr.dll` sur SRV-31, **8 Mio en 9,588 s, 7,00 Mbit/s**, CPU tunnel **1 125 ms, soit 0,49 % du poste à 24 processeurs logiques**. L'interface Wintun reçoit 11 526 678 octets pendant le relevé ; il y a donc bien du trafic dans le tunnel. Dix pings réussissent, moyenne 20,4 ms, maximum 60 ms. Le RDP reprend et les redessins sont observés, mais les compteurs vidéo n'ont pas fourni de mesure FPS active exploitable : aucune qualification de fluidité continue. L'utilisateur confirme « mieux, mais encore lent » et fixe le minimum à **100 Mbit/s utiles**.

Les incidents de verrou de lanceur et de fichier de suivi ont entraîné des retours intermédiaires aux binaires d'origine, puis une pose limitée aux bibliothèques. La première mesure CPU sans élévation a été corrigée de zéro en valeur indisponible, car le processus privilégié n'était pas lisible. Aucun secret ou journal anti-rejeu n'a été restauré.

## Tranche suivante : suppression du plafond unicast de prototype

Le moteur utilise `Port::access().frames_per_second = 1000` pour tout le trafic, y compris l'unicast. Cette valeur limite théoriquement les trames de 1 500 octets à environ 12 Mbit/s. Le statut authentifié du moteur actif a relevé 3 622 329 trames reçues et **11 835 `rateLimited`, égaux aux 11 835 rejets**. La politique active est en révision 8, avec une file de huit trames.

Le nouveau champ facultatif signé `max_unicast_frames_per_second`, borné à 1..65 536, ne concerne que les destinations FDB connues, non expirées, autorisées par l'ACL, sur un port actif du bon VLAN. Le comportement historique reste inchangé en l'absence du champ. Broadcast, multicast et unicast inconnu conservent le compteur ordinaire de 1 000 trames/s. La proposition cible uniquement les deux associations existantes, avec 16 384 unicasts/s et `queue_capacity: 128` ; elle n'étend aucune identité, ACL, date de validité ou réseau.

Le candidat de politique 9 et le retour compatible 10 ont été signés hors ligne par l'autorité existante. La politique 9 a ensuite été publiée avec le moteur compatible et vérifiée nativement. Le retour conserve les anciennes valeurs sans le nouveau champ, mais utilise une révision supérieure. Aucune remise à zéro ou copie arrière de `policy-state` n'est autorisée ; la politique 10 reste préparée hors de l'emplacement surveillé.

Les écritures QUIC groupent au plus 32 trames et 64 Kio, avec le même préfixe de longueur pour chaque trame. Elles drainent uniquement les paquets déjà disponibles et n'attendent pas un lot complet. La file de huit trames ne doit pas être conservée lors d'une activation du regroupement : elle ne peut pas absorber un lot de 32.

Banc natif Windows loopback, certificat de test temporaire épinglé, aucun adaptateur ni admission VPN : 8 192 trames de 1 400 octets par mesure. Écritures unitaires : **431,68 Mbit/s, CPU 609,375 ms** ; lots de 32 : **1 006,95 Mbit/s, CPU 156,25 ms**. Ce résultat mesure QUIC et le cadrage local, pas le débit VPN réel.

La liaison Wi-Fi reste utilisée à la demande explicite de l'utilisateur. Vitesse PHY observée 144 Mbit/s, signal 48 %. Une lecture de 8 Mio hors tunnel vers SRV-25 atteint **97,26 Mbit/s**, source `172.16.90.1`, destination `192.168.100.225:445`. Cette mesure n'est pas un plafond absolu, mais ne prouve pas les 100 Mbit/s utiles demandés dans le VPN.

## Signalement et portée

RDC-07 vers KERMARIA-SRV-31 en bureau à distance : la capture RDP indique UDP actif, RTT inférieur à 1 ms, bande passante disponible estimée inférieure à 100 kbit/s et 0 image/s. Il s'agit d'une estimation RDP et d'un défaut de fluidité observé, pas d'un banc de débit du tunnel. La responsabilité de QUIC lui-même n'est pas établie.

Les sources actives sont dans le worktree `codex/rc2-integration-20261107`. La première tranche concerne le client et la passerelle ; la correction du plafond nécessite aussi le moteur QUIC Rust et une nouvelle politique signée. Le format QUIC et les primitives cryptographiques restent inchangés.

## Changements

- Wintun : lecture asynchrone réveillée par son événement natif, annulable et interrompue à la fermeture. Les boucles actives client et passerelle ne sondent plus l'anneau vide toutes les 10 ms. Aucun busy spin.
- Routes clientes : instantané invalidé par `NotifyRouteChange2`, relu avant les E/S suivant une notification, et âgé d'au plus une seconde selon une horloge monotone. Les mutations de routes du client forcent une vérification. Un échec de validation est terminal pour la session ; un changement pendant la lecture impose une nouvelle lecture, bornée à trois tentatives.
- Droits : signature et structure complètement validées à la réception et au renouvellement ; validité temporelle contrôlée pendant les E/S. Les codecs préparent IP, MAC et préfixes une fois par droit, et continuent de filtrer chaque paquet. La passerelle publie ensemble droit, codec et MAC d'admission.

L'invalidation native dépend de la livraison des notifications Windows. La borne d'une seconde sert de filet de sécurité ; elle remplace la lecture complète de la table à chaque paquet. Cette borne concerne la propriété des routes, pas l'expiration des droits ni les ACL des paquets, toujours contrôlées dans le chemin de données. La révocation TLS/CRL conserve son fonctionnement existant.

## Validation locale

Commandes depuis la racine du worktree :

```powershell
dotnet run --project shared/Kermaria.NetworkAccess.Tests -c Release
dotnet run --project windows/client/Kermaria.Agent.Tests -c Release -- --data-path --benchmark-readonly
dotnet run --project windows/client/Kermaria.Agent.Tests -c Release
dotnet run --project windows/client/L3WintunBridge.Tests -c Release
dotnet run --project server/Kermaria.GatewayBeta.Tests -c Release
```

Tests de droits/codecs, cache routes, orchestration cliente, attente Wintun et pompe passerelle : PASS. Les événements d'attente sont des objets Windows réels, mais la session Wintun, les transports et les autorisations des tests sont des doubles. Aucun pilote n'a été installé ou ouvert et aucun trafic VPN n'a été généré. La référence manquante à `Kermaria.ServiceProtocol` du projet historique de tests Wintun est ajoutée pour permettre son exécution habituelle.

Le microbanc utilise le lecteur natif réel de la table IPv4, en lecture seule sur RDC-07. Il s'inscrit puis se désinscrit aux notifications sans modifier de route. Comparaison du surcoût de deux contrôles de droits/routes par passage, sur 62 routes observées :

| Mesure | Avant, 1 000 passages | Après, 1 000 000 passages |
|---|---:|---:|
| Temps écoulé | 2 598,91 ms | 198,06 ms |
| Temps CPU du processus | 2 671,88 ms | 187,50 ms |
| Allocations du thread | 17 505 464 octets | 8 048 octets |
| Lectures natives pendant la mesure | 2 000 | 1 |

Les volumes différents évitent de présenter une mesure CPU arrondie à zéro pour le chemin rapide. Ce microbanc ne mesure ni le débit QUIC, ni les pertes, ni les performances de chiffrement, ni le CPU sous charge VPN. Aucun multiplicateur de débit réseau ni absence de régression CPU en exploitation n'en est déduit.

## Application et retour arrière

Le client et la passerelle doivent être construits et signés depuis les mêmes sources. Une candidate compilée non signée est un artefact de revue, pas un paquet installable approuvé.

Le périmètre de pose proposé est RDC-07 (`KermariaVpnTunnel`) et la seule passerelle Kermaria de SRV-25 (`KermariaVpnGatewayBeta`). Avant la pose : vérifier UUID, chemins SCM, signatures et empreintes, état déconnecté et absence de transaction updater ; sauvegarder les binaires exacts et les chemins SCM sous ACL administratives. La liste effective des fichiers/services et leurs sauvegardes doit être capturée avant toute mutation.

Arrêter seulement ces composants pendant leur remplacement, puis vérifier leur santé. La validation réelle nécessite une reconnexion explicitement autorisée et des mesures sur RDC-07 vers SRV-31 : débit soutenu, latence/pertes, fluidité RDP et CPU client/serveur, avec conditions et volumes comparables. Une hausse CPU en pourcentage n'est pas interprétable seule si le débit a changé : relever aussi le coût CPU par volume transféré.

En cas d'échec de santé ou de régression : déconnecter, arrêter les mêmes composants, restaurer uniquement les binaires et chemins SCM sauvegardés, puis vérifier leur santé. Préserver les profils, clés, certificats et journaux anti-rejeu courants. Aucun retour arrière de ces données. Les autres services VPN, l'API administrative, les VLAN, GPO et équipements HOME.BZH ne font pas partie de cette pose.

L'approbation de la première pose a été obtenue. Pour la tranche quotas, le plan ajoute le remplacement vérifié du moteur `kvp-server-active.exe` et la mise à jour de son empreinte `binarySha256` dans sa configuration protégée. Il nécessite un arrêt contrôlé de `KermariaVpnQuicL3Active`, puis une reconnexion cliente et une vérification native des compteurs de rejet, du débit et du coût CPU. Les fichiers courants, la configuration de hash et les nouvelles politiques de retour sont sauvegardés avant toute mutation. En cas d'échec, restaurer le binaire et la configuration, publier la politique compatible de révision supérieure et conserver tous les journaux anti-rejeu courants. Aucun changement AD CS, SoftEther, OpenVPN, GPO, VLAN ou équipement physique.
