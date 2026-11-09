# Réactivité et coût CPU du chemin Wintun/QUIC — 9 novembre 2026

## État natif après autorisation

La pose a été expressément autorisée pour RDC-07 et la passerelle SRV-25, avec reconnexion, tests et retour arrière en cas de régression. Les bibliothèques du client `1.0.6.3` sont signées et leurs empreintes installées correspondent à la candidate ; les lanceurs natifs et la version MSI ne sont pas mis à niveau par cette pose de bibliothèques. Le VPN a été reconnecté et les connexions TCP vers SRV-31:445 et :3389 utilisent `10.244.25.1`.

Le premier relevé comparable de lecture séquentielle plafonnée à trente secondes passe de 0,217 à 0,468 Mbit/s, avec CPU client 4,14 → 0,82 %. Les fenêtres CPU serveur et les volumes diffèrent : passerelle 1,94 → 3,87 % du serveur, coût normalisé sur les octets lus 3 692 → 4 130 ms/Mio. Cette hausse ne permet pas de garantir l'objectif CPU ; la **passerelle a donc été restaurée à la version 1.0.5.1**, empreintes originales confirmées, tandis que le client corrigé est conservé. Les lectures séquentielles SMB peuvent précharger plus de données que le volume retourné à l'application ; ne pas en déduire une capacité QUIC brute ni un multiplicateur universel.

État final de cette première tranche : lecture fraîche avec accès aléatoire de `clr.dll` sur SRV-31, **8 Mio en 9,588 s, 7,00 Mbit/s**, CPU tunnel **1 125 ms, soit 0,49 % du poste à 24 processeurs logiques**. L'interface Wintun reçoit 11 526 678 octets pendant le relevé ; il y a donc bien du trafic dans le tunnel. Dix pings réussissent, moyenne 20,4 ms, maximum 60 ms. Le RDP reprend et les redessins sont observés, mais les compteurs vidéo n'ont pas fourni de mesure FPS active exploitable : aucune qualification de fluidité continue. L'utilisateur confirme « mieux, mais encore lent » et fixe le minimum à **100 Mbit/s utiles**.

Les incidents de verrou de lanceur et de fichier de suivi ont entraîné des retours intermédiaires aux binaires d'origine, puis une pose limitée aux bibliothèques. La première mesure CPU sans élévation a été corrigée de zéro en valeur indisponible, car le processus privilégié n'était pas lisible. Aucun secret ou journal anti-rejeu n'a été restauré.

## Tranche suivante : suppression du plafond unicast de prototype

Le moteur utilise `Port::access().frames_per_second = 1000` pour tout le trafic, y compris l'unicast. Cette valeur limite théoriquement les trames de 1 500 octets à environ 12 Mbit/s. Le statut authentifié du moteur actif a relevé 3 622 329 trames reçues et **11 835 `rateLimited`, égaux aux 11 835 rejets**. La politique active est en révision 8, avec une file de huit trames.

Le nouveau champ facultatif signé `max_unicast_frames_per_second`, borné à 1..65 536, ne concerne que les destinations FDB connues, non expirées, autorisées par l'ACL, sur un port actif du bon VLAN. Le comportement historique reste inchangé en l'absence du champ. Broadcast, multicast et unicast inconnu conservent le compteur ordinaire de 1 000 trames/s. La proposition cible uniquement les deux associations existantes, avec 16 384 unicasts/s et `queue_capacity: 128` ; elle n'étend aucune identité, ACL, date de validité ou réseau.

Le candidat de politique 9 et le retour compatible 10 sont signés hors ligne par l'autorité existante. Le retour conserve les anciennes valeurs sans le nouveau champ, mais utilise une révision supérieure. Aucune remise à zéro ou copie arrière de `policy-state` n'est autorisée. Les candidats restent hors de l'emplacement surveillé par le moteur jusqu'à publication contrôlée.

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
