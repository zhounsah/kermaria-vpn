# Réactivité et coût CPU du chemin Wintun/QUIC — 9 novembre 2026

## Signalement et portée

RDC-07 vers KERMARIA-SRV-31 en bureau à distance : la capture RDP indique UDP actif, RTT inférieur à 1 ms, bande passante disponible estimée inférieure à 100 kbit/s et 0 image/s. Il s'agit d'une estimation RDP et d'un défaut de fluidité observé, pas d'un banc de débit du tunnel. La responsabilité de QUIC lui-même n'est pas établie.

Les sources actives sont dans le worktree `codex/rc2-integration-20261107`. Les optimisations concernent le client actif et la passerelle, sans changement de format QUIC, de chiffrement, de certificats ou de configuration réseau. Aucun déploiement ni aucune connexion du VPN réel n'est effectué dans cette tranche.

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

## Application et retour arrière à approuver

Le client et la passerelle doivent être construits et signés depuis les mêmes sources. Une candidate compilée non signée est un artefact de revue, pas un paquet installable approuvé.

Le périmètre de pose proposé est RDC-07 (`KermariaVpnTunnel`) et la seule passerelle Kermaria de SRV-25 (`KermariaVpnGatewayBeta`). Avant la pose : vérifier UUID, chemins SCM, signatures et empreintes, état déconnecté et absence de transaction updater ; sauvegarder les binaires exacts et les chemins SCM sous ACL administratives. La liste effective des fichiers/services et leurs sauvegardes doit être capturée avant toute mutation.

Arrêter seulement ces composants pendant leur remplacement, puis vérifier leur santé. La validation réelle nécessite une reconnexion explicitement autorisée et des mesures sur RDC-07 vers SRV-31 : débit soutenu, latence/pertes, fluidité RDP et CPU client/serveur, avec conditions et volumes comparables. Une hausse CPU en pourcentage n'est pas interprétable seule si le débit a changé : relever aussi le coût CPU par volume transféré.

En cas d'échec de santé ou de régression : déconnecter, arrêter les mêmes composants, restaurer uniquement les binaires et chemins SCM sauvegardés, puis vérifier leur santé. Préserver les profils, clés, certificats et journaux anti-rejeu courants. Aucun retour arrière de ces données. Les autres services VPN, l'API administrative, les VLAN, GPO et équipements HOME.BZH ne font pas partie de cette pose.

L'approbation explicite du périmètre et de ce retour arrière est requise par les consignes permanentes de l'utilisateur avant une modification des postes et serveurs réels.
