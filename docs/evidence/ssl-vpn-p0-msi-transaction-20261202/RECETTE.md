# Reprise des droits locaux pendant la maintenance MSI — SSL-VPN P0

## Origine du refus

La reproduction est conservée sur `KVP-SSL-P0-SERVER`. Dans le journal 1.0.50, le code MSI 1603 suit l’erreur 1722 à l’action différée `BindInstalledServerEnginePackage`. Cette action vérifie l’exécutable installé et lance `--refresh-msi-engine-package` sous SYSTEM. Le premier refus attendu dans ce chemin, avec le reçu valide en attente, vient de `RefreshPackageOffline` appelant `EnsureNoPendingPolicyTransition`. `HasPendingIndexedPolicyChange` inclut les reçus locaux et indexés. Une seconde vérification dans `RefreshInstalledPackage` refuse le même état avant la substitution. Le journal MSI 1.0.50 n’expose que le code de l’action, sans le code interne. [Reproduction initiale](../ssl-vpn-p0-20261202/RECETTE.md)

Le reçu est lié à une portée formée à partir de l’opération du propriétaire, du hash de configuration moteur et de l’organisation. Le MSI change cette portée lors du rattachement logiciel. La reprise ne peut utiliser la nouvelle portée qu’après avoir prouvé qu’elle représente le même état de droits.

## Parcours 1.0.51

- L’exception porte sur une transaction locale ordinaire publiée et en attente, dont le moteur utilise encore le prédécesseur. Les transitions déjà engagées, les changements indexés incomplets, les renouvellements et les actualisations de groupes restent soumis au refus existant.
- Le MSI exige le journal d’arrêt du même serveur et les deux services arrêtés. Le code confronte la publication signée, l’autorité, le checkpoint et la portée de l’installation. Le moteur candidat vérifie la politique configurée et la fin authentifiée du journal de révision en lecture seule. La vérification du journal d’administration est également exécutée.
- Le rattachement écrit un enregistrement authentifié avec la clé du journal de politique qui lie le reçu, la publication, la configuration, le marqueur de propriété et le manifeste candidat. Une copie protégée des octets originaux du reçu est écrite avant substitution. Le MSI ne réécrit pas le reçu actif. La reprise normale peut ensuite enregistrer son résultat tout en conservant l’original archivé.
- La reprise du reçu attend la confirmation du commit et la disparition du journal d’arrêt. La garde de rollback restaure les seules configurations du rattachement, sous comparaison des hashes et avant activation. Un rollback de rattachement incertain bloque le redémarrage par le MSI. Les journaux, checkpoints et politiques ne sont pas restaurés par cette action.
- Le code de reprise réutilise la vérification signée avant application et exige la révision et l’empreinte observées avant de clôturer le reçu. Les diagnostics MSI liés au rattachement portent l’identifiant d’opération, l’action, le code et l’heure, sans inclure le flux brut du processus enfant.

## Contrôles de composants

- Contrat de liaison authentifiée. Treize cas couvrent le reçu, la publication, la reprise de service, la clé de journal, la transaction MSI et les hashes de portée et d’installation. Les fixtures d’interruption utilisent les fonctions de planification de rollback et leurs substitutions partielles. Elles exercent aussi le rejeu de ce rollback et le refus d’un fichier hors journal.
- Contrôles de parseur et gardes commerciaux. 234 vérifications sur fixtures, dont les refus de rollback avec un fichier différent. Aucune opération SCM dans cette suite.
- Contrôles Rust. Six cas de journal de révision, quatre vérifications Windows adversariales et quatorze tests du binaire serveur réussis. Deux tests du binaire serveur attendent leurs fixtures. La lecture verrouillée de l’existant réutilise le parseur et l’authentification de l’écriture.

```powershell
dotnet run --project server/control-api/CommercialPolicyAuthoring.Tests -c Release -- --msi-rights-binding
dotnet run --project server/control-api/Kermaria.Commercial.Tests -c Release -- --parse-only
```

Le code produit est sur le commit `24b6a1cd`. Les preuves du banc initial figurent dans [le dossier P0](../ssl-vpn-p0-20261202/RECETTE.md).

## Paquet de recette

Le MSI serveur 1.0.51 issu du commit `24b6a1cd` est signé par la filière interne. L’extraction WiX a recoupé les 2 394 fichiers avec le manifeste et la signature détachée, y compris les deux fichiers de manifeste. Le code de famille MSI et l’action de commit ont été relus. Empreinte SHA-256 `35A09A00B2FE4A35C53B682AF7D02B1A57BD355573FDE38F8D09134DB72891A8`. [Provenance](../../../Releases/Serveur/1.0.51/Recette-interne/Kermaria-VPN-Server-1.0.51-x64.msi.provenance.json)

## Rejeux natifs du MSI

| Cas | Observation |
|---|---|
| Mise à niveau P0 avec reçu local en attente | 1.0.49 → 1.0.51, code MSI 0. Le journal de l’opération `8a447ac9-34ad-4537-9425-147b14ced1d3` indique `rebind-engine: ok` et `commit-engine-binding: ok`. [Preuve native](upgrade-Server-1.0.51.json) |
| Conservation du reçu pendant le MSI | Le reçu actif avant et après le MSI, ainsi que l’archive protégée de l’opération, ont l’empreinte `F5148B3A423AE331169BA473A21B985AB357A841463DDD0F26D1C2761BAF059A`. [Preuve native](upgrade-Server-1.0.51.json) |
| Installation vierge distincte | 1.0.51 signée, code 0 sur `KVP-MSI-FRESH`, Windows Server 2025 et checkpoint `SSL-MSI-FRESH-WINDOWS-CLEAN`. Aucun administrateur produit, moteur, politique ni reçu. [Preuve native](fresh-install-1.0.51.json) |
| Mise à niveau sans reçu sur le serveur distinct | Après retour du seul invité neuf au checkpoint Windows propre et installation 1.0.49, mise à niveau 1.0.51 avec le code 0. Le scénario concerne une installation vierge sans moteur provisionné. [Preuve native](upgrade-1.0.49-to-1.0.51.json) |
| Reprise de la révision 2 | La première observation après MSI montrait encore la révision 1 et `pending / signed_rights_differ`. Un arrêt ordonné via la console de recette a préservé le reçu. Le contrôle `--check-config` du candidat par le moteur signé sous SYSTEM, après arrêt, a réussi. Le poll suivant a renvoyé `pending / engine_policy_unavailable`. [Avant l’arrêt](rights-before-controlled-stop-1.0.51.json), [contrôle du candidat](check-rebind-target-system-1.0.51.json), [après l’arrêt](rights-after-1.0.51.json) |

Les refus de tampering, de rattachement partiel et de re-jeu de rollback sont couverts par composants. Le rollback natif du MSI 1.0.50 est conservé dans la preuve initiale. Ces éléments ne constituent pas une recette native de tous les points d’interruption du nouveau MSI.

## Reprise après écriture de la révision 2 et candidat 1.0.53

L’examen natif du journal de la transaction de droits montre que le moteur arrêté disposait déjà de la configuration de la révision 2. La résolution durable était `configuration-written`. Le moteur n’avait pas observé cette politique et le reçu actif gardait le SHA-256 d’origine. Le journal de transition écrit par 1.0.51 contenait `StartWhenStopped`, tandis que le relecteur cherchait `startWhenStopped` avec une comparaison sensible à la casse. Cette divergence empêche la relecture du reçu de transition et le démarrage autorisé via la console. [État du journal et du service](rights-transition-late-1.0.51.json)

Le commit `fa408788` empêche le démarrage sur la politique précédente lorsque le rattachement porte un reçu. Le commit `281be307` relit les journaux antérieurs à casse historique, valide la forme canonique et refuse une valeur absente, ambiguë ou de type incorrect. Lorsqu’une configuration complète pointe déjà sur la cible signée, l’installateur vérifie aussi le reçu de transition et son rattachement d’origine. Le moteur vérifie en lecture seule que le journal authentifié correspond exactement à la politique cible ou à son prédécesseur immédiat dans la chaîne signée. La reprise laisse le chemin normal charger et observer la cible.

La version 1.0.53 de recette interne a été signée et ses 2 394 fichiers extraits ont été comparés au manifeste et à sa signature détachée. Le code de famille et l’action de commit WiX ont été vérifiés. SHA-256 du MSI `549536D7951867620F7016F4105D89AC699BA24B49951B5FC879520662FE2127`. Les contrôles ciblés totalisent 20 cas C#, 20 cas de la bibliothèque de politique et 14 tests du binaire serveur, avec 2 tests de ce dernier réservés à des fixtures natives. [Provenance](../../../Releases/Serveur/1.0.53/Recette-interne/Kermaria-VPN-Server-1.0.53-x64.msi.provenance.json)

Le rejeu natif 1.0.51 → 1.0.53 sur P0 a retourné le code 0. Le moteur était arrêté et la configuration cible était déjà écrite. Les diagnostics `rebind-engine` et `commit-engine-binding` portent le code `ok` et l’opération `edbab9bb-6372-4183-b5b7-5e7c9c754c94`. L’empreinte du reçu avant, après et dans l’archive protégée reste `F5148B3A423AE331169BA473A21B985AB357A841463DDD0F26D1C2761BAF059A`. L’observation de cette installation a commencé avec les deux services arrêtés. [Preuve native de la mise à niveau](upgrade-Server-1.0.53.json)

Le parcours d’administration a démarré le moteur sur la cible. L’API du hub a observé `engine_rights_match`, révision 2 et SHA-256 `46aff1a3b8a087e29c726f5e220a350424a342e3ffcdc1d74dee1264f6d77688`. Le service de reprise a clôturé le reçu avec `applied`. Après redémarrage du service de gestion, le moteur a encore confirmé la même révision et le reçu clôturé avait la même empreinte qu’avant le redémarrage. L’archive protégée porte toujours l’empreinte originale attestée par le MSI. [Observation initiale](rights-observed-1.0.53.json), [clôture et nouveau relevé](rights-after-1.0.53.json)

Sur `KVP-MSI-FRESH`, l’installation vierge 1.0.53 et la mise à niveau 1.0.51 → 1.0.53 sans moteur provisionné ont chacune retourné le code 0 après contrôle Authenticode. L’invité Windows Server 2025 est distinct, sans carte réseau, avec Secure Boot et TPM. HVCI a été observé inactif sur cet invité. Le checkpoint Windows propre a été conservé. [Installation vierge](fresh-install-1.0.53.json), [mise à niveau sans reçu](upgrade-1.0.51-to-1.0.53.json)

## Profil et pont Ethernet

L’export de la console est réservé à l’identifiant stable du sujet Password. Le script de recette utilisait d’abord son nom de connexion et a reçu `409 profile_access_not_applied`. La requête corrigée a exporté le profil L2/DHCP depuis les droits observés en révision 2. Le fichier a été transféré avec la même empreinte, approuvé dans l’assistant du client 1.0.14, puis relu dans son service. En mode simple, le profil apparaît au sélecteur et ON ouvre l’authentification. Aucun mot de passe n’a été saisi dans ce dialogue au cours de cette observation. [Export et droits](local-export.json), [profil relu dans le service](client-service-status.json)

Le pilote Npcap 1.90 signé a été installé sur le serveur P0 après accord du propriétaire. La MAC du TAP a été alignée sur celle du profil signé. L’autorisation Hyper-V d’émettre les adresses MAC des clients ne porte que sur la carte LAN du serveur, attachée au commutateur privé du banc. Le transport reste sur son commutateur privé séparé. [Périmètre Hyper-V](p0-lan-hyperv-forwarding.json), [MAC du TAP](p0-tap-mac.json)

La révision 3 a publié le seul pont Access du VLAN 61. La préparation en ligne est restée en attente tant que le moteur R2 détenait ses journaux. L’arrêt demandé par la console a permis d’écrire la configuration signée. Le moteur redémarré sous la révision 3 a consigné `bridge_open`. Le point d’état interne authentifié en lecture a confirmé le port 1 du hub, son interface LAN et le compteur de trames. La console 1.0.53 affichait l’organisation indisponible sur sa vue des ports. La comparaison native a donné HTTP 200 avec le jeton de lecture prévu par le moteur et HTTP 401 avec le jeton de contrôle alors utilisé par la console. [Pont dans le journal moteur](p0-bridge-native-log.json), [lecture authentifiée du pont](p0-bridge-runtime-token-proof.json)

Le premier essai client s’est arrêté avant l’authentification avec `Délai TCP dépassé`. Depuis le client, le voisin ARP et l’ICMP répondaient sur le réseau de transport. Le serveur écoutait déjà sur l’adresse du banc. Après ajout d’une seule règle entrante attachée au moteur signé, à son interface et à l’adresse du client isolé, le contrôle natif de TCP 443 a réussi. [Diagnostic client](p0-client-session-error.json), [TCP avant](p0-transport-native-before.json), [règle du banc](p0-transport-firewall-rule.json), [TCP après](p0-transport-native-after.json)

Après réimport du profil correspondant à la révision 3, le serveur a consigné l’ouverture puis la fermeture immédiate d’une session et le client 1.0.14 a affiché un refus d’admission. Le rejeu instrumenté sous Windows a observé `OperationCanceledException` juste avant l’exception d’admission. Le code propageait le même délai de cinq secondes de la négociation TLS jusqu’à l’admission, après le contrôle CRL. Le commit `afc29d87` démarre un délai distinct pour l’admission et la journalise séparément. La suite locale `L3ActiveTransport.Tests` a été exécutée, avec vérification mTLS 1.3 en boucle locale et cas de révocation. Elle ne couvre pas le trafic P0. [Client natif 1.0.14](client-service-connect-1.0.14-retry.json), [événements serveur](p0-server-l2-admission-log.json), [trace d’exceptions filtrée](p0-client-admission-etw.json)

Le commit serveur `ff8cfacc` sépare le prévol de la validation complète des journaux pour les droits locaux ordinaires. Le prévol garde le contrôle de l’authenticité et de la durée de la politique ainsi que des ACL de stockage. Après l’arrêt, le nouveau contrôle vérifie la chaîne de révision authentifiée et le journal d’administration pendant que les fichiers sont protégés contre l’écriture concurrente. Le journal d’administration repose sur sa chaîne de hashes et ses ACL. Le même commit corrige le choix du jeton pour l’observation des ports de l’installation locale. Les tests de sept cas de journal Rust, les quatorze tests disponibles du binaire serveur et les vingt cas C# de continuité ont réussi.

Les nouveaux MSI signés de recette interne sont 1.0.54 serveur, SHA-256 `1D2B774034F3442A724ABA9650EC52AD27093E2F6B1E24BD15AAF1FFF300844C`, et 1.0.15 client, SHA-256 `2A29D7567C520BE2ECC4FCA9CE6BF00262662DEBE5134A4C5040B2BCE7D23DA1`. Les extractions WiX concordent avec leurs manifestes, respectivement 2 394 et 1 118 fichiers. Le premier build du client a été rejeté car des fichiers du dépôt avaient changé pendant sa génération. Le build retenu a établi la conservation du travail local. [Provenance 1.0.54](../../../Releases/Serveur/1.0.54/Recette-interne/Kermaria-VPN-Server-1.0.54-x64.msi.provenance.json), [provenance 1.0.15](../../../Releases/Client/1.0.15/Recette-interne/Kermaria-VPN-Client-1.0.15-x64.msi.provenance.json)

Le serveur P0 provisionné a réussi la mise à niveau 1.0.53 → 1.0.54 sans transaction ouverte. Le code MSI est 0, les diagnostics de rattachement et de commit sont `ok` et les deux services ont été observés `Running`. Le reçu clôturé de la révision 3 et l’archive originale de la révision 2 ont conservé leurs empreintes. La console de la 1.0.54 a ensuite confirmé le pont `open` et la révision 3 avant tout essai de trafic avec le nouveau client. [MSI P0 provisionné](upgrade-Server-1.0.54.json), [pont observé par la console](bridge-l2-1.0.54.json)

Le MSI serveur 1.0.54 a également réussi l’installation vierge et la mise à niveau 1.0.53 sur l’invité distinct sans moteur provisionné. Le checkpoint Windows propre demeure disponible. [Installation vierge 1.0.54](fresh-install-1.0.54.json), [mise à niveau de l’invité distinct](upgrade-1.0.53-to-1.0.54.json)

La mise à niveau native du client 1.0.14 → 1.0.15 avec conservation des profils a retourné le code 0. Une comparaison réservée au reçu serveur dans le script de recette a mal évalué les champs vides du client après l’installation. Elle a été corrigée. Le profil de révision 3 a été relu depuis le service 1.0.15 au rejeu. Ce rejeu a identifié `Délai de réponse à l’admission dépassé`. Le client 1.0.16, commit `9891957e`, borne l’admission Password/AD à 25 s après la négociation et le contrôle de révocation. Cette borne couvre les 20 s du courtier et l’écriture de la réponse TLS. L’admission sans courtier garde sa borne de 5 s. Le MSI signé 1.0.16 a été recoupé avec ses 1 118 fichiers extraits. SHA-256 `07B0212D3E1E198C8046FDA37047FB17309910ECEC29A2FDAD9D091D6AE6FE64`. [MSI natif du client 1.0.15](upgrade-Client-1.0.15.json), [délai mesuré](p0-client-session-error-1.0.15.json), [provenance 1.0.16](../../../Releases/Client/1.0.16/Recette-interne/Kermaria-VPN-Client-1.0.16-x64.msi.provenance.json)

## Trafic L2 observé et restitution Windows

Le client 1.0.16 s’est installé avec `KEEP` et le code MSI 0. Le service authentifié a traité la connexion Password et observé `tls_tcp`. Le relevé détaillé `SessionStatus` retourne encore `Unverified` en L2. Les preuves de trafic proviennent des deux invités Windows, du serveur DHCP et des compteurs du moteur.

| Vérification | Mesure |
|---|---|
| Bail du TAP | `198.51.100.100/24`, origine Windows `Dhcp`, bail actif côté pair avec la MAC du TAP |
| DNS | `198.51.100.2` reçu sur le TAP. `peer.ssl-p0.test` résolu avec le DNS imposé et avec la résolution ordinaire du client |
| ICMP | 4 réponses sur 4 dans chaque sens, client et pair chacun à l’origine du test |
| TCP | Connexion au DNS du pair sur TCP 53 et adresse source `198.51.100.100` |
| Pont | Révision 3, 70 trames capturées et 185 injectées au relevé après trafic. Les deux compteurs étaient à zéro au relevé initial 1.0.54 |

[MSI natif 1.0.16](upgrade-Client-1.0.16.json) · [état du service](client-service-status-1.0.16.json) · [preuves DHCP, DNS, ICMP et TCP](traffic-l2.json) · [compteurs du pont](bridge-l2-1.0.54-apres-trafic.json)

Le mode simple s’est synchronisé avec le service sur le tunnel établi par son API de contrôle de recette. L’état, la durée, OFF et les notifications de connexion et de déconnexion ont été observés. Le parcours ON dans l’interface a été vérifié jusqu’à l’invite d’authentification. Après OFF, le service est revenu à `Idle`, le TAP était `Disconnected`, le pair était inaccessible et le transport privé TCP 443 restait joignable. Windows conservait encore l’adresse DHCP, le DNS et la route du TAP au relevé suivant. La restitution complète reste ouverte. [Mode simple connecté](client-mode-simple-connecte-1.0.16.png), [après OFF](client-mode-simple-deconnecte-1.0.16.png), [configuration réseau après OFF](network-after-ui-off.json)

## Changement de mot de passe et révocation active

La modification du mot de passe du seul compte P0 a fait passer le registre de comptes de la révision 1 à 2. La session active a disparu au premier relevé effectué 3,4 s après la demande. Le moteur servait encore la politique de droits révision 3. L’ancien mot de passe a été refusé et le nouveau a ouvert une session `tls_tcp` avec le même profil. Les identifiants de test sont conservés dans le coffre DPAPI de qualification. [Rotation et disparition de la session](password-p0-rotate.json), [refus de l’ancien mot de passe](client-password-original-refused.json), [nouvelle session](client-password-rotated-connected.json)

Le compte a ensuite été désactivé pendant cette session. La transition en ligne 1.0.54 a publié et chargé la révision signée 4. La première observation des sessions a reçu HTTP 503 pendant le basculement. Le service moteur a été retrouvé `Running`, le reçu `applied` et la révision 4 confirmée par l’audit. Le pair est devenu inaccessible depuis le client alors que TCP 443 du serveur restait joignable. [Audit de la révision 4](p0-revocation-native-state.json), [coupure observée côté client](client-network-after-revocation.json)

Le compte est resté refusé avec le nouveau mot de passe alors que le listener était joignable. Le redémarrage complet du Windows Server P0 a changé l’heure de démarrage de 11:19:16Z à 15:58:35Z. Après redémarrage du moteur par l’API du produit, la révision 4 signée et zéro session ont été observés. Le SHA-256 du reçu de la révision 4 était identique avant et après le redémarrage, `F51188FA0C2DEDA4328981EE9B1C44CEA25C81BFDCEDABDB50742B10B6460DF0`. L’archive de la révision 2 a gardé son empreinte d’origine. [Refus avant redémarrage](client-password-revoked-refused.json), [état serveur après redémarrage](p0-after-revocation-restart.json)

Le premier rejeu client après redémarrage a échoué alors que le service de publication de CRL du banc, configuré en démarrage manuel, était arrêté. Le service existant a été démarré puis réglé en automatique sur P0. Le client a reçu HTTP 200 et le SHA-256 public de la même CRL signée. Le rejeu suivant a renvoyé `authorization_denied_or_revoked`, avec le TAP déconnecté. [CRL après redémarrage](client-crl-after-reboot.json), [refus après redémarrage](client-password-revoked-after-reboot.json)

Le tableau SRV‑09 a été actualisé avec ces mesures natives. Le conteneur puis le poste de développement ont confirmé le contenu servi. La page HTTP 200 a l’empreinte `D653C41C2369868FF3C9CDFD4619742EB3678D548F52A270854D3B994F09B755`. Les fichiers précédents ont été conservés sur SRV‑09. [Vérification HTTP](p0-srv09-http.json)

## Limites de la recette

- La matrice MSI conserve des scénarios ouverts sur une transaction altérée, le crash pendant les substitutions, le rollback natif du nouveau MSI et l’interruption intermédiaire pendant la reprise des droits. Les essais ciblés de composants et le rollback observé du MSI 1.0.50 fournissent des preuves différentes.
- La restitution du TAP est partielle. L’essai Windows `ipconfig /release`, limité au TAP déconnecté de ce banc et au bail acquis lors de l’essai, a retourné 0 avec le bail encore présent. Le nettoyage doit authentifier l’appartenance du bail à la session et préserver les autres paramètres de l’interface. [Libération DHCP ciblée](p0-tap-release-disconnected.json)
- L’export L3 exige dans la politique une interface de routeur et un voisin dans un sous-réseau privé `/30`. Ce banc a démontré le trajet Ethernet. Wintun, les ACL et l’isolation inter-hubs restent à exercer.
- La reconnexion manuelle a rétabli une session avant rotation. La reconnexion automatique Password reste ouverte. Le service ne conserve pas les identifiants de connexion pour relancer ce parcours. L’activation de ON par un compte Windows standard, les restrictions d’entreprise de bout en bout et la télémétrie détaillée TAP demandent encore une recette.
- Les trois anciennes VM V213 et leurs attachements d’origine sont conservés. Les travaux de cette recette ont porté sur les VM privées P0 et Fresh et le tableau documentaire interne.
