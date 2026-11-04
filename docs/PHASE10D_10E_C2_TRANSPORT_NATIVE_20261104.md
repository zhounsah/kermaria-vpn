# QUAL ↔ QUIC ↔ C2 : deux DATA_TRIAL Windows et Ethernet natif — LAB_ONLY

## Portée et retour arrière

Cette campagne du 4 novembre 2026 utilise seulement QUAL (`KVP-P10-NDIS-QUAL-01`), C2 (`KVP-P10D-C2-DISPOSABLE-20261104`) et le relais (`KVP-P10-SERVER`). Aucun `KERMARIA-SRV-*`, VLAN, SoftEther ou service de production n'a été modifié. Les deux vSwitch de transport sont `Private`; deux autres VM de laboratoire y sont aussi raccordées et n'ont pas été modifiées. QUAL, C2 et le relais n'ont ni route par défaut ni forwarding IPv4/IPv6, y compris [après la campagne](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/isolation-posttrial3.json).

Le CAT C2 signé manuellement a été [validé](../lab/evidence/phase10-realdata-trial/c2-trustedpublisher-repair-20261104/README.md) après création ciblée de la clé parente TrustedPublisher absente. Le certificat public est dans Root et TrustedPublisher ; le CAT n'a pas été resigné. Le miniport a été réellement installé, PnP `OK`/code 0, puis un [rollback natif après installation](../lab/evidence/phase10-realdata-trial/c2-postinstall-restore-20261104/README.md) par checkpoint a été vérifié avant sa [réinstallation](../lab/evidence/phase10-realdata-trial/c2-reinstall-after-rollback-20261104/README.md). Il s'agit d'une signature de test acceptée sur C2 en TESTSIGNING, pas d'une signature de production. Les retours ciblés des services, IP et du relais ont été [consignés avant les modifications](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/README.md).

## Identités et admission native

| Rôle | VMId | MAC PnP DATA_TRIAL | Interface / LUID | Identifiant noyau opaque |
| --- | --- | --- | --- | --- |
| QUAL | `40900de7-8bf6-434e-8575-e626c52ecd14` | `C6-6D-DD-FE-5A-FB` | `Ethernet 2`, IfIndex 18 / `1689399699963904` | `5602102EBEBEE0BF45A6B48C481CCEEA` |
| C2 | `69cc8775-23ae-4651-90e7-1804cf8ad68b` | `BA-E8-34-21-9C-57` | `Ethernet 2`, IfIndex 10 / `1689399649632256` | `5C2C53D45D95464DE1D8BABEDDF432E9` |

Les [relevés natifs PnP/registre](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/instance-ids-readonly.json) confirment les deux identités. Une PKI `LAB_ONLY` neuve a été générée **hors Git** pour ces MAC. Le [contrôle public](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/pki-public-verification.json) valide certificats, CRL, CDP, politique signée, ACL et bindings ; la politique expire le **4 novembre 2026 à 15:53:25 UTC**. Aucune clé privée ni mot de passe n'est commité.

Les 192 fichiers du service corrigé ont été comparés au manifeste, copiés et revérifiés sur les deux clients. Les certificats clients distincts sont installés dans les magasins machine avec clé privée présente. Le relais a deux sockets UDP 4433 et deux TCP 18080 liés à ses seules adresses privées. Les deux invités ont téléchargé la CRL de 511 octets, SHA-256 `3DC2C758B1393A2C15B90EA24D75FC746B1CE1A3094FF7DDD3BA5EE9F19D948E`. Le serveur a journalisé `client_crl_mode enforced=true` et `session_open` pour les ports 1/2. Les deux services Windows ont démarré sous SCM LocalSystem, reçu `readiness stage=acknowledged` et mis leur miniport `Up` : [journaux et PID](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/active-sessions-trial3.json).

## Huit étapes sur la même trame, dans chaque sens

Seules `198.19.10.1/24` (QUAL) et `198.19.10.2/24` (C2) ont été ajoutées aux miniports, sans gateway/DNS, avec règles ICMP entrantes bornées au pair. Les [pings Windows natifs](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/ethernet-pings-trial3.json), lancés d'abord de C2 puis de QUAL, ont chacun rendu **code 0, deux réponses sur deux**. La tentative précédente avait obtenu trois réponses sur trois dans chaque sens ; les tables de voisins indiquent les vraies MAC du pair.

Le [manifeste](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/transport-eight-steps.json), produit par [l'analyseur](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/Analyze-EthernetTrial3.py) (code 0), compare les **octets Ethernet complets** des [captures PktMon ETL/PCAPNG/TXT](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/captures/), dont les [empreintes](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/capture-collection-trial3.json) sont conservées, aux événements des deux agents et du relais. Les composants PktMon des miniports sont identifiés avec leur pilote, MAC et IfIndex par [`pktmon list --json`](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/pktmon-components.json) : composant 1 sur C2, 2 sur QUAL.

| Direction / trame Ethernet 74 octets | SHA-256 de la même trame | Windows TX → TX_PULL → QUIC_write | Relais → peer_QUIC_read → RX_PUSH | NDIS/Windows RX |
| --- | --- | --- | --- | --- |
| C2→QUAL, ICMP echo request id 1 seq 8 | `66ACDAA6D6E68E33AB28704CBE38AD8168CE0B1CC4A78DF9F200E78C212E9347` | PktMon C2 Tx ligne 1049 ; agent C2 événements 884/885 | Relais `quic_read_local` port 2, `delivery_queued_local` port 1 ; agent QUAL événements 1221/1222 | PktMon QUAL Rx ligne 965 ; Windows QUAL a généré l'echo reply id/seq 8, reçu par ping C2 |
| QUAL→C2, ICMP echo request id 1 seq 20 | `332C605C06258145CC45659B8E19F87F5EA5289149B42FC7C9D58958EB975F5C` | PktMon QUAL Tx ligne 1041 ; agent QUAL événements 1231/1232 | Relais `quic_read_local` port 1, `delivery_queued_local` port 2 ; agent C2 événements 894/895 | PktMon C2 Rx ligne 1093 ; Windows C2 a généré l'echo reply id/seq 20, reçu par ping QUAL |

`RX_PUSH` mène en source à `NdisMIndicateReceiveNetBufferLists`. Le `Rx` PktMon sur le composant miniport et la réponse ICMP Windows corroborent l'indication réelle, mais **aucune sonde ETW indépendante sur l'appel NDIS** n'a été prise. La mise en file du relais est un événement local ; la livraison est établie par la trace de l'agent et la capture Windows du pair. PktMon contient aussi des lignes `DropReason Unsupported EtherType` à l'`Edge 0` pour certaines copies reçues, alors que l'`Edge 1` capture le paquet et que la réponse ICMP arrive. Leur cause et leur effet sur d'autres trafics restent à qualifier ; aucun « zéro drop » n'est revendiqué.

## Cycle de vie et verdicts bornés

Deux arrêts SCM contrôlés ont laissé les services `Stopped` et miniports `Disconnected`. Sur QUAL et C2, `early_revoke_unconfirmed` puis `early_revoke_failure error_kind=win32 native_code=170` ont été suivis de `final_revoke_acknowledged` et `service_stop stopped` ([journaux](../lab/evidence/phase10-realdata-trial/c2-qual-pki-preflight-20261104/client-services-stop-trial2.json)). Le correctif de révocation finale a abouti dans ces deux essais ; la cause précise du code 170 et le drainage sous Pause/Halt restent inconnus. Après reprise contrôlée, les deux services sont de nouveau `Running` et leurs liens `Up` au dernier relevé. La PKI et sa politique sont éphémères ; aucune session n'est valable après expiration.

| Objectif | Statut LAB_ONLY | Preuve et limite |
| --- | --- | --- |
| 10D IPC noyau ↔ service SCM | **GO borné** | Deux services LocalSystem ont obtenu `readiness stage=acknowledged`, lien `Up` et TX/RX. Aucune trace IRP indépendante de toutes les commandes. |
| 10D Transport TX/RX QUIC | **GO natif** | Deux admissions mTLS/KVP3, CRL imposée, empreintes identiques de trame sur les deux agents, relais et captures Windows. |
| 10E Ethernet bidirectionnel | **GO natif ARP/ICMP** | Deux pings initiés séparément, huit étapes corrélées dans chaque sens, réponses Windows reçues. Autres protocoles non qualifiés. |
| 10E Stabilité, Pause/Restart/Halt, déchargement et réinstallation | **NO-GO global** | Retours SCM, restauration et réinstallation C2 prouvés ; endurance et callbacks NDIS complets non qualifiés. |

Ces résultats qualifient le laboratoire Windows DATA_TRIAL, pas un déploiement de production ni une signature de pilote de production.
