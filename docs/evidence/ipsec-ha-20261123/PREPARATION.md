# Préparation IPsec et témoin du 23 novembre 2026

Le commit `36b09954` raccorde les commandes de la console à l’appliance strongSwan et la lecture des associations IKE/ESP à VICI. Les contrôles locaux ont exercé les contrats Web, .NET, Rust et Pacemaker avec des données de test. La recette du trafic et de la bascule reste prévue avec les Livebox.

## Ressources Hyper-V observées

| VM | Hôte | GUID | vCPU et plafond | RAM dynamique (min / démarrage / max) | VHDX dynamique |
| --- | --- | --- | --- | --- | --- |
| `Kermaria-IPsec-A` | `KERMARIA-SRV-01` | `0e360a63-8157-4bad-92bc-4af4a56c7aca` | 1 à 50 % | 512 / 768 / 1 024 Mio | 12 Gio |
| `Kermaria-IPsec-B` | `KERMARIA-SRV-02` | `8dac56b4-53a9-4e55-a202-472d4bdcbeb8` | 1 à 50 % | 512 / 768 / 1 024 Mio | 12 Gio |
| `Kermaria-IPsec-Witness` | `KERMARIA-SRV-03` | `c40b478e-73b8-45d8-9c16-ca614d71e5d8` | 1 à 25 % | 384 / 512 / 512 Mio | 8 Gio |

SRV‑02 avait 6 131 Mio de mémoire libre juste avant le contrôle de démarrage avec l’image finale. Les trois VM sont de génération 2. Le démarrage sécurisé est activé. Le contrôle initial a été effectué avec les cartes déconnectées, puis a relevé `Off` et 0 Mio de mémoire allouée sur les trois VM. Les paramètres et services des VM Windows SRV‑24 et SRV‑25 sont hors du périmètre d’intervention.

## Image et démarrage

- L’image Ubuntu Minimal a chargé son noyau, puis a échoué au montage de sa racine. L’événement Hyper-V 18590 a signalé `Unable to mount root fs` sur les trois VM. L’arrêt forcé a été limité aux trois nouvelles VM après lecture de cet événement et confirmation de l’absence de pulsation.
- L’image finale Ubuntu Server 24.04 LTS inclut `initramfs-tools`. La signature du manifeste Canonical a été vérifiée avec le trousseau Ubuntu Cloud. SHA‑256 de l’image QCOW2 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`. `qemu-img compare` a vérifié la correspondance du VHDX converti. Les SHA‑256 de l’archive et du VHDX ont été contrôlés sur chaque hôte avant le redimensionnement et le raccordement.
- La pulsation de l’invité et l’intégration d’arrêt ont été observées actives avant un arrêt normal sur chaque VM. La dernière inspection a confirmé un seul disque de démarrage attaché et environ 2 104 Mio de fichiers VHDX par VM. Les archives transférées et les disques préparatoires non attachés ont été supprimés après vérification, pour un total d’environ 1 743 Mio par hôte.

## VLAN 90 et quorum réel

L’administrateur a autorisé le raccordement au VLAN 90 pour l’administration et le quorum. Les deux ports Ethernet de SRV‑02 et SRV‑03 et les deux extrémités de leur liaison montante ont été relus dans UniFi. Tous autorisaient les VLAN tagués. L’accès au VLAN 90 était déjà observé sur SRV‑01. L’unique adaptateur de chaque nouvelle VM est en mode `Access` sur le VLAN 90 de `vSwitch-VM`.

| VM | IPv4 DHCP observée | Fonction active |
| --- | --- | --- |
| `Kermaria-IPsec-A` | `172.16.90.5` | Corosync et qdevice |
| `Kermaria-IPsec-B` | `172.16.90.6` | Corosync et qdevice |
| `Kermaria-IPsec-Witness` | `172.16.90.7` | Corosync qnetd lié à l’adresse de gestion, TCP 5403 |

Les trois invités ont terminé cloud-init. Leur accès SSH a été vérifié avec les clés hôtes épinglées et sans route IPv4 par défaut. Les médias d’amorçage privés ont été démontés et retirés des trois hôtes. Les baux DHCP sont des observations de cette séance. Leur stabilisation est à traiter avant la mise en service.

- Vers 22 h 32, heure de Paris, les deux nœuds ont déclaré deux membres, trois voix et un seuil de quorum de deux. Le témoin SRV‑03 a déclaré les deux clients TLS et a confirmé leurs certificats.
- À 22 h 33 min 14 s, après arrêt normal de `Kermaria-IPsec-B` sur SRV‑02, `Kermaria-IPsec-A` a déclaré un seul membre, deux voix (la sienne et celle du témoin) et `Quorate: Yes`. Le retour de B a montré que `corosync-qdevice` exigeait son activation au démarrage. Après cette activation, les deux nœuds ont de nouveau déclaré trois voix et une connexion TLS active au témoin.
- La dernière observation sur SRV‑02 a mesuré 690 Mio alloués à B, avec un plafond de 1 024 Mio, un vCPU plafonné à 50 % et 5 392 Mio de mémoire libre sur l’hôte. Les huit tests du garde passent, et le parseur du garde accepte les sorties qdevice TLS réelles des deux nœuds.
- Pacemaker, strongSwan et nftables sont installés sur les deux appliances. Les services Pacemaker et strongSwan par défaut sont désactivés et arrêtés. L’inspection locale n’a relevé aucune écoute UDP 500/4500 sur les appliances. Le réseau de service, le stockage exclusif de l’état, le fencing effectif et la nouvelle console Windows restent à provisionner avant la recette directe avec les Livebox. Le quorum testé n’établit ni une négociation IPsec ni une bascule de trafic.

[Images Ubuntu Server 24.04 LTS](https://cloud-images.ubuntu.com/releases/noble/release/)
