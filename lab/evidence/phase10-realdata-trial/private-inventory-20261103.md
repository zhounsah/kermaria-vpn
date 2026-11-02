# Inventaire privé en lecture seule — 3 novembre 2026

`scripts/Phase10-Inspect-PrivateLab.ps1 -Guests` a interrogé l'hôte Hyper-V et les trois invités sans modifier leur configuration. La sortie brute est dans `private-inventory-20261103.txt`, 12 395 octets, SHA-256 `6A06D9CE9EC43378D07FCEF95E80BCAA1D0807371B80A27B2D92781D3A138094`.

| VM | VSwitch privé | Secure Boot | Adaptateur Kermaria |
|---|---|---|---|
| `KVP-P10-NDIS-TEST-01` | `vSwitch-KVP-P10-NDIS-TEST` | Off | Ancien `Ethernet 2`, `Disconnected` |
| `KVP-P10-CLIENT-B` | `vSwitch-KVP-P10-B` | On | Aucun |
| `KVP-P10-SERVER` | Les deux commutateurs privés | On | Aucun |

A possède l'adresse de contrôle `198.18.10.2`, B `198.18.20.2` et le serveur `198.18.10.1` et `198.18.20.1`. Ce relevé établit la topologie et les routes observées, pas à lui seul l'échec d'une connexion directe ; les tests réseau négatifs figurent dans la campagne QUIC synthétique inter-VM antérieure.

L'interrogation `Get-VMSnapshot` en lecture seule montre que le checkpoint le plus récent de A est `PRE-PNP-KVP-CANDIDATE-801DC78` du 1er novembre à 12:25 CET, et celui de B `PRE-IP-KVP-P10-20261101` du 1er novembre à 19:27 CET. Tous deux précèdent la configuration de contrôle actuelle. Deux checkpoints actuels et leurs UUID devront être relevés avant toute expérimentation noyau, sous réserve d'un paquet qualifié, d'une voie de signature compatible et de l'autorisation distincte d'installation/chargement.
