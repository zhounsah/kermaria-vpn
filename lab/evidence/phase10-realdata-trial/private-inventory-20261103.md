# Inventaire privé en lecture seule — 3 novembre 2026

`scripts/Phase10-Inspect-PrivateLab.ps1 -Guests` a interrogé l'hôte Hyper-V et les trois invités sans modifier leur configuration. La sortie brute est dans `private-inventory-20261103.txt`, 12 395 octets, SHA-256 `6A06D9CE9EC43378D07FCEF95E80BCAA1D0807371B80A27B2D92781D3A138094`.

| VM | VSwitch privé | Secure Boot | Adaptateur Kermaria |
|---|---|---|---|
| `KVP-P10-NDIS-TEST-01` | `vSwitch-KVP-P10-NDIS-TEST` | Off | Ancien `Ethernet 2`, `Disconnected` |
| `KVP-P10-CLIENT-B` | `vSwitch-KVP-P10-B` | On | Aucun |
| `KVP-P10-SERVER` | Les deux commutateurs privés | On | Aucun |

A possède l'adresse de contrôle `198.18.10.2`, B `198.18.20.2` et le serveur `198.18.10.1` et `198.18.20.1`. Ce relevé établit la topologie et les routes observées, pas à lui seul l'échec d'une connexion directe ; les tests réseau négatifs figurent dans la campagne QUIC synthétique inter-VM antérieure.

L'interrogation `Get-VMSnapshot` en lecture seule montre que le checkpoint le plus récent de A est `PRE-PNP-KVP-CANDIDATE-801DC78` du 1er novembre à 12:25 CET, et celui de B `PRE-IP-KVP-P10-20261101` du 1er novembre à 19:27 CET. Tous deux précèdent la configuration de contrôle actuelle. Deux checkpoints actuels et leurs UUID devront être relevés avant toute expérimentation noyau, sous réserve d'un paquet qualifié, d'une voie de signature compatible et de l'autorisation distincte d'installation/chargement.

Nouvelle interrogation strictement en lecture seule le 3 novembre vers 03:14 CET, sur `KERMARIA-SRV-01` par `Get-VM`, `Get-VMFirmware` et `Get-VMSnapshot` : les trois VM sont `Running`. A (`d581af1b-7270-4374-a5db-fe4f71283374`) garde Secure Boot `Off` et son checkpoint récent `70ce3e23-541a-41cf-bb02-15e7a4e0b5e4` du 1er novembre 12:25:28 CET. B (`6ccfd791-95fb-407e-8836-0f16d4f20d7e`) garde Secure Boot `On` et son checkpoint récent `a0c9d331-ffbf-44bc-a8c4-59a6e954ae91` du 1er novembre 19:27:57 CET. Le serveur (`c31f4734-7a60-4851-8925-a4c70175a0e1`) garde Secure Boot `On`, checkpoint `857fa01c-42d3-4a79-80bd-de1fe42c691f` du 1er novembre 19:28:30 CET. Aucun nouveau checkpoint n'a été créé.
