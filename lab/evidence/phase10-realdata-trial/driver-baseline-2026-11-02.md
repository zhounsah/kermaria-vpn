# État initial du pilote et des checkpoints de recette — 2 novembre 2026

Relevé en lecture seule sur l'hôte `KERMARIA-SRV-01` et par PowerShell Direct dans la seule VM A. Aucune signature, pose, suppression ou restauration pendant ce relevé.

| Rôle | UUID de VM | Disque actif | Checkpoint actuellement disponible |
|---|---|---|---|
| A — `KVP-P10-NDIS-TEST-01` | `d581af1b-7270-4374-a5db-fe4f71283374` | `D:\VMs\KVP-P10-NDIS-TEST-01\KVP-P10-NDIS-TEST-01_FD71D6ED-4B65-44FB-9C44-C42C12AD98F7.avhdx` | `PRE-PNP-KVP-CANDIDATE-801DC78`, `70ce3e23-541a-41cf-bb02-15e7a4e0b5e4`, créé le 1er novembre à 12:25 CET. Trois checkpoints plus anciens existent. |
| B — `KVP-P10-CLIENT-B` | `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | `D:\VMs\KVP-P10-CLIENT-B\KVP-P10-CLIENT-B_9D5D8A42-ED29-40DD-8476-E5A9DFE59E44.avhdx` | `PRE-IP-KVP-P10-20261101`, `a0c9d331-ffbf-44bc-a8c4-59a6e954ae91`, créé le 1er novembre à 19:27 CET. |
| Serveur — `KVP-P10-SERVER` | `c31f4734-7a60-4851-8925-a4c70175a0e1` | `D:\VMs\KVP-P10-SERVER\KVP-P10-SERVER_42FDF6D5-5A0C-441B-9555-9A56A265507D.avhdx` | `PRE-IP-KVP-P10-20261101`, `857fa01c-42d3-4a79-80bd-de1fe42c691f`, créé le 1er novembre à 19:28 CET. |

Dans A, l'ancien pilote candidat est `ROOT\NET\0000`, PnP `OK`, version `0.0.1.3`, `oem2.inf` et adaptateur `Ethernet 2`, GUID `{D5C520AE-62A7-4DAD-9413-E68DE27969C9}`, MAC `7E-40-3C-AF-22-8E`, état `Disconnected`. Le service noyau `KermariaVpnLab` est `Running` et son SYS installé sous DriverStore a l'empreinte SHA-256 `56B313190F9561253DC60EEB8C53F3B73A11E0B2757147E23D5A7CAAA42ED49F`. B n'a aucun miniport Kermaria au relevé d'inventaire des cartes. A a Secure Boot Off, B et le serveur On. Les chemins de disques et UUID des checkpoints sont un inventaire, **pas une autorisation de restauration**.

Avant une installation DATA_TRIAL, il faut figer le nouveau SYS et son paquet signé, relever leurs empreintes, créer un checkpoint cohérent **actuel** pour A et B après contrôle de capacité et enregistrer leurs UUID. Les checkpoints antérieurs à l'adressage de contrôle ne remplacent pas cette sauvegarde de recette. Prévoir l'arrêt du service, le retrait par InstanceId et PublishedName exacts, puis la comparaison des cartes et routes de contrôle avant/après. Toute signature, installation ou charge du nouveau pilote requiert l'accord distinct demandé dans `AGENTS.md` et le plan de qualification.
