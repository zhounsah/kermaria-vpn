# Relevé indépendant 10E — 3 novembre 2026

Relevé en lecture seule via HOME.BZH Infrastructure OAuth, hôte `KERMARIA-SRV-01.home.bzh`. Capacités du connecteur vérifiées avant lecture. Les horaires sont ceux des réponses ; l'inventaire des commutateurs a suivi à environ 22:37 UTC. Ces données sont une transcription ciblée des réponses, pas une capture native signée. Aucun accès invité lors de ce relevé.

## Identité et réseau Hyper-V

Inventaire disponible, 36 VM, non tronqué ; quatre VM ci-dessous `Running` à 22:36 UTC. `hyperv_diagnostics` / `vm_details` :

| VM | VMId | Adaptateurs et switchs observés |
|---|---|---|
| KVP-P10-NDIS-QUAL-01 | 40900de7-8bf6-434e-8575-e626c52ecd14 | Network Adapter → vSwitch-KVP-P10-NDIS-QUAL-01 |
| KVP-P10-NDIS-TEST-01 | d581af1b-7270-4374-a5db-fe4f71283374 | Carte réseau → vSwitch-KVP-P10-NDIS-TEST |
| KVP-P10-CLIENT-B | 6ccfd791-95fb-407e-8836-0f16d4f20d7e | Carte réseau → vSwitch-KVP-P10-B |
| KVP-P10-SERVER | c31f4734-7a60-4851-8925-a4c70175a0e1 | Carte réseau → vSwitch-KVP-P10-NDIS-TEST ; KVP-Control-B → vSwitch-KVP-P10-B |

Commande de lecture `Get-VMSwitch`, sortie 0 : `vSwitch-KVP-P10-NDIS-TEST` ID `b1d46dbf-e293-474a-a455-07abfa885d3d` Private ; `vSwitch-KVP-P10-B` ID `f0e42b40-096d-4807-aa63-e3dc077f5a96` Private ; `vSwitch-KVP-P10-NDIS-QUAL-01` ID `34a71977-6075-4bac-a93c-4946d1e8905c` Private. `Get-VMNetworkAdapter -All` filtré sur ces trois switchs retourne exactement les cinq raccordements ci-dessus, code 0. Il ne décrit ni routes et bridges dans les invités ni attachements éventuels à d'autres switches dans une autre session ; les détails par VM ci-dessus énumèrent leurs cartes Hyper-V observées.

## Checkpoints existants

`hyperv_diagnostics` catégorie `checkpoints`, réponse non tronquée à 22:36 UTC :

| VM | Nom | ID | Création locale | Type |
|---|---|---|---|---|
| QUAL | P10-DIAG-STAGED-OOBE-PENDING-20261103 | 98d4b46b-fb5d-4948-bdda-61e771fd8de9 | 03/11 15:22:53 +01 | Standard |
| QUAL | P10-BASE-W11ENT-25H2-OOBE-PENDING | 1bcf5bff-ea95-4f17-abc1-43a8a4f21bfd | 03/11 14:47:59 +01 | Standard |
| TEST | PRE-PNP-KVP-CANDIDATE-801DC78 | 70ce3e23-541a-41cf-bb02-15e7a4e0b5e4 | 01/11 12:25:28 +01 | Standard |
| TEST | PRE-SCM-KERMARIA-IPC-01 | c4b2afb4-999d-47a7-87e0-a51dd63bf0d9 | 01/11 11:41:53 +01 | Standard |
| TEST | PRE-PNP-A0462A2-AUTHENTICATED | f1ac3eb5-0ea3-419e-97a6-da244a6ea565 | 01/11 10:42:51 +01 | Standard |
| TEST | BASELINE-WIN11-TESTSIGNING-NO-DRIVER | 337069f8-cbff-4877-a4c7-d77050be7217 | 01/11 09:24:27 +01 | Standard |
| B | PRE-IP-KVP-P10-20261101 | a0c9d331-ffbf-44bc-a8c4-59a6e954ae91 | 01/11 19:27:57 +01 | Standard |
| Serveur | PRE-IP-KVP-P10-20261101 | 857fa01c-42d3-4a79-80bd-de1fe42c691f | 01/11 19:28:30 +01 | Standard |

Le nom `PRE-PNP-KVP-CANDIDATE-801DC78` concerne TEST et non QUAL. La réponse initiale avec catégorie `vm_checkpoints` a renvoyé `INVALID_ARGUMENT` ; la catégorie `checkpoints` a ensuite réussi. Une présence ne prouve ni contenu invité, ni intégrité de la chaîne disque, ni restauration effective. Les AVHDX actifs ont été observés sur les quatre VM ; aucune conclusion sur leur chaîne complète.

## Source et paquet

À environ 22:37 UTC, `git rev-parse HEAD` dans `p10-realdata-trial-01/source` = `58ffeaf4e3124116ad6347cbc70cef4d80ddbcf2`, arbre propre ; parent `a25059c6b154efcb29dbbb5cb73e664bd326ecf5`. `main` = `47346a82057d21c2c5a0ef1f64c5f802ef5a10fa`, avec trois chemins RX non suivis préexistants. `Get-FileHash -Algorithm SHA256` de l'archive `p10d-release-58ffeaf-20261103/KermariaVpnLabAgent-58ffeaf-win-x64.zip` : `75232F149D5A9D820150660A3A04B062E1472AB7974EA1876A3B427FA727C1DD`, conforme à l'objectif et au manifeste local. Le manifeste déclare `LOCAL_PACKAGE_READY_NOT_DEPLOYED` et `SourceHEAD=58ffeaf`. Cette comparaison ne démontre ni le déploiement, ni la correspondance de tous les intrants du build.
