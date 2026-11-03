# État Hyper-V et points de retour — 4 novembre 2026

Lecture seule à 00:31 Europe/Paris sur l'hôte `KERMARIA-SRV-01.home.bzh`, trois VM ciblées par VMId. [JSON brut](overnight-vm-rollback-inventory-20261104.json), SHA-256 `D2379E1AB0046341A9E25EA0321AF9CC656691D561E2FF84C5AB021A6E3B686F`. Le relevé comprend les chemins de disques actifs, la génération, Secure Boot et tous les checkpoints retournés. Il n'a créé ni appliqué de checkpoint, ni modifié de VM ou de pilote.

| VM | Secure Boot | Checkpoints | Plus récent retourné |
| --- | --- | ---: | --- |
| A, `d581af1b-7270-4374-a5db-fe4f71283374` | Off | 4 | `PRE-PNP-KVP-CANDIDATE-801DC78`, `70ce3e23-541a-41cf-bb02-15e7a4e0b5e4`, 1er novembre 12:25 +01 |
| B, `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | On | 1 | `PRE-IP-KVP-P10-20261101`, `a0c9d331-ffbf-44bc-a8c4-59a6e954ae91`, 1er novembre 19:27 +01 |
| QUAL, `40900de7-8bf6-434e-8575-e626c52ecd14` | Off | 2 | `P10-DIAG-STAGED-OOBE-PENDING-20261103`, `98d4b46b-fb5d-4948-bdda-61e771fd8de9`, 3 novembre 15:22 +01 |

Les trois VM étaient `Running`, génération 2. Les points les plus récents de A/B précèdent la configuration et les installations observées ensuite ; QUAL précède la sonde IPC du 4 novembre. **Aucun test de restauration sur copie ou VM jetable équivalente n'est attesté.** Les checkpoints existants ne prouvent ni la conservation de l'état courant ni un retour arrière sûr. Leur application peut effacer les changements postérieurs. La mission interdit un nouveau checkpoint et tout retrait de pilote sans retour arrière vérifié ; ces opérations restent fermées.

Secure Boot `On` dans B est un fait de l'hôte, non un test de chargement du nouveau pilote. Les SYS DATA_TRIAL issus du build WDK exact sont `NotSigned` et B n'a pas de pilote Kermaria observé ; aucun essai de chargement ni désactivation de protection n'a été effectué. Cette combinaison empêche de revendiquer une préparation à la pose de B.
