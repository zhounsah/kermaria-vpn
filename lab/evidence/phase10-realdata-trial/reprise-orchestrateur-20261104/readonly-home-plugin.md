# Lecture bornée SRV-01 — 4 novembre 2026

Connecteur `HOME.BZH Infrastructure OAuth`, outil `admin_run_command`, cible `KERMARIA-SRV-01.home.bzh`, shell PowerShell. Commande en lecture seule ; `exit_code=0`, `stderr` vide, sorties non tronquées. Aucun changement d'interface, VM, pilote ou switch.

La commande a lu l'heure UTC, `Get-VM` limité aux quatre VM historiques, puis les fichiers de premier niveau seulement, extensions `.iso`/`.vhdx`, dans les douze racines D:/E:/F: `ISO`, `ISOs`, `Images`, `VMTemplates` si elles existent. Elle n'a parcouru aucun sous-dossier ni vérifié de licence, qualité ou disponibilité d'image.

```json
{"Utc":"2026-11-04T06:24:02.3650391Z","VMs":[{"Name":"KVP-P10-NDIS-QUAL-01","Id":"40900de7-8bf6-434e-8575-e626c52ecd14","State":2},{"Name":"KVP-P10-CLIENT-B","Id":"6ccfd791-95fb-407e-8836-0f16d4f20d7e","State":2},{"Name":"KVP-P10-SERVER","Id":"c31f4734-7a60-4851-8925-a4c70175a0e1","State":2},{"Name":"KVP-P10-NDIS-TEST-01","Id":"d581af1b-7270-4374-a5db-fe4f71283374","State":2}],"MediaCandidates":[]}
```

`State=2` est la valeur sérialisée par PowerShell pour les quatre VM ; le connecteur `hyperv_vm_inventory` les affichait `Running` lors d'un appel séparé. `MediaCandidates=[]` borne seulement les chemins et profondeurs interrogés. Aucun nouveau client DATA_TRIAL n'a été observé ni créé par ces lectures.
