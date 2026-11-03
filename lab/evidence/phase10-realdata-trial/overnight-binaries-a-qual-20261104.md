# Binaire installé A contre QUAL — 4 novembre 2026

Lecture invitée seule, PowerShell Direct ciblé par VMId, à 00:24:53–00:25:00 Europe/Paris. [JSON brut](overnight-binaries-a-qual-20261104.json), SHA-256 `485493BD178E3B90B517324CF2489968637C0C16C9C6B12524E8E3BEA45B77A3`. Les deux VM étaient `Running`. Aucun service, pilote, réseau ou checkpoint n'a été modifié ; les fichiers DPAPI ont été utilisés en mémoire sans révéler les secrets.

| VM | EXE service SHA-256 | DLL service SHA-256 | SYS installé SHA-256 |
| --- | --- | --- | --- |
| A, `d581af1b-7270-4374-a5db-fe4f71283374` | `80A9E5FCB4067A162749EEA4164713F97B25174BB2CB46424C455615B2ECA939` | `84E5F56D500D67C80D751942765B889BCCD4563074A88372CA8E33DCC517D051` | `56B313190F9561253DC60EEB8C53F3B73A11E0B2757147E23D5A7CAAA42ED49F` (`KermariaVpnLabScaffold.sys`) |
| QUAL, `40900de7-8bf6-434e-8575-e626c52ecd14` | `F56F4E17D66D7CCFE6A60DDAEC993B56869DA5DF56020749D0DB86B6022EAFE9` | `D8FF31FDEB6E220BCD8D064E0CFEC12942950D94DBC9FA0372CB7BE8C9764575` | `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` (`KermariaVpnLabDataTrial.sys`) |

Le hash SYS de A égale celui du [candidat signé historique](../phase10c-wdk/p10-candidate-801dc78-01/README.md) et de l'[inventaire du 2 novembre](driver-baseline-2026-11-02.md) ; le hash EXE de A égale celui de la [campagne IPC historique](../phase10-ipc-scm-01/README.md). Ces concordances attestent l'identité des fichiers observés, sans prouver tous les intrants de construction ni l'aptitude TX/RX. A utilise `KermariaVpnLabScaffold.sys` et son adaptateur reste `Disconnected` ; QUAL utilise DATA_TRIAL mais n'a pas de chemin de contrôle observé vers le relais sur son switch privé. Les deux services SCM étaient `Stopped` et les pilotes `Running` au relevé. Aucun événement System `Level=1` n'a été retourné dans les deux heures filtrées ; ce filtre ne démontre pas l'absence de tout incident.
