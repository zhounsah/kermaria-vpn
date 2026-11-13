# Kermaria VPN ÔÇö build WDK RX access du commit 3dd120d (LAB_ONLY)

- Source Git : 3dd120dae9fd7b73aa6bda4ba23c17c6b7cd2eb1, branche lab/p10-realdata-trial-01.
- Archive SHA-256 : 0AEFC8B1A401D6DEF0E2C02CC5E60AC2DECF77355462C45ABB413180AA5C958A.
- VM : KVP-WDK-BUILD-LAB, VMID e44d8b9f-0649-47e4-be63-065f9a761631, vSwitch Private, EWDK 26100.6584.
- Lanceur : windows/driver/invoke-ewdk-memory-lab.ps1 ; RunId p10-rxaccess-3dd120d-01.
- Standard Debug x64 = 0, Release x64 = 0 ; candidat Debug x64 = 0, Release x64 = 0.
- Chaque journal MSBuild se termine par 0 avertissement et 0 erreur ; fichiers .binlog et codes retour archives.
- InfVerif /w /v = 0 et contient INF is VALID ; empreinte INF avant/apres identique.
- SYS candidat Release : 50176 octets, SHA-256 3EFA8BD00F99FC631649C9A3C0C4D936D2A719B429F2D4DCA54A021F051F88C3.
- Aucune signature, aucun CAT produit par ce build, aucune installation, aucun changement des VM de test ou de HOME.BZH.
- IMPORTANT : les options KvpLabRealDataTrial=true ne sont PAS utilisees. DATA_TRIAL reste non compile pour 3dd120d.

## Incident de collecte et verification
- Le lancement initial a depasse 60 secondes pendant la collecte ; les builds dans la VM ont termine avec codes 0.
- summary.json a ete lu depuis la VM, compare au commit Git puis copie sur RDC-07.
- Les journaux, codes, INF et binlogs manquants ont ete recuperes sans recompiler depuis la meme VM ; les empreintes SHA-256 ont ete verifiees apres copie.
- Ce dossier ne contient ni SYS/PDB a distribuer ni cle privee du certificat de test.
- La compilation ne prouve pas la securite NDIS Pause/Halt, un datapath Windows, HVCI ni Windows Server 2025.
