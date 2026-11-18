# Kermaria VPN — reprise opérationnelle des phases 11/12

Point de reprise : 2026-11-13 (Europe/Paris). État : PARTIAL / recette native NO-GO.

## Faits confirmés sur KERMARIA-SRV-01
- vSwitch KVP-SPEED8 = Private ; chaque VM LAB possède une seule NIC et elle est attachée à ce vSwitch.
- Quatre VM : KVP-MANAGED-CTRL-LAB, KVP-NATIVE-WIN-GW-20261110, KVP-SPEED8-CLIENT-20261110, KVP-SPEED8-SERVER-20261110.
- Checkpoint Hyper-V KVP-S11S12-PRE-20261113-2245 créé et relu pour chacune des quatre VM, avec un disque différentiel et parent existant.
- Les quatre VM sont démarrées et présentent un heartbeat Hyper-V OK. La VM Linux Speed8 n'a pas d'adresse IP remontée par Hyper-V ; son IP effective reste inconnue.
- Le volume F: est sain et dispose d'environ 4,02 Tio libres.
- Tâche hôte KVP-LAB-SignedCRL-Sync-20261111 : LastTaskResult=0 à 22:45:06 CET ; sync-last.json indique 'ok', avec deux réplicas LDAP concordants.
- CRL base : ThisUpdate 12/11/2026 10:03, NextUpdate 19/11/2026 22:23. CRL delta : ThisUpdate 13/11/2026 10:03, NextUpdate 14/11/2026 22:23.
- Accès direct au guest via admin bridge : non autorisé (target_or_shell_unavailable). Ne pas contourner.
- Git main a01b299e3309 : HEAD fourni par la passation, non vérifié localement dans cette reprise. Dépôt sous C:\Users\zhounsah\Documents\Dev\Kermaria VPN sur RDC-07.
- Les certificats LAB doivent expirer le 18/11/2026 vers 18:43 CET selon la passation du 12 novembre. L'échéance doit être revérifiée dans les VM.

## À exécuter sur RDC-07 avec Codex, via les accès déjà autorisés
1. Vérifier git status, git branch et git rev-parse HEAD ; lire docs/CLOTURE_PHASES_11_12_20261113.md et les preuves de build.
2. Pour l'accès invité, réutiliser uniquement le script déjà présent .codex/qualification/managed-adapters-chat-20261111/Invoke-KVP-LabGuest.ps1, avec ses secrets 