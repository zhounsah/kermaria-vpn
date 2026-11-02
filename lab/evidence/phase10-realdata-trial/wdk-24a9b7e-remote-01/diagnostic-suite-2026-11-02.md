# Phase 10 — diagnostic du premier build distant DATA_TRIAL (2 novembre 2026)

## Provenance

Branche : `lab/p10-realdata-trial-01`. Source pilote ciblée : `24a9b7edc05a940e98ee391de49fc18e88385564`. Première campagne : `lab/evidence/phase10-realdata-trial/wdk-24a9b7e-remote-01/`.

Le premier batch `trial-authorized-remote.cmd` est conservé **intact** avec ses journaux. Debug : code `-1`, logs Debug et binlog de taille 0, SYS/PDB absents. La condition `if errorlevel 1` n'a pas arrêté Release. Release : journal « génération réussie », SYS/PDB existants mais absence de `trial-Release.exitcode`. **Aucun build complet validé ; aucun pilote signé ni installé.**

## Observation complémentaire en lecture seule

Par PowerShell Direct via RDC-07 et SRV-01, dans la VM `KVP-WDK-BUILD-LAB` (UUID `e44d8b9f-0649-47e4-be63-065f9a761631`) :

- Aucun processus `MSBuild.exe`, `CL.exe` ou `cmd.exe` correspondant à une construction n'était actif lors du contrôle.
- Les six fichiers connus (`trial-Debug.log`, `trial-Debug.binlog`, `trial-Debug.exitcode`, `trial-Release.log`, `trial-Release.binlog`, `trial-authorized-remote.cmd`) ont pu être ouverts temporairement en **lecture exclusive**, puis refermés.
- Horodatage UTC des sorties de la tentative : Debug.log 2026-11-02 09:28:56, Debug.binlog 09:28:57, Debug.exitcode 09:28:58 ; Release.log et Release.binlog 09:29:09.
- **Conclusion : aucune occupation persistante de ces fichiers au moment du diagnostic.** Le fichier verrouillé lors du premier essai et la cause transitoire restent **inconnus**. Une absence de verrou après coup n'innocente pas les protections, les redirections ou un processus antérieur ; elle ne permet aucune attribution.

## Corrections locales réalisées sans compilation WDK

- `scripts/WDK-DataTrial-Run-LAB.cmd` : lanceur neuf, réservé à la VM WDK ; refuse un répertoire existant ou hors `C:\LAB_ONLY`, initialisation EWDK, exécution **séquentielle** Debug puis Release, code d'étape capturé immédiatement, comparaison stricte `if not "%RC%"=="0"`. Journal et binlog obligatoirement non vides, ainsi que SYS/PDB de chaque configuration. Limitation aux options `SignMode=Off`, sans `pnputil`, `devcon` ni `signtool`.
- `scripts/Prepare-DataTrialRun-LAB.ps1` : création **uniquement dans un nouveau répertoire** à partir de l'archive ZIP épinglée, SHA-256 attendu `3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B`, vérification prévue de 297 fichiers extraits par SHA-256, refus si le dossier existe.
- `scripts/Test-DataTrialRunner-Regression.ps1` : simulation locale des sorties Debug `-1`, `1` et `0`. Résultat : pour `-1` et `1`, code batch `21` et aucun marqueur Release ; pour `0`, code `0` et marqueur Release présent. **Trois scénarios réussis, sans WDK ni VM modifiée.**
- Le batch réel sans arguments sort avec code `60`, ou `61` si le chemin fourni n'est pas sous `C:\LAB_ONLY`.
- Les deux scripts PowerShell passent l'analyse syntaxique. Contrôle de format `git diff --check` réussi.

## Limites, prochain jalon

- Aucune compilation Debug/Release WDK ne fut relancée pendant ce diagnostic. Le build `DATA_TRIAL` courant est toujours **NON QUALIFIÉ**.
- Le runner peut réduire les conflits de processus par `/m:1 /nr:false`, mais ne prétend pas avoir déterminé le fichier verrouillé.
- Ne pas réutiliser l'ancien dossier ni les SYS/PDB Release du premier essai.
- Après transfert **autorisé** des scripts à la VM WDK, préparer une extraction neuve et lancer le batch seulement si aucun contrôle de sécurité ne l'interdit, avec journalisation complète des codes. En cas de nouveau conflit, interrompre et obtenir une trace système approuvée contenant le chemin réellement verrouillé.
- Référence de travail : `docs/PHASE10-DATA-TRIAL-BUILD-OPERATEUR.md`. Aucun pilote installé, aucune VM cliente ou production HOME.BZH modifiée.
