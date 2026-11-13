# Gate DATA_TRIAL après la recette QUIC inter-VM

Contrôle local en lecture seule le 2 novembre 2026, sur `lab/p10-realdata-trial-01`, HEAD de départ `6b996a6bce61c4f32e2a83a2a5e7e317deb92966`.

Commande : `& scripts/Test-DataTrialBuildEvidence.ps1`. Code de sortie **2**. Résultat JSON :

```json
{"SourceCommit":"770f933a92fe2d3ecf165a982a27297323c460d8","StandardCandidateWdk":"STALE_FOR_CURRENT_SOURCES","TrialBuild":"MISSING_FOR_CURRENT_SOURCES","LocalWdkEvidenceComplete":true,"LocalWdkEvidenceMatchesCurrentSource":false,"MatchingTrialManifests":0,"OldTrialManifests":2,"TrialInstallAuthorized":false,"ReadOnly":true}
```

`git diff --stat 24a9b7e HEAD -- windows/driver` liste 42 fichiers modifiés ou ajoutés, dont les contrats KVL1, le propriétaire de lien, TX/RX et les tests. Le build EWDK validé de `24a9b7e` ne couvre pas ces changements. La revue ciblée du TX tardif est dans [ndis-review-02.md](ndis-review-02.md). Le plan de qualification exige encore une attestation service/QUIC/pompes cohérente, la sérialisation de l'admission avec révocation/Pause/Halt et un build WDK de la source exacte stabilisée. Aucune compilation, signature, installation ou charge pilote n'a été faite dans ce contrôle.
