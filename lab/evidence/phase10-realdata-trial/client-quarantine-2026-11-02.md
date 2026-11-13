# Phase 10 — quarantaine client LAB_ONLY

Base intégrée `205258b1aec08830fbe9875f89abde624a24cf0e`, branche distincte `lab/p10-client-quarantine`. `RequireCapability` reste inconditionnellement fermé. Une barrière SCM de réconciliation noyau supplémentaire reste également fermée : les réponses existantes ne démontrent pas le drainage de l'ancien propriétaire après redémarrage.

La garde de propriété conserve une quarantaine en mémoire après KVA1 dont la réponse n'est pas confirmée, après erreur de KVX1 final, ou après échec de drainage/nettoyage suivant une tentative d'activation. La fermeture de la poignée n'est pas présentée comme un ACK. L'accès demeure refusé après la fin des tâches, avant toute nouvelle ouverture du périphérique. La quarantaine en mémoire ne survit pas au processus ; après redémarrage, seule la garde de réconciliation SCM fermée empêche la reprise. Le contrat noyau nécessaire pour prouver l'état vide et la génération courante reste à concevoir avec A.

## Vérifications locales

- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release` : code 0, suite complète et scénarios de quarantaine passés. Les tests utilisent `RunCoreAsync`, `SessionControlLab`, ses codecs et des doubles à la frontière `IDriverControlIoLab` ; ils ne chargent aucun pilote.
- KVA1 simulé avec effet puis réponse perdue et KVX1 final simulé sans ACK : tâches terminées, poignée fermée, état noyau du double toujours potentiellement actif, réouverture refusée avant `openControl`. Test additionnel : perte QUIC, KVL1 bloqué, drainage différé puis échec du second KVX1 ; quarantaine conservée après fin effective des tâches. Le contrôle positif effectue deux sessions successives après KVX1 confirmé.
- Redémarrage représenté par une nouvelle garde : générations PnP identique et différente, barrière noyau indisponible, refus avant bind et KVA1. Une nouvelle garde de test n'est pas un redémarrage du SCM ou de Windows.
- `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj -c Release -warnaserror` : code 0, zéro avertissement et erreur ; DLL locale SHA-256 `23243EFCC236D3BEB6F1AEC265E1464C15BAC4CF5A8AB2D880A90108D257E00D`. Compilation et autotest du client synthétique `lab/interop/phase10-client` : code 0.

Pas d'installation, chargement, exécution SCM, trafic NDIS ou mutation de VM. La sûreté de CLEANUP, l'atomicité de l'absence d'effets et une preuve de redémarrage liée au cycle du pilote restent à qualifier. Le dossier non suivi `lab/interop/phase10-recette` d'un autre worktree n'a pas été modifié.
