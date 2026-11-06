# Sprint 12.6 — surveillance du candidat SSTP après retour

6 novembre 2026. Base autoritaire vérifiée :
`81ac6bc3b2fb8790a817fd5009eaa19f35c79133`, branche pilote
`lab/p10-realdata-trial-01`, propre à la lecture initiale. Développement dans
le worktree distinct `BuildRuns/windows-sstp-rras-20261106`, branche
`codex/windows-sstp-rras-20261106`. Aucun changement intégré au pilote.

## Écart fermé dans le cœur interne

Avant cet incrément, le retour `QualifiedCandidate` conservait un handle et
un bail sans surveillance après la vérification initiale. Une révocation,
une erreur callback ou une perte de preuve ultérieure ne déclenchait rien
tant qu'un appelant ne demandait pas explicitement l'arrêt.

`SstpSupervision.cs` démarre maintenant un moniteur avec le même sérialiseur
que connexion et arrêt. Il vérifie l'actualité du bail, la propriété exclusive,
les erreurs callback, le statut RAS, la projection PPP/EAP initialement retenue,
le même handle/session/politique/interface et les preuves routes/IPv6/DNS.
Statut, projection, callback et autorité sont recontrôlés après les preuves.
Une projection modifiée n'est jamais réadoptée comme nouvelle connexion.

Une révocation/dérive ou une exception déclenche le teardown du seul handle
exclusivement possédé. La perte de propriété interdit ce hangup et conserve
la quarantaine. Un arrêt réussi exige encore l'invalidation du handle et la
restauration attestée ; une incertitude reste persistante. L'annulation du
jeton d'origine reste active après retour du candidat. `Completion` porte
le résultat terminal interne, jamais une autorisation ou un état produit.

L'intervalle vaut 1 seconde par défaut, borné de 10 ms à 1 seconde. Un échec
du temporisateur provoque l'arrêt. Les appels synchrones des fournisseurs et
de Win32 restent non bornés : cet intervalle n'est pas un SLO de révocation.
Le moniteur ne survit pas à un crash et n'est pas une preuve OS atomique.

## Confiance et activation

```mermaid
flowchart LR
    A[Autorité injectée : bail courant et exclusivité] --> S[Cœur SSTP sérialisé]
    N[Adaptateur RAS injecté] --> S
    E[Preuves session et routes injectées] --> S
    S --> M[Relecture périodique du candidat]
    M --> T[Teardown exclusivement possédé ou Quarantine]
    P[Entrée publique] --> D[ActivationDisabled / Unknown]
```

Dans les tests, A, N et E sont des **doubles**. Aucun producteur d'autorité
signée SSTP, identité EAP, révocation externe, exclusivité native interprocessus
ou fournisseur OS de preuves composé n'est livré. Le moniteur exerce le
contrat du bail, il ne vérifie pas lui-même une signature. Les préconditions
manquantes restent celles de [LIFECYCLE.md](LIFECYCLE.md).

`NativeDialCapability` reste impossible à produire par les voies livrées,
`NativeCapability` reste `null`, et `WindowsSstpLifecycle.ConnectAsync` rend
toujours `ActivationDisabled`, `LaunchEnabled=false`, `Connection=Unknown`.
Les appels de `NativeRasDialAdapter` restent fondés sur Rasapi32/CsWin32 ;
aucune autre implémentation SSTP ou primitive cryptographique n'est ajoutée.

## Vérifications réellement exécutées

Windows x64, .NET SDK `10.0.403`, Release, avertissements traités comme erreurs.
Les chemins ci-dessous sont relatifs au worktree décrit.

| Commande | Résultat | Nature |
| --- | --- | --- |
| `dotnet run --project windows/client/Kermaria.Sstp/Tests/Kermaria.Sstp.SupervisionTests.csproj -c Release` | Code 0, **30 scénarios** | Autorité, RAS et preuves doubles ; véritable ordonnancement .NET local |
| `dotnet build windows/client/Kermaria.Sstp.Tests/Kermaria.Sstp.Tests.csproj -c Release --no-restore` | Code 0, zéro avertissement/erreur | Compilation x64 du module et du banc historique |
| Même projet, `dotnet run -c Release --no-build -- --fixtures` | Code 0, **17 tests** | Structures et ACL fabriquées, refus avant I/O |
| Même projet, `--route-fixtures` | Code 0, **18 tests** | Tables de routes et API doubles |
| Même projet, `--dial-fixtures` | Code 0, **41 tests** | Cycle RAS et autorité doubles, refus de capacité native |

Les 30 nouveaux scénarios couvrent révocation après candidat sans ordre
d'arrêt, callback terminal, annulation tardive, perte de propriété avant et
pendant observation, statut dégradé/interactif, changement d'adresse/type
EAP/multilink, dérive session/politique/interface/routes/IPv6/DNS, révocation
pendant preuve, exception, preuve trop lente, temporisateur défaillant,
incertitude de restauration persistante, maintien sur preuves stables et
course avec un arrêt explicite. Le nombre de hangup reste au plus un.

Deux compilations initiales du nouveau banc ont échoué avant tests : emploi
incorrect du constructeur de `RouteSnapshotRequest`, puis annotation nullable.
Après correction, une première exécution a révélé le motif `None` au lieu de
`Cancelled` pour l'annulation tardive. Le motif est maintenant conservé par
un marqueur distinct. La suite corrigée passe ; ces échecs ne sont pas des PASS.

Les modes historiques `--native`, `--route-native` et `--dial-native` n'ont
pas été lancés ici. **Zéro RasDial/RasHangUp natif, profil SSTP, certificat,
session ou trafic exercé.** Compilation et doubles ne qualifient pas un tunnel.

## Conditions de recette native non acquises

La mission exige identité, isolation, BitLocker, checkpoint et rollback
vérifiés avant utilisation d'une VM DEV. Le rapport pilote contient des accès
distants historiques réussis, mais aussi un état BitLocker serveur inconnu
et des limites de restaurabilité. Il ne remplace pas ce préflight actuel.
Aucune VM n'a été interrogée ou modifiée ; aucun refus n'a été réessayé ou
contourné. HOME.BZH, hyperviseur global et phase 10E restent hors périmètre.

**Décision : écart de surveillance interne fermé sur doubles, compilé Windows
x64 ; SSTP natif et produit NO-GO.** La corrélation RRAS du chantier est décrite
dans [CORRELATION.md](../../server/Kermaria.Rras/CORRELATION.md).
