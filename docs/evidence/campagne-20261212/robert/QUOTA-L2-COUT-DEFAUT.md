# Quota L2 client↔client · coût du chemin ordinaire

Le réglage directionnel est une orientation de l’orchestrateur dans le mandat de performance du propriétaire. Cette mesure vérifie le coût du chemin ordinaire sans activer d’opt-in. Elle compare la bibliothèque du switch à `3ec1969e` au switch candidat de Russell à `0ab5ae3f`. Le profil passe par `forward` dans le témoin et par `forward_peer` dans le candidat. Cette dernière entrée reçoit la génération et le contrôle de deux admissions de fixture. Les ports, adresses réservées et ACL sont les mêmes. Deux ports structurés en accès, trames de 1 514 octets, unicast connu, aucune file de transport. Les deux bibliothèques et le harnais sont construits avec Rust 1.99.1 Windows GNU et `-O`.

Chaque segment de mesure vérifie 200 000 remises sur le port attendu, par fenêtres d’horloge logique de 800 trames. Les quatre groupes alternent l’ordre des processus. Sept passages mesurés par version et groupe après un échauffement. Les 56 passages vérifient 11,2 millions de remises. [Mesures individuelles](default-peer-cost.csv)

| Groupe | Port ordinaire avant, médiane (ns/trame) | Candidat sans opt-in, médiane (ns/trame) | Écart |
| --- | ---: | ---: | ---: |
| 1 | 171,203 | 167,299 | −2,28 % |
| 2 | 148,154 | 147,327 | −0,56 % |
| 3 | 198,124 | 199,286 | +0,59 % |
| 4 | 222,292 | 213,425 | −3,99 % |

Les groupes appariés restent proches devant la variation du poste partagé. Ces chiffres ne justifient pas de conclure à un gain ou de déduire une capacité réseau. Le compilateur du témoin indépendant a également exécuté 25 tests du switch candidat. Les nouveaux tests exercent notamment le refus hors ACL ou VLAN, l’invariance des quotas du pont, le retrait du quota à la suppression de l’ACL, la fenêtre qui part de la première trame et la réadmission avec génération d’apprentissage distincte. La vérification avec politique signée et trafic local relève du lot candidat dans son propre checkout.

## Commandes de rejeu

Extraire les sources du switch dans deux dossiers privés `$before` et `$after` depuis la racine du worktree. Par exemple, `git archive --format=zip --output=$privateZip 3ec1969e crates/kvp-switch/src` puis `Expand-Archive`, à répéter pour `0ab5ae3f` dans l’autre dossier.

```powershell
foreach ($build in @($before,$after)) {
    $lib = Join-Path $build 'libkvp_switch.rlib'
    rustc --edition=2021 --crate-name kvp_switch --crate-type rlib -D warnings -O `
      (Join-Path $build 'crates/kvp-switch/src/lib.rs') -o $lib
    if ($LASTEXITCODE) { throw 'Switch build failed' }
    $profile = Join-Path $build 'profile_peer_default.exe'
    $mode = if ($build -eq $after) { @('--cfg','peer_quota') } else { @() }
    rustc --edition=2021 -D warnings -O @mode --extern "kvp_switch=$lib" `
      lab/protocol-performance/profile_peer_default.rs -o $profile
    if ($LASTEXITCODE) { throw 'Profile build failed' }
}
```

Lancer les exécutables en alternant avant/après et relever les données par groupe. Exécuter également `rustc --edition=2021 --test -D warnings -O <lib.rs candidat> -o <tests.exe>` puis `<tests.exe> --test-threads=1`.
