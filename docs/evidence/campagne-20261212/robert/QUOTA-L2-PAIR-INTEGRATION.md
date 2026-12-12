# Quota directionnel par paire L2 · vérification d’intégration locale

Le propriétaire a demandé d’identifier et de corriger les limitations de performance. L’étude de ce quota est l’orientation technique de l’orchestrateur. Le candidat conserve les droits de transit du fabric et se trouve dans `codex/vpn1212-robert-l2-peer-quota`. Résolution locale `eca85e33`, avec `e4c2c209` et la remise Russell `75191c31` comme parents. L’intégration de main relève de Maxwell.

Le conflit unique dans `PlanLocalBindings` a été résolu en conservant à la fois `RetainPasswordNetworks(router, bindings)` et l’élagage des annotations des ports qui perdent le L2. Au moment du contrôle, l’arbre de fusion avec main à `cc4286d3` est sans conflit. Les modifications L3 seules et les retraits L2 continuent à distinguer la partie réellement modifiée du document signé. La nouvelle annotation reste dans le document normalisé par le contrôle L3.

## Résultat testé

- Politique Rust Release sur l’intégration locale. 25 tests réussis, dont signature, refus de références sans autorisation, bornes, retrait d’ACL sans réapparition et retrait du port avec témoins préservés.
- Moteur Rust Release sur l’intégration locale. Cinq tests ciblés passent. Le dispatch signé compare 1 000 et 1 200 trames, avec premier refus au paquet suivant et réglages par direction. Les quotas historiques de pont et d’unicast sont exercés séparément. La génération retirée et les trames en attente sont couvertes par les fixtures existantes du lot.
- Deux relectures du moteur passent. `signed_local_withdrawal_preserves_live_witness_traffic_and_refuses_readmission` exerce le trafic témoin par sockets locales. `private_route_and_dns_changes_preserve_l2_generations_and_pending_delivery` vérifie la continuité L2 lorsque seuls des droits réseau L3 changent.
- .NET SDK 10.0.405. Build Release intégré de `CommercialAuth.Tests`, zéro avertissement et zéro erreur. `--peer-quota-only` passe les refus, la conservation de la politique, les retraits avec témoins et la comparaison de la révision et de l’empreinte sur fixture.
- Le switch candidat reprend le profil indépendant de 25 tests et le coût sans opt-in. La restitution Russell conserve 3 contrôles d’isolation du fabric et 6 contrôles FDB supplémentaires. [Coût du chemin ordinaire](QUOTA-L2-COUT-DEFAUT.md) · [Preuve switch](quota-peer-switch-local.md)

L’API actuelle de revue et confirmation accepte une annotation sur un chemin L2 déjà autorisé. Le signataire et la validation portent sur tout le document. L’état d’application exige l’empreinte et la révision du moteur correspondantes. Les tests rapportent un état de fixture. Le parcours sur un service installé et le débit natif restent à mesurer par Maxwell. Une version actuelle issue de `e4c2c209` précède ce lot. Installer moteur et API compatibles avant de publier une politique contenant le champ. [Contrat et preuve administrateur](quota-peer-admin-json.md) · [Quota signé et dispatch](quota-peer-rust-signe.md)

## Commandes ciblées

```powershell
cargo test --locked --offline --release -j 1 -p kvp-policy --lib --target-dir $cargo
cargo test --locked --offline --release -j 1 -p kvp-server --lib --target-dir $cargo quota -- --test-threads=1
dotnet build server/control-api/CommercialAuth.Tests/CommercialAuth.Tests.csproj -c Release --artifacts-path $net -m:1 --nologo
dotnet (Join-Path $net 'bin/CommercialAuth.Tests/release/CommercialAuth.Tests.dll') --peer-quota-only
```

Les deux relectures sont lancées à partir de l’exécutable de test du moteur de cette compilation, par nom exact et `--test-threads=1`. Le contrôle automatique a refusé la suppression du répertoire temporaire délégué `.codex/builds/robert-l2-peer` avec le motif `blocked by policy`. Ce répertoire de l’exécutant reste disponible.
