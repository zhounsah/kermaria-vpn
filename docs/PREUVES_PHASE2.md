# Preuves de validation locale — phase 2

**Date : 31 octobre 2026. Environnement : poste Windows x64, dépôt local, essais `LAB_ONLY` sur boucle locale ou en mémoire.** Aucun test n'utilise HOME.BZH ou un VLAN réel. Les résultats ci-dessous ont été relevés après intégration des quatre chantiers.

## Chaînes utilisées

- Rust `1.88.0` et `1.99.1`, cible `x86_64-pc-windows-gnu` ; llvm-mingw `20261020` UCRT avec clang `23.1.4`. Variables temporaires de test : `CC=clang`, `CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=clang`, `RUSTFLAGS=-C link-self-contained=yes` ; voir [BUILD_WINDOWS.md](BUILD_WINDOWS.md).
- .NET SDK `10.0.403` pour API ASP.NET Core 10.
- Node `24.19.0` et dépendances verrouillées par `server/web/package-lock.json`.
- WDK/MSVC : aucun outil utilisable trouvé dans le PATH et les emplacements standards inspectés. Le code NDIS reste non compilé.

## Commandes et observations

| Commande | Observation |
|---|---|
| `cargo +1.88.0 test --workspace --locked` | Code de sortie 0 ; **38 tests Rust réussis**, dont 2 tests du service, 9 du routeur, 12 du switch/intégration et 9 du transport, plus 6 des contrats/cœur. Aucun échec. |
| `cargo +1.88.0 build --workspace --locked` | Code de sortie 0. |
| `./scripts/test.ps1` avec Rust stable `1.99.1` | Code de sortie 0 ; `fmt --check`, Clippy toutes cibles `-D warnings`, 38 tests. |
| `cargo build --workspace --locked` avec Rust `1.99.1` | Code de sortie 0. |
| `dotnet build server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj --configuration Release` | Code de sortie 0 ; 0 avertissement, 0 erreur. |
| `dotnet run --project server/control-api/Kermaria.ControlApi.IntegrationTests --configuration Release --no-launch-profile` | Code de sortie 0 ; deux démarrages loopback avec contrôle HTTP 401/403, organisation imposée, UUID/motif, idempotence après redémarrage et refus du journal corrompu. |
| `cd server/web; npm ci; npm test; npm run build` | Codes de sortie 0 ; **3 tests Node réussis**, TypeScript sans erreur, bundle Vite produit. |
| `./windows/driver/tests/test_queue.ps1 -Compiler clang` | Code de sortie 0 ; message `LAB_ONLY: tests de la file mémoire réussis`. Le détail des cas est dans [RESULTATS.md](../windows/driver/tests/RESULTATS.md). |
| Lecture YAML de `contracts/openapi/lab-v1.yaml` avec PyYAML | OpenAPI `3.1.0` parsé ; sept opérations déclarées. Pas de validation contractuelle complète contre l'API. |

Le test `crates/kvp-server/tests/service_process.rs` démarre un serveur et deux clients distincts sur loopback. Il vérifie une politique Ed25519, l'admission, l'échange de trames ARP **fabriquées par le test**, le refus d'une MAC étrangère et d'une organisation non autorisée, le quota de sessions, la survie à six secondes d'inactivité, la purge FDB et la reconnexion. Le test `crates/kvp-router/tests/routing.rs` passe des paquets IPv4 fabriqués entre hubs **en mémoire**. Aucun de ces résultats ne constitue un ping entre machines virtuelles.

## Vérification de la console

Le frontend Vite a été ouvert sur `http://127.0.0.1:5173/` avec le navigateur de laboratoire. La vue sans authentification affiche `LAB uniquement`, `Données simulées`, `Moteur indisponible`, des compteurs non mesurés et désactive la création de hub. Le chantier administration a contrôlé avec une API de test locale la connexion, la création d'un hub simulé, l'audit, le changement de langue et le petit écran. Les services de QA ont été arrêtés ensuite. Le [concept graphique](../server/web/design/admin-lab-concept.png) est une référence de design, **pas une capture d'état réel**. Aucune capture du navigateur n'a été conservée comme artefact.

## Portée des preuves

La CI distante n'a pas de résultat, car aucun remote Git n'est configuré. Le workflow couvre désormais Rust 1.88/stable sur Windows/Linux et API/Web sous Linux ; ces autres environnements ne sont pas validés par les commandes locales ci-dessus. Le miniport WDK, ses signatures, deux adaptateurs Windows, les VM et l'ARP/ping système sont **NON EXÉCUTÉS**. Les résultats locaux du code utilisateur ne démontrent ni la sûreté du noyau, ni la compatibilité Windows Server 2025.
