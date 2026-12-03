# Composants IPsec de travail — 2 décembre 2026

Source : commit `09a7eae31b703086fd2505141d228e79f5e55556`, branche `feature/site-to-site`. Les modifications en cours du banc sont distinctes de ces sources. Ces fichiers sont des **composants de développement non signés**, incomplets et non distribuables ; ils ne constituent ni un MSI ni une release candidate.

| Fichier conservé dans `Releases/Composants-IPsec/09a7eae3/` | SHA-256 | Signature |
|---|---|---|
| `kvp-ipsec.exe` | `A4CD5406916685A8936E9ABFBA81E6759088CF14EDD45E5634A8F0114FF2798F` | NotSigned |
| `Kermaria.ControlApi.dll` | `04A5A5FEAEBDD466B5417021E44A3E3852F2384A097099C6706675F82F85EF37` | NotSigned |

Construction locale Windows : Rust `1.99.1`, Cargo `1.99.1`, .NET SDK `10.0.403`. Commandes : `cargo build -p kvp-ipsec --release --locked --offline`, avec répertoire cible dédié, et `dotnet build server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj -c Release --artifacts-path .build-ipsec-release-dotnet -v quiet`. Les deux commandes ont terminé avec le code 0 ; les empreintes des copies ont été comparées à leurs sorties de compilation.

Vérifications séparées : 34 tests `cargo test -p kvp-ipsec --locked --offline` plus 3 tests du contrat certificat, fixtures C# avec 0 échec et compilation TypeScript/Vite. Ces tests ne démontrent ni chargement du composant dans le MSI signé, ni association IKE, ni trafic. L'interface n'a pas reçu de recette interactive sur ces changements. Le chemin historique potentiellement partagé conserve `--load-all --clear` ; le chemin empaqueté privé seul utilise la nouvelle réconciliation ciblée.

Le packaging MSI reste soumis à sa garde `main` et à l'intégration finale coordonnée. Aucune signature de ces deux composants n'est prétendue.
