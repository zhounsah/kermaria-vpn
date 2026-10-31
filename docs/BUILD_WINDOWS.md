# Compilation et validation sous Windows

## Socle Rust

Installer une chaîne Rust stable officielle avec `cargo`, `rustfmt` et `clippy`, ainsi que les outils de compilation Microsoft C++ nécessaires à la cible MSVC. La présence et la version exactes des outils sur chaque machine restent à vérifier. Depuis la racine du dépôt :

```powershell
rustc --version
cargo --version
.\scripts\test.ps1
cargo build --workspace --locked
```

Le fichier `Cargo.lock` doit être conservé avec le code : `--locked` refuse de le modifier. Ne pas lancer ce script sur un serveur de production pour les premiers essais. Les tests réseau du laboratoire doivent utiliser exclusivement la boucle locale ou un réseau explicitement isolé.

Sur Linux/macOS avec les mêmes composants Rust : `sh scripts/test.sh`. La CI définit des jobs Windows et Linux ; leur succès ne peut être déclaré qu’après exécution effective.

### Chaîne utilisée pour la vérification locale du 31 octobre 2026

Les essais de ce dépôt ont utilisé Rust `1.88.0` et `1.99.1` cible `x86_64-pc-windows-gnu` et [llvm-mingw `20261020` UCRT x86_64](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261020), dont l'archive officielle a été comparée au SHA-256 déclaré par la release (`fd5462b7f5d93b2ff981fcd3f9c7e427e47f3203c64ea91c27bcc444eebd74cd`). Après installation de Rust et extraction de llvm-mingw dans un emplacement choisi par l'opérateur :

```powershell
$llvmBin = 'C:\chemin\vers\llvm-mingw-20261020-ucrt-x86_64\bin'
$env:Path = "$llvmBin;$env:USERPROFILE\.cargo\bin;$env:Path"
$env:CC = 'clang'
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = 'clang'
$env:RUSTFLAGS = '-C link-self-contained=yes'
./scripts/test.ps1
cargo build --workspace --locked
cargo +1.88.0 test --workspace --locked
cargo +1.88.0 build --workspace --locked
```

`rust-version = 1.88` a été vérifié localement sur cette cible GNU/Windows avec les **45 tests du workspace et la compilation** après la phase 3. Les mêmes 45 tests et le build ont également réussi sous Linux natif avec Rust 1.93.1. Une CI Windows/MSVC et Linux est configurée, mais son résultat distant n'est pas vérifié ici. La chaîne GNU de laboratoire ne prouve aucune compatibilité avec Windows Server 2025 ni avec un pilote WDK.

## Évolutions Windows

Le client WinUI 3, le service Windows et le pilote constituent des projets distincts à réaliser. Le client nécessitera une version compatible de Visual Studio, du Windows App SDK et du SDK Windows ; leur sélection et les versions de cible doivent être vérifiées avant création du projet. Le pilote nécessitera WDK, SDK Windows et Visual Studio compatibles, une VM dédiée et les tests de compatibilité HVCI. Vérifier la matrice de compatibilité courante de Microsoft avant installation : [installation WDK](https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk).

Aucun pilote ne sera construit par les commandes Rust ci-dessus. Une éventuelle signature de test est réservée à une VM dédiée ; le déploiement normal requiert une signature Microsoft et les validations appropriées. Ne pas modifier Secure Boot, HVCI, la signature des pilotes ni la configuration d’un poste ou serveur réel pour contourner un obstacle. Aucun pilote ou adaptateur Windows n’est installé par ce dépôt.
