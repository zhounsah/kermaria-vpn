# Build Release du serveur Windows natif — LAB_ONLY

Sources figées `d59de24ea95cd7ae154968a7ea2175a7f601d723`. Compilation locale Windows GNU avec Rust 1.88.0, llvm-mingw, Cargo `--release --offline --locked` et `RUSTFLAGS=-D warnings -C link-self-contained=yes` dans une cible isolée sous `%TEMP%`. Le code de sortie est 0 ; [le journal complet](cargo-release.log), SHA-256 `1690825EDAA265E557DB623600616D23FB67085275A3D43CF99DCFA78F67648E`, ne contient ni avertissement ni erreur.

Le binaire `kvp-server-lab.exe` Release, conservé hors dépôt sous `%TEMP%\kvp-native-server-warning-deny-target\release`, porte le SHA-256 `2B30CB55A8279E961B5CA7C0BA3BA7BEFAFCA2916A8115A28FFCD0A80413E7A6`. Cette compilation ne démontre pas son fonctionnement sur Windows Server 2025. L'[essai réseau natif](../../../interop/tests/PREUVE-DUAL-NATIVE-V3.md) exécutait un binaire Debug antérieur à ce seul ajustement d'imports, sans pilote NDIS ni deux VM.
