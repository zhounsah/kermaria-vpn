# Serveur Windows natif à deux écoutes — LAB_ONLY

Le 1er novembre 2026, `kvp-server-lab.exe` a été compilé en Release sur le poste Windows depuis l'archive Git figée `7666a49899aab1257087de6c6b165a85c1d707c4`, SHA-256 `E462A27D41CDE145BB3F031AA143BE3482C09B743ECD861A788A3D46B33B8C86`. L'extraction et le répertoire Cargo sont isolés sous `%TEMP%\kvp-native-dual-7666a49`. Avec Rust/Cargo `1.88.0`, cible hôte `x86_64-pc-windows-gnu`, clang llvm-mingw `23.1.4`, cache Cargo et `RUSTFLAGS=-C link-self-contained=yes -D warnings`, `cargo +1.88.0 build -p kvp-server --bin kvp-server-lab --release --offline --locked` a rendu **0** sans avertissement. Le [journal](build.log) et le [résumé](summary.json) sont archivés ici.

Le binaire testé, `C:\Users\zhounsah\AppData\Local\Temp\kvp-native-dual-7666a49\target\release\kvp-server-lab.exe`, mesure 8 501 760 octets et porte le SHA-256 `51543B1C73AEBF4342AF5755C1875D8B65E0DCC608139F3D3C1860FF6DF39E9B`. Le banc provient d'une archive distincte du commit `d40255acc0c9f61a2622459bf0893f7da6f7c546`, SHA-256 `D3BD377D70A05EEDB9C99AF3A4574CC8D5578BBDF24EBFC60E42D26B9531763B`. Il génère certificats, politique et journal temporaires de laboratoire et exécute le serveur avec `127.0.0.1:0` et `127.0.0.2:0` ; son option d'observation maintient les sessions ouvertes dix secondes. Aucun écouteur `198.18.0.0/15` ou interface de production n'est configuré.

Le banc .NET/Python s'est terminé avec code **0**. La [sortie](stdout.txt) rapporte deux sessions KVP3, trames synthétiques bidirectionnelles, refus de l'usurpation MAC, isolation sans ACL, refus d'un journal absent, d'une seconde écoute occupée et de deux ports sur la même IP. Ces essais sont locaux et ne valident ni pilote, ni trames d'une pile Windows, ni tunnel entre VM.

Pendant chacun des deux scénarios positifs, le PID annoncé a été vérifié comme appartenant au binaire exact ci-dessus, puis `Get-NetUDPEndpoint -OwningProcess <PID>` a relevé les sockets :

| PID | Sockets UDP observées à cet instant |
|---:|---|
| 28828 | `127.0.0.1:57969`, `127.0.0.2:57970` |
| 65748 | `127.0.0.1:58564`, `127.0.0.2:58565` |

Les [observations brutes](observations.json) contiennent pour chaque PID exactement ces deux sockets et aucune adresse wildcard. Ce sont des instantanés pendant les sessions, pas une surveillance continue de toute la vie du processus. Après le banc, les deux PID avaient disparu et aucune socket ne leur était associée. Le seul enfant observé à chaque instant était `conhost.exe` ; cela ne démontre pas l'absence d'un processus WSL transitoire. Aucun serveur n'a été déployé et aucune VM ou interface réseau de production modifiée.
