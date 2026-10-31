# Validation intégrée de la phase 7 — LAB_ONLY

Exécutée le 31 octobre 2026 sur les sources du commit moteur `1b639ae` (après séparation des commits administration/transport et correction Clippy). Les commandes ci-dessous n'ont ciblé que Windows local et WSL isolé. Aucun pilote, route, DNS, bridge physique ou équipement HOME.BZH n'a été modifié.

Les versions et empreintes des binaires exécutés figurent dans [environment.txt](environment.txt).

| Contrôle | Résultat et preuve |
|---|---|
| `cargo fmt --all -- --check` sous WSL | Réussi ; [sortie finale](rust-fmt-final.txt). |
| `cargo clippy --workspace --all-targets --offline --locked -- -D warnings` sous WSL Rust 1.93.1 | Réussi avec `CARGO_HOME=/mnt/c/Users/zhounsah/.cargo` et `CARGO_TARGET_DIR=/root/kvp-native-target` ; [sortie finale](rust-clippy-final.txt). Les [premiers diagnostics](rust-clippy-cached.txt) ont conduit à la correction des deux gardes de génération. Le [premier essai](rust-clippy.txt) n'avait pas accès au cache Cargo hors ligne. |
| `cargo test --workspace --offline --locked` avec le même cache et la même cible | **69 tests réussis, 2 bancs ignorés, 0 échec** ; [sortie complète](rust-tests.txt). Les tests incluent moteur, routeur, politique, déconnexion QUIC ciblée et transport expérimental. |
| Client WPF .NET 10 Release | [Compilation](client-build.txt) et [tests](client-tests.txt) réussis. La [capture de l'accueil](../../../windows/client/preuves/phase7-accueil-refonte.jpg) et la vérification FR/EN concernent une interface sans agent VPN opérationnel. |
| API d'administration .NET 10 Release | [Compilation](admin-api-build.txt) et [tests HTTP](admin-api-tests.txt) réussis. La [campagne Web HTTP → API → moteur](../phase7-admin-disconnect/README.md) est distincte et couvre la déconnexion réelle. |
| Web | [7 tests](web-tests.txt) et [build TypeScript/Vite](web-build.txt) réussis. Aucun clic navigateur sur la déconnexion n'est revendiqué. |
| L2 OS sous WSL | `kvp-server-lab` et `kvp-tap-linux` recompilés en ELF `static-pie` ([serveur](l2-server-build.txt), [TAP](l2-tap-build.txt)). La [campagne à trois namespaces](l2-netns/summary.json) a obtenu ARP, **2/2 pings A→B et B→A**, QUIC sur les deux liaisons, refus inter-organisation et nettoyage complet. [PCAP et journaux](l2-netns/). Le serveur utilise toujours QUIC Streams. |

La campagne L2 utilise le script `lab/linux/executer-labo-isole.py` avec une politique et des certificats éphémères générés sous `/tmp`, puis supprimés après copie des seules preuves. Les binaires utilisés ont les SHA-256 suivants : serveur `2dc4b6f88ae5bcb9928b4f895f287378df844cb351d9bb9a1b4026ed2fbd1d0e` ; TAP `a7d84e5bfbd91fdeda9853caae594efe92e4fced123b0d1cdac123adba593fe8`. Le résumé conserve le chemin temporaire de collecte pour traçabilité ; ce répertoire n'existe plus. Aucun résultat à deux VM ou Windows n'en découle.

Le script C [test_models.sh](../../../windows/driver/tests/test_models.sh) a échoué lors de cette reprise sur la copie de travail Windows à cause des fins de ligne CRLF (`set: Illegal option -`) ; [sortie](ndis-models.txt). Une tentative de créer et d'exécuter une copie temporaire LF a été **refusée par la revue automatique** avant création ou exécution ; aucun résultat supplémentaire n'est donc revendiqué ici. Les tests ciblés C avec GCC, ASan/UBSan et l'analyse `-fanalyzer` exécutés par le chantier Windows sont consignés dans [le guide EWDK](../../../windows/driver/EWDK-VM-LAB.md). Ils utilisent des stubs et ne compilent pas un pilote WDK.

La campagne à deux VM de phase 6 n'a pas été répétée : l'ISO Alpine vérifiée était absente. Le routage L3 est couvert ici par les tests Rust multiprocessus, sans nouveau ping OS routé. La chaîne EWDK, Windows Server 2025, le pilote installé, DATAGRAM dans le serveur et la HA restent non validés.
