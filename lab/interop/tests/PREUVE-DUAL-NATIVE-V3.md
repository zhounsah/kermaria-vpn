# Deux clients QUIC V3 et serveur Windows natif — LAB_ONLY

Le 1er novembre 2026, `./lab/interop/tests/run-dual-native-v3.ps1` a compilé `kvp-server-lab` pour Windows GNU avec Rust 1.88.0, puis exécuté le serveur et deux sessions clientes .NET dans un même Windows. Les deux clients et le serveur utilisent directement UDP sur `127.0.0.1`, sans relais WSL. Les clients demandent deux ports UDP locaux distincts ; le banc vérifie que ces deux ports sont présents dans l'inventaire des sockets UDP Windows pendant les sessions.

Le helper crée une politique LAB_ONLY Ed25519 v2 signée et deux certificats clients distincts, liés au même hub et à la même organisation, aux ports 1 et 2, au VLAN virtuel 10 et aux MAC `02:00:00:00:00:01` / `02:00:00:00:00:02`. Avec les deux ACL, les clients vérifient leur réponse KVP3 et reçoivent chacun une trame Ethernet de 60 octets envoyée par l'autre. Le serveur journalise le refus d'une trame dont le client 1 usurpe la MAC du client 2. Avec une nouvelle politique sans ACL, aucune trame n'est reçue durant la fenêtre d'observation de 500 ms ; cette durée borne la conclusion.

Le fichier journal est créé vide explicitement dans le répertoire temporaire du banc avant les scénarios positifs. Le code du banc configure sur son répertoire racine une DACL protégée accordant l'accès à l'utilisateur courant et à LocalSystem. Un scénario distinct omet volontairement le journal : le serveur refuse le démarrage en signalant le stockage anti-rejeu indisponible ou corrompu. Le journal HMAC local ne détecte pas la restauration d'un ancien état authentique sans ancrage monotone externe.

La [sortie finale](evidence-dual-native-final.txt) indique le refus du journal absent, les deux ouvertures de session, le refus de MAC et les ports locaux distincts `57969` / `57970`, puis `56251` / `56252` pour l'essai sans ACL. Le code de sortie observé est 0. Le build serveur affiche deux avertissements d'imports inutilisés dans `control.rs` ; le service d'administration n'est pas activé par ce banc. Une [première exécution réussie](evidence-dual-native-run-01.txt) est conservée. Avant le portage du journal Windows, l'[essai avec journal précréé](evidence-dual-native-before-journal.txt) échouait à l'ouverture du stockage ; le [premier essai du banc](evidence-dual-native-first-attempt.txt) avait en outre attendu à tort le mot `Store` au lieu du message structuré français. Aucun de ces échecs ne constitue une preuve de trafic.

Après la répétition finale, les contrôles ciblés n'ont trouvé aucun processus `kvp-server-lab`, répertoire temporaire `kvp-dual-native-v3-lab-*` ou clé CNG utilisateur `KVP-DualNativeV3-LAB-*`. Les certificats, clés privées et journaux temporaires ne sont pas archivés. En cas de terminaison forcée avant le nettoyage, une vérification manuelle des répertoires et clés du banc reste nécessaire.

Empreintes SHA-256 relevées après la répétition finale :

| Élément | SHA-256 |
|---|---|
| `dual_native_v3.cs.test` | `df0d25016cc784559fe0ac0a55cf47857690419078e5709c0d922ad4b0d85eab` |
| `dual_native_v3_server.py` | `819945216e021e6ce8726fda97abca26549616022dcd59c10e787448a21709be` |
| `DualNativeV3.csproj` | `20000a687b2f0eaf7911db56b0cfd6716bcacd151b1e9ced43dd5ea1caf99873` |
| `DualNativeV3.dll` exécutée | `c6daa44421939c938885b3c05f7d2ff8b3ccd7f16525345c4ca9a0979a3cc495` |
| `kvp-server-lab.exe` exécuté | `6b5234678568999b6199898b251e2f79a93d6cf1bc1628c7e0bc574fa298bf24` |
| `crates/kvp-policy/src/lib.rs` | `f251a9625b7898aba33f4989a6846fd5a81231e1492efa62adfa0891affc31a1` |
| `crates/kvp-server/src/lib.rs` | `31d89b243b2b7b8bb514bac79488582b88f42889525f4308503ff095fb9df3d2` |
| `QuicTransportLab.cs` | `16c0a08bb469c599ea97b547e619778686a7f94f216ad19edd3ba05e7e500caa` |

Les sources de politique et du serveur sont celles du commit `7e102e0` ; la répétition finale a été faite sur l'arbre `a70e89d`, avec les fichiers de ce banc encore non suivis et identifiés ci-dessus. Le résultat démontre une commutation de trames applicatives sur un seul hôte Windows. Il ne valide ni le service SCM installé, ni le pilote NDIS, ni une carte Windows ou un ARP/ping entre deux VM isolées.
