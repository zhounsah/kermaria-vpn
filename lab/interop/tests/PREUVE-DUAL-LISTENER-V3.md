# Deux écouteurs QUIC explicites — LAB_ONLY

Le 1er novembre 2026, `./lab/interop/tests/run-dual-listener-v3.ps1` a construit le serveur Windows natif au commit `7666a49` et exécuté deux sessions clientes .NET KVP3 dans un même processus Windows. Le helper démarre un seul `kvp-server-lab.exe` avec `127.0.0.1:0` et `--second-listen 127.0.0.2:0`. Aucune VM, interface NDIS ou écoute sur une adresse non loopback n'est utilisée.

La [sortie finale](evidence-dual-listener-v3-final.txt), code 0, rapporte les deux ouvertures de session et les écouteurs `127.0.0.1:60704` et `127.0.0.2:60705` pour le PID 57756. Le banc vérifie le chemin du processus serveur, puis observe les quatre sockets UDP client/serveur dans la liste Windows des sockets actifs. **Cet inventaire ne relie pas lui-même les sockets à leur PID propriétaire** ; un contrôle distinct est nécessaire pour cette propriété. Les ports et PID sont temporaires.

Deux certificats clients distincts sont associés par une politique Ed25519 v2 signée à une même organisation et un même hub, aux ports logiques 1/2, au VLAN virtuel 10 et aux MAC `02:00:00:00:00:01` / `02:00:00:00:00:02`. Avec les ACL autorisant les deux directions, chaque client reçoit exactement une trame Ethernet de 60 octets envoyée par l'autre, via les deux sessions KVP3 et le fabric partagé. Le serveur journalise le refus d'une usurpation de MAC. Sans ACL, aucune trame n'est reçue pendant 500 ms ; cette fenêtre borne la conclusion. Le second scénario utilise un nouveau processus et une nouvelle politique de test.

Le journal de politique est précréé vide dans le répertoire temporaire du banc. Son absence fait refuser le démarrage. Un second port loopback détenu exclusivement est refusé sans publication de READY ni repli à un écouteur. Deux demandes sur `127.0.0.1` avec des ports explicitement distincts sont également refusées sans READY. Aucun test live wildcard ou 198.18 n'a été lancé sur cet hôte ; leurs contrôles relèvent des tests de validation pure ou d'un environnement isolé autorisé. La [première exécution](evidence-dual-listener-v3-run-01.txt) porte sur `9c93ffe`, avant le refus de même IP ; elle est conservée comme historique.

Le répertoire temporaire est configuré par le banc avec une DACL protégée pour l'utilisateur courant et LocalSystem. Après l'exécution finale, aucun processus `kvp-server-lab`, répertoire `kvp-dual-listener-v3-lab-*` ou clé CNG utilisateur `KVP-DualListenerV3-LAB-*` n'a été détecté. Aucun certificat, clé privée ou journal temporaire n'est archivé. Une terminaison forcée peut toutefois exiger un nettoyage ciblé après vérification.

Empreintes SHA-256 relevées après la répétition finale :

| Élément | SHA-256 |
|---|---|
| `dual_listener_v3.cs.test` | `5eaeadb31c6808be92d93f73ba84d990ae2de327050a000dc2807d12396d67ea` |
| `dual_listener_v3_server.py` | `5961b0a93a2f28e3e9042c394257a574192e42dad1eefd00f2781c41f7521a0f` |
| `DualListenerV3.csproj` | `6174a29021e850130dcf72aa9933f3904e6c0d9989d1d082ceaad31fb391fc67` |
| `DualListenerV3.dll` exécutée | `3697612ffa548df6ead50c9fa734a9f07ff9ca046abb1755761824a30e1cdd12` |
| `kvp-server-lab.exe` exécuté | `99e07a066ed74ab1f464eb2f87fd743ea686a198253cfe77eb5fc2b65e14340e` |
| `crates/kvp-server/src/lib.rs` | `a7ecc471cc91436122eaff8c169854bc2012a16b226d531624a489f91e195ae7` |
| `crates/kvp-server/src/bin/kvp-server-lab.rs` | `639edec29da4ebaf8c1117452affec8c43a8319a4640c81c9dfe7a3812dce655` |

Ce résultat établit une commutation applicative sur un seul hôte. Les deux sessions ne sont pas deux systèmes Windows, la topologie ne démontre pas d'isolation physique, et aucun ARP ou ping NDIS entre deux VM n'a été testé.
