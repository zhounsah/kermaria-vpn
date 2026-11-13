# CDP par écoute et CRL client Rust — preuve locale LAB_ONLY

Base Git `303d8d0` ; les sources testées sont celles du commit contenant ce rapport. Le 2 novembre 2026, compilation Windows native Release avec Rust/Cargo `1.88.0`, LLVM-MinGW, `--offline --locked` et `-C link-self-contained=yes -D warnings` : code 0. Le binaire `kvp-server-lab.exe` local, hors Git sous `%TEMP%\kvp-p10-split-cdp-target\release`, mesure 8 635 904 octets et a pour SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65`. Compilation du banc .NET : code 0, aucun avertissement ni erreur. Les cinq tests unitaires de `kvp-transport-quic` ont réussi sous Windows.

## Certificats par écoute

La fixture génère, en plus du certificat historique à deux CDP, deux certificats signés par la même CA, avec un seul CDP propre à chaque écoute. L'exécutable serveur accepte une seconde paire certificat/clé explicite et la présente sur la deuxième écoute. La commande partielle sans clé est refusée avant READY.

Le [banc Windows](windows-mtls.txt) établit deux handshakes QUIC/TLS 1.3 avec authentification client, validation Windows du certificat serveur avec `Online/CustomRootTrust`, et admission KVP3 A puis B. Le client vérifie le SHA-256 du certificat présenté par chaque écoute et les ports KVP3 ; l'hôte CRL Rust enregistre une consultation sur chacune des deux adresses loopback. Ce banc ne transmet pas de trames NDIS.

Le [banc B isolé](windows-b-isolated.txt) démarre un service HTTP uniquement sur `127.0.0.2`, vérifie que `127.0.0.1` au même port refuse la connexion, et constate la consultation de B, le mTLS et l'admission KVP3. La durée de `ConnectAsync` observée est 119 ms, avec délai de handshake configuré à 5 s. Cette mesure locale ne garantit pas le réseau de B : l'accès à son propre CDP, la chaîne, la CRL et l'identité du service devront être vérifiés dans la VM par une voie autorisée.

## Certificats clients et CRL côté serveur

La version existante de `rustls` permet de charger une CRL client DER sans nouvelle dépendance. En mode explicitement demandé par `KVPN_LAB_REQUIRE_CLIENT_CRL=LAB_ONLY` et `KVPN_LAB_CLIENT_CRL`, le serveur utilise `with_crls` et `enforce_revocation_expiration`. Une CRL absente ou malformée est refusée avant l'ouverture du journal de politique. Le [banc Windows](windows-client-crl.txt) utilise une CRL publique valide distincte pour la validation Windows du certificat serveur et montre : client A admis avec CRL valide ; client A révoqué refusé alors que B non révoqué est admis ; CRL client expirée ou d'une autre CA refusée ; CRL malformée, absente ou configuration incomplète refusée avant READY, sans modifier le journal.

Ce mode est expérimental et **n'est pas activé par défaut** : sans les deux variables, le mode historique fonctionne sans CRL client et journalise `enforced=false`. La CRL est un instantané chargé au démarrage ; elle ne révoque pas les sessions établies et ne se recharge pas. L'inspection de `rustls-webpki 0.103.16` montre que `thisUpdate` est lu mais non comparé à l'horloge ; `nextUpdate` est imposé, et un contrôle externe de fraîcheur, d'anti-retour arrière et de provisionnement reste nécessaire. La politique KVP3 est distincte et reste nécessaire pour les sessions actives. Aucune qualification ni transfert VM n'est acquis.

## Intégrité

| Élément | SHA-256 |
|---|---|
| `kvp-server-lab.exe` | `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65` |
| `kvp-server-lab.rs` | `B1F2F7781894B8EE15144E133CDD247FBE8450FA80F5F4E7D0CECCE9D04AA4B5` |
| `kvp-transport-quic/src/lib.rs` | `8F3E0F85FE47B2306B30381E270A71B2C6416434EC79658DBB487142B3F7981D` |
| `phase10_guest_fixture.py` | `1C624DE270826D28D2ABC7657B205B8859806BB18D5B01D242F656654603A791` |
| `SplitCdpTest/Program.cs` | `0A0FB30037A889DFB353C476ED205D6B64266B7237FD0672AB71276A4C31C498` |
| `windows-mtls.txt` | `8FBF1B056F34C154CF7BC545BD76CB949309D311A1E8C1E79860B8F0B46C4621` |
| `windows-b-isolated.txt` | `6A055AE2CA9F7B0E831B18C6B3087B957E3E379968B1C98444B5DA9046BB2CA1` |
| `windows-client-crl.txt` | `5606DC83D0CE5D5962B05FAED00F3B7351AB078ECF5223B9CB6D23806C9F1590` |

Les fixtures conservent les clés privées uniquement dans un dossier temporaire protégé par DACL pour le compte courant et SYSTEM, et les certificats clients utilisent des clés CNG locales temporaires supprimées dans `finally`. Une interruption forcée du banc peut laisser des objets temporaires nécessitant un nettoyage ciblé. Aucun secret n'est archivé dans ces preuves ; aucune VM, règle de pare-feu, pilote ou interface n'a été modifié.
