# Reprise locale CDP séparés et CRL client

Le commit `915120b` a été repris sous `2c8d391` dans `lab/p10-realdata-trial-01`. `5c5f0c6` ajoute au projet .NET de banc les deux fichiers de contrat readiness introduits entre sa base et cette branche ; la première compilation de ce projet a échoué avec six `CS0246`, puis la compilation Release intégrée a réussi avec zéro avertissement et erreur.

Tests depuis le checkout intégré contre les binaires locaux exacts, sans VM :

- `phase10_split_mtls_windows_test.py` : code 0, authentification mTLS/admission KVP3 A puis B avec certificats serveur distincts et consultations CRL locales ; 113 ms et 37 ms de handshake observés.
- `phase10_split_mtls_b_isolated_test.py` : code 0, CDP A indisponible, seul CDP B consulté, admission KVP3 B ; 102 ms observés sous délai local de 5 s.
- `phase10_client_crl_windows_test.py` : code 0 ; client A admis avec CRL valide, A révoqué refusé tandis que B reste admis, refus de CRL expirée, d'une autre CA, malformée, absente et de configuration incomplète.

Le binaire serveur Release local de 8 635 904 octets est hors Git sous `%TEMP%\kvp-p10-split-cdp-target\release\kvp-server-lab.exe`, SHA-256 `7F2E97A3D8B508C0013E75A5D08B5DC95FBED80C5C68E1B1369DA75510DACC65`. Les hashes des octets du checkout intégré Windows sont : `kvp-server-lab.rs` `0DBD505563C1A183ABAA7214FB9DDEE72AF7D177BE1936BC4E8CE0B535B7E6AE`, `kvp-transport-quic/src/lib.rs` `B1D6D864F886C9353DF6D282D4D39F0FA7EE6363E65684D35884ADBBB16FE858`, `phase10_guest_fixture.py` `1C624DE270826D28D2ABC7657B205B8859806BB18D5B01D242F656654603A791`, `SplitCdpTest/Program.cs` `C88D2D99C0CD624E5220656DD65A32E5E0BC31722C69F0CBEF42AB112E131342`. Les différences de hash des fichiers texte par rapport au [rapport du sous-agent](README.md) viennent des fins de ligne du checkout intégré. Le binaire provient du worktree du sous-agent ; le banc intégré l'a réutilisé, sans nouvelle compilation Rust.

Les tests sont sur boucle locale Windows : ils ne prouvent ni la disponibilité HTTP sur `198.18.20.1` depuis B, ni l'identité des fichiers une fois provisionnés, ni le tunnel NDIS. La CRL client est chargée au démarrage ; le serveur ne révoque pas par ce mécanisme les sessions déjà établies et ne contrôle pas `thisUpdate` ni l'anti-retour arrière sans prévol externe. Aucun certificat ou binaire n'a été transféré dans les VM ; l'ancien refus de transfert de `ca.der` reste en vigueur.
