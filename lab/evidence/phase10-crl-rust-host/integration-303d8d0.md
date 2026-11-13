# Reprise de l'hôte CRL Rust dans la branche de phase 10

Le 2 novembre 2026, les commits source `5f1bb90` et `677657c` ont été repris sans conflit dans `lab/p10-realdata-trial-01` sous `d29d89d` et `303d8d0`. Le test Windows `phase10_crl_rust_windows_test.py` a été réexécuté depuis le checkout intégré contre le **même binaire** Release local, non transféré, `%TEMP%\kvp-p10-crl-rust-target\release\kvp-crl-host-lab.exe` ; code 0 : deux validations `X509Chain Online` sur `127.0.0.1` et `127.0.0.2`, arrêt EOF, arrêt Ctrl+C avec réaffectation des deux sockets, refus d'autorisation absente, de hash erroné, de dossier non dédié, de chemin étranger et de second bind occupé. Aucun test n'a été exécuté dans `KVP-P10-SERVER`.

| Objet local intégré | SHA-256 |
|---|---|
| `kvp-crl-host-lab.exe` | `6AE2679A31B77422E697A97332DBC90537D7314E15F2BB8E47627ED640FCB10D` |
| `crates/kvp-server/src/bin/kvp-crl-host-lab.rs` | `85A6805AA8C3D341457BB988E1F2B7AE8CAFE450D0F6C026661C4B700832B7FC` |
| `lab/interop/tests/phase10_crl_rust_windows_test.py` | `115E5670713B50F6EEC19C0B762F82CDAB904EF7DE22BE3ED16BD362C5A47CFD` |

Les empreintes des deux fichiers texte sont celles des **octets du checkout intégré sous Windows**, avec conversion de fins de ligne Git. Elles diffèrent des empreintes des mêmes fichiers citées dans `README.md`, relevées dans le worktree du sous-agent. Le binaire exact a été construit et testé par le sous-agent depuis son worktree ; le test intégré vérifie son comportement, mais n'est pas une nouvelle compilation depuis les octets ci-dessus. Aucun binaire ni clé privée n'a été commité.

Le binaire n'analyse pas la CRL, sa signature ni son échéance ; la procédure exige ces contrôles avant publication. La durée de téléchargement CDP depuis le client B, les ACL NTFS réelles et le fonctionnement dans Windows Server 2025 restent inconnus. Le transfert initial de `ca.der` ayant été refusé, ce test local ne constitue aucune autorisation de transfert de la campagne.
