# Phase 10 - WDK actuel et premier chargement du candidat NDIS Windows

## Sources et builds
- Source figee : commit `801dc7891f3699a9949e539de80ad0bb5b6485aa`. Les 3 tests RX non suivis du depot principal ne figurent pas dans cette archive.
- VM de compilation `KVP-WDK-BUILD-LAB`, EWDK 26100 ; executables standard et candidat separes.
- Debug standard, Release standard, Debug candidat, Release candidat et InfVerif `/w /v` : tous code `0`, chacun des builds avec zero avertissement et zero erreur.
- Logs complets et source precise : `summary.json`, `Debug.log`, `Release.log`, `candidate-Debug.log`, `candidate-Release.log`, `InfVerif-w.log`. Aucun pilote installe dans la VM de compilation.
- SYS candidat Release non signe `KermariaVpnLabDataCandidate.sys`, SHA-256 `E11BFEAF346735FCF9A13D8548559A6D89A35363E41839E45CBF66DDBA22C7CC`.

## Paquet distinct de recette - test uniquement
- Copie du **candidat Release** sous nom INF `KermariaVpnLabScaffold.sys` sans modifier les octets avant signature. Version INF `0.0.1.3`, seul laboratoire.
- SignTool SYS = 0, InfVerif = 0, Inf2Cat = 0 pour Windows 11 et signature CAT = 0. Cl├® privee de signature non exportee ; meme certificat de laboratoire prealablement approuve dans l invite cible.
- SYS signe SHA-256 `56B313190F9561253DC60EEB8C53F3B73A11E0B2757147E23D5A7CAAA42ED49F` (52 024 octets).
- INF SHA-256 `C1D547B60931270840A709CA388BED3B24CB0340E1B80B7690FB070E187C9569`.
- CAT SHA-256 `51F1B15EEAC96B2F60B74F12D5C5D686438B151F6CB46243F510748F4987ACB9`.
- Paquet disponible exclusivement en laboratoire WDK : `C:\LAB_ONLY\p10-candidate-pnp-801dc78-01`. Copies en transit via SRV-01 verifiees par SHA-256 et soumises au controle normal ESET LiveGuard, sans exclusion.

## Execution Windows 11 reelle
- VM jetable autorisee : `KVP-P10-NDIS-TEST-01`, UUID Hyper-V `d581af1b-7270-4374-a5db-fe4f71283374`, vSwitch `vSwitch-KVP-P10-NDIS-TEST` Private.
- Checkpoint avant mise a jour : `PRE-PNP-KVP-CANDIDATE-801DC78`, UUID `70ce3e23-541a-41cf-bb02-15e7a4e0b5e4`.
- Signatures SYS et CAT acceptees dans la VM (SignTool code 0).
- `devcon update INF ROOT\KERMARIAVPNLAB` : sortie `Drivers installed successfully`, code `1` = redemarrage requis, pas echec ; apres reboot version `0.0.1.3`, PnP `ROOT\NET\0000` OK, code probleme 0.
- SYS reel charge dans DriverStore : empreinte SHA-256 **identique** au SYS candidat Release signe ci-dessus. MAC `7E-40-3C-AF-22-8E`, GUID stable, lien `Disconnected` attendu.
- `devcon restart @ROOT\NET\0000` : code 0, 1 peripherique redemarre, PnP OK, MAC inchangee.
- Service SCM de diagnostic `KermariaVpnLabAgent` sur le candidat : `PASS ... exclusive=True data=Denied` a 12:35:37 heure locale (preuve `candidate-scm-proof.json`).
- Driver Verifier STANDARD, cible unique `KermariaVpnLabScaffold.sys`, configuration OneBoot constatee avant reboot. Apres reboot 12:38:32, PnP OK, pilote controle par Verifier, Special Pool actif, aucun evenement bugcheck ou minidump recent dans la fenetre observee, et verification non replanifiee au reboot suivant (preuve `candidate-pnp-verifier.json`).

## Limites et suite
- **Les donnees sont volontairement fermees** : `KvpAdapterCandidateResolve` retourne `FALSE` et aucun TX/RX, ARP, ICMP ou tunnel Windows reel ne sont passes.
- Les tests avec doublures et les premiers essais sous Driver Verifier ne constituent pas une preuve exhaustive de synchronisation Pause/Halt/retire.
- Pas de validation Secure Boot/HVCI/Windows Server 2025. Aucune modification de SRV-24/25, SoftEther, VLAN, Wi-Fi ou reseau de production.
- Prochaine etape : concevoir et qualifier une admission au datapath ancree sur references d instance et de session, sans changer le refus par defaut avant validation.
- Complement sous Driver Verifier actif : `devcon restart @ROOT\NET\0000` rend code 0, 1 seul peripherique redemarre, PnP OK, version 0.0.1.3, MAC inchangee, service noyau Running et SYS toujours surveille. Voir `candidate-verifier-device-restart.json`. Ce test ne comporte aucun trafic NDIS.
