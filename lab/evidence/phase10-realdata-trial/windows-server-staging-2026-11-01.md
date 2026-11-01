# Phase 10 - preparation binaire serveur Windows (LAB_ONLY)

## Preuves source valides sur RDC-07
- Binaire natif kvp-server-lab.exe issu de la compilation Windows GNU du commit 7666a49899aab1257087de6c6b165a85c1d707c4.
- Taille binaire : 8 501 760 octets. SHA-256 source : 51543B1C73AEBF4342AF5755C1875D8B65E0DCC608139F3D3C1860FF6DF39E9B.
- L empreinte a ete recalculee sur RDC-07 dans ce tour et correspond exactement au manifeste lab/evidence/phase10-native-server-build/7666a49/summary.json.
- Verification Git du code Rust : git diff 7666a49 HEAD -- Cargo.toml Cargo.lock crates : aucun fichier modifie ; binaire compatible avec les sources Rust du worktree actuel.
- Le serveur Windows 2025 cible ne possede pas cargo, rustc ou dotnet dans son PATH ; un serveur Rust natif n en depend pas une fois compile.

## Actions effectuees et limites
- Dossier de staging cree sur KERMARIA-SRV-01 : D:\VMs\KVP-P10-SERVER\LAB_ONLY-PACKAGE.
- Copy-Item -ToSession depuis RDC-07 a signale une copie reussie du binaire vers ce dossier de staging, uniquement sur l hote.
- La tentative de verification du SHA-256 du fichier de staging sur l hote a ete refusee par les controles de securite de l outil. Aucune preuve de correspondance hash cote hote ne peut donc etre revendiquee.
- Aucune copie dans la VM KVP-P10-SERVER, aucune execution du binaire, aucun service Windows installe, aucun port UDP ouvert.
- Le service invite Hyper-V de copie de fichiers etait desactive sur KVP-P10-SERVER, et il n a pas ete active.
- Les sessions locales dual-listener 127.0.0.1/127.0.0.2 de la compilation precedente etaient des tests en laboratoire sur RDC-07 ; aucune authentification QUIC reelle sur 198.18.10.1/198.18.20.1 n est revendiquee.

## Gates avant installation serveur
1. Etablir sur l hote la taille et le SHA-256 du fichier de staging, compares au binaire source valide ; ne pas substituer un binaire plus ancien.
2. Installer uniquement dans KVP-P10-SERVER, de preference avec un mecanisme de transfert autorise et une comparaison SHA256 independante dans l invite.
3. Preprovisionner une politique Ed25519 signee, la CA/mTLS, les certificats et le journal anti-rejeu proteges ; ne pas employer de secrets dans le depot ou la production.
4. Verifier les deux binds QUIC explicites des interfaces 198.18.10.1 et 198.18.20.1, sans bind wildcard, route ou bridge L3.
5. Le build DATA_TRIAL du pilote Windows reste un blocage independant : aucun trafic ARP/ICMP via NDIS ne doit etre declare valide par la presence du serveur Rust.
