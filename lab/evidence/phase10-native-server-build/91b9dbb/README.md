# Phase 10 - durcissement canonique du journal administratif KVP (LAB_ONLY)

## Origine et revision
- Sources Rust exactes : `91b9dbb9db74c6a71c48cba9fa0ef00ee3a49241`.
- Avant correction, le parsing `str::lines()` supprimait le CR d une fin de ligne CRLF et `serde_json` acceptait une entree reserialisable mais dont les octets avaient ete modifies.
- Nouveau test Windows `crlf_record_cannot_be_silently_normalized` : echec avant correctif (assertion failed, code 101) ; succes apres correctif.
- Le lecteur emploie `split_terminator(LF)` et exige l egalite des octets du record avec `serde_json::to_vec` ; une modification du JSON original, de la fin de ligne ou des espaces est rejetee.
- Nouveau test Linux `crlf_and_whitespace_records_are_rejected` : echec des variantes CRLF et espace verifie.
- Validation de format, et NON preuve cryptographique d integrite contre un attaquant disposant de droits d ecriture au journal. ACL de dossier et mecanismes anti-rejeu restent requis.

## Binaire exact
- Build sur RDC-07 : Rust/Cargo 1.88.0 + clang LLVM-MinGW 23.1.4, cible Windows GNU x64, `-D warnings`, `--release --offline --locked`.
- Binaire local `%TEMP%\kvp-p10-server-91b9dbb\release\kvp-server-lab.exe`, 8 538 624 octets, SHA-256 `1912DFC0DCD14D5223758F22FA26692953BB6FB63EB9CFA1DC9E8AA240E9764A`.
- Build code 0 ; seule la compilation du serveur Windows est ici prouvee, aucun nouveau pilote NDIS compile par ce run.

## Campagnes executees sur sources exactes
- `windows-server-tests.log` : tests Rust natifs Windows **8/8**, code 0 avec avertissements traites comme erreurs.
- `linux-server-tests.log` : tests Rust natifs Linux/WSL **9/9**, code 0, maintien de la semantique historique Unix.
- `quic-loopback-journal-canonical.log` : banc .NET/KVP3 avec executable natif Windows sur deux adresses loopback explicites 127.0.0.1 et 127.0.0.2, journal administratif actif, code 0.
- Scenarios positifs du banc : deux sessions clientes et transfert de trames synthetiques dans les deux sens.
- Scenarios negatifs : absence du journal anti-rejeu, second port occupe, deux ecoutes sur la meme IP, usurpation de MAC et refus par ACL.
- `rustfmt-check.log` : Rustfmt 1.88.0 code 0.
- `build.log` : compilation Release code 0.
- `summary.json` : commit, taille, SHA256 du binaire et empreintes des journaux. Aucun secret/cle privee n a ete archive.

## Etat reel et limites
- Une preparation du nouveau binaire sur l hote Hyper-V a ete demandee, sans sortie exploitable. Lecture independante : `kvp-server-lab-91b9dbb.exe` ABSENT du dossier de staging. Aucun second essai.
- La VM `KVP-P10-SERVER` conserve l ancien binaire verifie `kvp-server-lab-1ef6260.exe`. Nouveau serveur 91b9dbb NON DEPLOYE, aucun nouveau processus/service Windows installe.
- Le transfert des CA/certificats de labo vers la VM reste bloque par controles d execution ; les 13 fichiers du jeu ephemere sont seulement sur RDC-07. Ne pas contourner le refus.
- La preuve QUIC porte sur loopback RDC-07, pas sur les trois VM.
- `KvpLabRealDataTrial=true` du pilote NDIS n est toujours pas compile/qualifie sur la source exacte ; aucune trame Ethernet via miniport ni ping VPN A/B.
- Aucun impact sur les VM de production, AD, VLAN ou SoftEther HOME.BZH.
