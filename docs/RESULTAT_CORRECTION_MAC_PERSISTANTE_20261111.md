# Kermaria VPN - correction MAC persistante signalee par Codex

Controle : 2026-11-11 19:37:45 +01:00 (Europe/Paris)

## Provenance
- Branche locale : codex/managed-adapters-20261111.
- Base avant correction : cc5e0b59 (passation Codex, incluant edfd4d74).
- Rapport Codex original conserve : docs/QUALIFICATION_WDK_MAC_EDFD4D74_20261111.md.
- Sources non liees deja modifiees : preservees, non staged, non touchees.

## Correction de code
- Fichier : windows/driver/ndis_identity_lab.c, fonction KvpReadIdentity.
- Ancien filtre (MAC[0] & 3u) == 2u : rejet erron├® de MAC globalement administrees.
- Nouveau filtre : adresse de longueur 6 octets, unicast, non nulle. Aucune exigence du bit U/L.
- MAC auto-generee conserve le choix local unicast (prefixe 02).
- Aucun changement du protocole KVP3 ou de la correspondance exacte entre MAC de politique et MAC native.
- SHA256 du source corrige : DCD9903B27E7B18DCFD29D3DC2F3449C347FC2FB9B9BE5AE5B8FE99ABFD4E2DA

## Tests executes sur RDC-07 avec WSL Ubuntu-26.04 / GCC
- Test nouvellement ajoute : windows/driver/tests/test_ndis_identity_persistence.sh (source reelle ndis_identity_lab.c, registre fictif, ASan + UBSan) : PASS exit=0.
- Test de persistence adversarial preexistant : windows/driver/tests/adversarial_identity_persistence_test.sh : PASS exit=0.
- Suite du modele pilote : windows/driver/tests/test_models.sh, incluant le nouveau test de persistance : PASS exit=0.
- Banc original du rapport Codex persistent-mac-policy-test.c (inchang├®) recompile avec le source corrige actuel : PASS exit=0 et 0 erreur de politique MAC.
- Cas du banc Codex : 00FF4BE5D8FC, AC123456789A, 02FF4BE5D8FC acceptes ; 000000000000 et 01FF4BE5D8FC refuses.
- Les binaires des tests sont crees temporairement sous Linux et supprimes par trap.

## Etat WDK / securite
- WDK Release x64 : BLOCKED / NOT-RUN. MSBuild, CL, InfVerif et Inf2Cat ne sont pas qualifies sur cette nouvelle version.
- Le refus de securite anterieur concernant l acces a la VM WDK a ete respecte. Aucune voie de contournement utilisee.
- Aucun SYS, INF, CAT ou PDB reconstruit pour la correction. Aucune nouvelle signature Microsoft obtenue.
- Aucun pilote installe/remplace/charge ; aucun changement VM, Secure Boot, TESTSIGNING, checkpoint ou reseau.
- La compilation avec GCC et stubs ne constitue pas une qualification en noyau Windows.

## Suite pour Codex
- Pour une mission WDK distincte, se fonder sur le nouveau commit de correction et non sur edfd4d74.
- Exiger un acces WDK reellement autorise, puis Release x64, InfVerif, Inf2Cat et preuves SHA256 correspondant au meme commit.
- Tout refus de la plateforme doit etre consigne BLOCKED, sans nouvelle tentative par un canal alternatif.
- La recette native L2/L3, DHCP, MAC et trafic reste NO-GO tant que non demontree.
