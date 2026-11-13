# Phase 10 - compteur TX avant preuve de livraison (LAB_ONLY)

## Source et changement
- Branche experimentale lab/p10-realdata-trial-01 (base avant modification : f163afe).
- Auparavant, KVP_IOCTL_TX_PULL_LAB incrementait KvpOidRecordTxSuccess et donc OID_GEN_XMIT_OK/ifHCOutOctets des le retrait de la file locale.
- Cet acquittement de remise au service Windows ne prouve ni write QUIC ni reception par le serveur distant.
- Maintenant, TX_PULL n incr├®mente que tx_service_handoff et tx_service_bytes dans la structure OID interne.
- Le compteur public XMIT_OK n est plus augmente tant qu aucun chemin de confirmation de transport distinct n est developpe.
- Aucun changement de format IOCTL, de donnees utilisateur ou de pilote installe.

## Verifications
- security_candidate_data_test.sh : code 0 sous WSL/GCC ASan/UBSan ; TX_PULL vide, tampon trop petit, remise valide, RX maintenus.
- test_models.sh : 12 tests de modeles NDIS code 0 sous WSL/GCC ASan/UBSan.
- ndis_oid_test.c prouve : une remise locale increment tx_service_handoff mais XMIT_OK reste a 0, puis RecordTxSuccess explicite le fait passer a 1.
- Aucun de ces tests n est une livraison Ethernet Windows NDIS reelle.

## Limites et reprise
- TX_SERVICE_HANDEOFF est un compteur noyau non expose publiquement par OID ; une instrumentation de recette restera necessaire.
- Aucune confirmation de livraison QUIC depuis le noyau ; XMIT_OK reste a zero dans le vrai chemin tant que cette preuve manque.
- DATA_TRIAL du dernier commit reste NON COMPILE, NON SIGNE, NON INSTALLE ; ne pas utiliser les anciens binaire pour affirmer le contraire.
- Compilation Microsoft WDK sur source exacte 84a45f4 : standard/candidat Debug/Release 0, zero erreur/avertissement ; InfVerif 0. Dossier ../phase10c-wdk/p10-txstats-84a45f4-01/. DATA_TRIAL exclu de ce build.
