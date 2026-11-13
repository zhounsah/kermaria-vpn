# Preuve locale — hôte CRL à deux sockets LAB_ONLY

Le 2 novembre 2026, sur Windows 11 Entreprise `10.0.26300`, Python `3.14.7`, cryptography `50.0.2` et PowerShell `7.6.9`, `python lab/interop/tests/phase10_crl_host_windows_test.py` a rendu **0**. Base `3b540c1` ; les fichiers testés sont ceux du commit contenant ce rapport. Le [journal](windows-host-output.txt) ne contient aucun secret.

Le test démarre **l'hôte livré**, dans deux campagnes indépendantes à CA et URL fraîches, avec deux écoutes explicites `127.0.0.1` et `127.0.0.2` sur un même port. Pour chaque campagne, Windows `X509Chain` utilise `Online`, `CustomRootTrust`, `ExcludeRoot` et l'EKU serveur ; la réponse CRL réellement servie est corrélée au listener correspondant. Les deux validations réussissent. Les processus sont arrêtés proprement par fermeture de leur stdin de test ; `netstat` ne montre ensuite aucune entrée TCP associée à leurs PID et ports.

Les refus vérifiés sont : référence d'autorisation absente en mode non loopback, hash erroné, contenu non DER même si son hash correspond, répertoire contenant un fichier supplémentaire, URL hors périmètre ou avec query, chemin erroné, et second bind déjà occupé. Dans ce dernier cas, aucun READY n'est émis et la première adresse est à nouveau disponible pour un bind exclusif. Le test confirme également les deux réponses HTTP identiques à la CRL et les refus 404 pour chemins non prévus. Le code après échéance `nextUpdate` répond 503 ; ce cas temporel n'a pas été exercé par cette campagne.

| Fichier | SHA-256 |
|---|---|
| `phase10_crl_host_lab.py` | `5B5F9321A1AF4F53548CFF13E55291E4F5BA6659E1AADB84DB80DE311E3A51E6` |
| `phase10_crl_host_windows_test.py` | `5FA4E2A2F5F6C5C9FBBB6C62FA8C188F7F8450AEB232B6F175946305DE6BB930` |
| `windows-host-output.txt` | `6F9782B3CE92234A93F3B76393EB93A1A84CBA66A300B95F179903E3BD43169B` |

Aucune VM, adresse `198.18/15`, règle pare-feu ou voie de transfert n'a été utilisée. Les deux certificats de test donnent chacun en premier CDP le listener loopback observé : le délai éventuel de bascule sur B, l'identité de service, les ACL invitées et le handshake mTLS inter-VM restent non testés. Le test n'établit pas la vérification de révocation X.509 des certificats clients par le serveur Rust.
