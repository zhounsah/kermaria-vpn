# Phase 10 — preuve locale de chaîne Windows et CRL LAB_ONLY

Le 2 novembre 2026, sur Windows 11 Entreprise `10.0.26300`, Python `3.14.7`, cryptography `50.0.2`, PowerShell `7.6.9`, la commande `python lab/interop/tests/phase10_crl_windows_test.py` a rendu **0**. Base Git `5bf5734`, qui contient `069c993` et `58a083c` ; les modifications testées sont celles du commit qui contient ce rapport.

Le [journal](windows-chain-output.txt) contient les résultats. CRL signée vérifiée avec la clé publique de la CA ; CDP vérifiés dans les trois certificats ; bindings MAC unicast locales contrôlés, avec refus des MAC invalides et dupliquées. La chaîne Windows avec `Online`, `CustomRootTrust`, `ExcludeRoot`, EKU serveur et téléchargements AIA désactivés accepte la première URL de boucle locale disponible, puis une autre fixture dont seule la deuxième URL est disponible. La CRL du deuxième essai a été téléchargée une fois ; la première URL répondait par refus de connexion. Les durées globales de lancement et construction étaient respectivement 0,491 s et 2,420 s. Une troisième fixture avec certificat serveur inscrit sur la CRL a produit `Revoked` ; une quatrième, sans service CRL, a produit `RevocationStatusUnknown,OfflineRevocation` et une chaîne invalide.

Chaque fixture possède une CA et un chemin CRL distincts ; cela limite les confusions dues au cache sans modifier les caches Windows. Les clés privées ont été conservées seulement en mémoire de test ; seuls les certificats publics ont été temporairement écrits sur disque. Le test n'a pas utilisé de VM, de service HTTP sur `198.18/15`, de certificat de la campagne existante, de connexion QUIC ou de magasin système.

SHA-256 des fichiers effectivement testés :

| Fichier | SHA-256 |
|---|---|
| `phase10_guest_fixture.py` | `7A64C5373A3BF399C7E8CC7E6D475278C2A527D771FF63D4061D13F0BA5150DD` |
| `phase10_crl_windows_test.py` | `55BA1D747F2D2E7F1F00E80A1D508552EB4D2051112457F761C316703E5B8103` |
| `phase10_chain_probe.ps1` | `C2A0074513096347C42354FE45CB83308AA507366F4771D0B85044A7C3B97BA7` |
| `Phase10-PolicySigning-LAB.ps1` | `74055D5604C20525596E4ECFF8186BC4D05049FD3C9C43D11BBBC59218462F49` |
| `windows-chain-output.txt` | `C9345D93C00D1BE5497D682137968C47CBE868C9444AA0E282F75537BA2157CB` |

La vérification Python de syntaxe et l'analyse syntaxique des deux scripts PowerShell ont également réussi. Les résultats ne démontrent pas la résolution du délai pour B en présence d'un premier CDP filtré silencieusement, ni la consultation CRL sous l'identité de service ou un handshake mTLS entre VM. La [procédure et ses limites](../../interop/tests/PHASE10-CRL-LAB.md) indiquent les étapes à autoriser avant publication et retrait.
