# CAT DATA_TRIAL signé manuellement : qualification native sur C2

Le 4 novembre 2026, l'utilisateur a annoncé la signature manuelle du CAT sur la VM WDK. Aucune commande de signature n'a été exécutée dans cette campagne. Toutes les mutations ont ciblé la VM jetable C2 ; B, QUAL, R et les réseaux de production sont hors périmètre.

## Paquet archivé

La [lecture WDK](signed-package-readonly.json), la [copie exacte](signed-copy/) et le [transfert avec relecture sur C2](transfer-to-c2.json) lient les quatre fichiers. Le certificat `.cer` est public, sans clé privée ; son empreinte de certificat est `2703A88BAE3B08D14161EF48D818B35186D0630B`.

| Fichier | SHA-256 |
| --- | --- |
| `KermariaVpnLabDataTrial.inf` | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` |
| `KermariaVpnLabDataTrial.sys` | `99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267` |
| `kermariavpnlabdatatrial.cat` **signé** | `E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B` |
| `C2-LAB-signing-public.cer` | `10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384` |

Dans la WDK, SignTool identifie l'INF et le SYS comme membres du CAT ; `/pa` et `/kp` y échouent sur la racine non approuvée. Sur C2 après import dans `LocalMachine\Root`, [SignTool](c2-signtool-verification.json) retourne **0** pour `/pa` sur CAT, INF et SYS, et identifie leur catalogue. `/kp` retourne **1** pour les trois avec « root certificate ... not trusted by the trust provider ». [Microsoft indique que `/kp` peut rendre cette erreur pour un certificat de test](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing) ; ce résultat ne constitue donc ni un PASS de chargement ni une preuve isolée que TrustedPublisher en est la cause.

## Confiance et mode C2

L'import du certificat public dans `LocalMachine\Root` a réussi ; sa [chaîne Authenticode sur C2](c2-chain-after-root.json) est `Valid` et `X509Chain.Build=true`. L'import dans `LocalMachine\TrustedPublisher` a échoué avec `E_ACCESSDENIED` (`0x80070005`) : [trace de l'opération](trust-import-attempt.json) et [relevé indépendant des magasins](trust-denied-readonly.json). Le compte invité était administrateur et en intégrité élevée ; la cause du refus n'est **pas** établie. L'import refusé n'a pas été relancé par un autre outil, compte ou canal. Le script `Trust-C2PublicCertificate.ps1` est conservé comme trace historique de cette **unique** tentative ; **ne pas le réexécuter**.

Le [mode TESTSIGNING rétabli](mode-return/verified-testmode.json) sur C2 seule a rendu `C2_TESTMODE_NATIVE_PASS` après deux arrêts/démarrages contrôlés : Secure Boot `Off`, BCD `testsigning Yes`, option Code Integrity test `0x02` active, BitLocker `Off`, NIC et switch Private inchangés, aucun PnP Kermaria. Le [relevé final](final-c2-readonly.json) confirme les quatre hashes, Root présent sans clé privée, TrustedPublisher absent, CAT `Valid`, checkpoint présent, aucun PnP ou pilote système Kermaria et aucune mention Kermaria dans l'énumération Driver Store classe Net. C2 **reste** en TESTSIGNING avec son paquet signé stagé ; le [retour arrière préinstallation déjà exécuté](../../../../docs/PHASE10D_C2_TESTMODE_NATIVE_20261104.md) demeure disponible. Aucun rollback **après installation** n'a été démontré.

## Décision

**NO-GO installation et transport à deux miniports.** La confiance `TrustedPublisher` demandée n'est pas acquise et aucune pose PnP, MAC miniport C2, nouvelle PKI ou transmission QUAL ↔ QUIC ↔ C2 n'a été exécutée. Le refus doit être résolu par la procédure administrative légitime, sans reformulation de l'import refusé. Les fichiers et journaux de cette campagne sont publics ou techniques ; aucune clé privée n'a été transférée vers C2 ni archivée ici.
