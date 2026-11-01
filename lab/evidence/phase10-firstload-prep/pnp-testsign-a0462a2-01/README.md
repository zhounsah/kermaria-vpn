# Premier paquet sign├® pour test PnP ÔÇö sans installation

## P├®rim├¿tre r├®el
Paquet pr├®par├® le 1er novembre 2026 dans la VM de construction KVP-WDK-BUILD-LAB uniquement.
La base est le **build standard Release a0462a2**, d├®j├á compil├® et archiv├® dans `lab/evidence/phase10c-wdk/candidate-bridge-26/`.
Ce paquet est destin├® ├á un premier diagnostic PnP/initialisation/OID. Son chemin de donn├®es reste ferm├® : ce nÔÇÖest pas un tunnel VPN Windows.
Il ne contient pas le candidat RX r├®cent ni les fichiers de tests non suivis.

## Compilation r├®cente non ex├®cut├®e
Une copie Git d├®tach├®e du dernier commit suivi `29edeafb9df75e5b2056555ce79b5a9a1baff4da` a ├®t├® cr├®├®e sur RDC-07 dans `%LOCALAPPDATA%\KermariaVPN\BuildRuns\p10-firstload-29-01\worktree`.
Le lancement automatis├® du build a ├®t├® refus├® par le contr├┤le dÔÇÖex├®cution avant cr├®ation du lanceur et avant toute compilation. Aucun autre chemin dÔÇÖex├®cution nÔÇÖa ├®t├® tent├® pour cette op├®ration.
La compilation de 29edeaf nÔÇÖest donc PAS valid├®e. Les trois ├®l├®ments `ownership_full_rx*` non suivis dans le d├®p├┤t principal ont ├®t├® laiss├®s intacts.

## Paquet distinct et certificat de laboratoire
Dossier invit├® : `C:\LAB_ONLY\p10-pnp-testsign-a0462a2-01\package`.
Les copies source INF/SYS ont ├®t├® compar├®es aux empreintes du build standard a0462a2 avant signature ; les originaux nÔÇÖont pas ├®t├® modifi├®s.
Un certificat de signature de code RSA 3072/SHA-256, priv├® non exportable, a ├®t├® cr├®├® dans **CurrentUser\My du compte KVPBuild dans la VM de construction seulement**.
Empreinte du certificat : `2703A88BAE3B08D14161EF48D818B35186D0630B`.
Validit├® observ├®e : 01/11/2026 09:51:32 ├á 01/12/2026 09:56:32 (heure locale de la VM). Aucun horodatage externe : laboratoire hors ligne.
Le certificat public est dans `C:\LAB_ONLY\p10-pnp-testsign-a0462a2-01\evidence\KermariaVpn-LabOnly.cer`. La cl├® priv├®e nÔÇÖa pas ├®t├® export├®e.
Aucun certificat nÔÇÖa ├®t├® ajout├® dans Root ou TrustedPublisher, sur la VM de construction, la cible ou les h├┤tes.

## R├®sultats observ├®s
| Contr├┤le | R├®sultat |
|---|---|
| Signature embarqu├®e SYS, SHA-256 et page hashes | SignTool code 0 |
| InfVerif /w /v | 0 |
| Inf2Cat sur le SYS d├®j├á sign├®, cible 10_GE_X64 | 0 |
| Signature du nouveau CAT, m├¬me certificat | SignTool code 0 |
| SignedCms.CheckSignature(true) du CAT | R├®ussi : signature math├®matique uniquement |
| SignTool verify /pa : SYS, CAT, CAT+SYS, CAT+INF | 1 pour chaque contr├┤le : racine non approuv├®e |
| Chargement/PnP/HVCI/trafic | NON EX├ëCUT├ëS |

Les v├®rifications SignTool ne sont PAS revendiqu├®es comme r├®ussies. La confiance et lÔÇÖacceptation sur la VM cible restent ├á ├®tablir apr├¿s autorisation. LÔÇÖabsence dÔÇÖerreur de hachage dans leurs sorties ne remplace pas une v├®rification compl├¿te sous une cha├«ne de confiance approuv├®e.

## Artefacts sign├®s, conserv├®s dans la VM
| Fichier | Octets | SHA-256 |
|---|---:|---|
| KermariaVpnLabScaffold.sys | 34632 | 185106D97CF2B3C7A99F44CC7F75E44A0BDAA2CAA2E145D34E4AC8A513520976 |
| KermariaVpnLab.inf | 1332 | FFAEB053653830B728EEDE53E941E1ACDEA5C7EEF25263AB4F0A93EF9108E5E5 |
| kermariavpnlab.cat | 2914 | F722181FA1A98CE979C4BFA3E09081D337BE61D7400CA8374CD586230E086DDB |

## Cible et retour arri├¿re observ├®s
Cible : `KVP-P10-NDIS-TEST-01`, UUID `d581af1b-7270-4374-a5db-fe4f71283374`, vSwitch Private `vSwitch-KVP-P10-NDIS-TEST`, Secure Boot Off, vTPM conserv├®.
Checkpoint pr├®sent : `BASELINE-WIN11-TESTSIGNING-NO-DRIVER`, UUID `337069f8-cbff-4877-a4c7-d77050be7217`. Sa restauration nÔÇÖa pas ├®t├® test├®e pendant cette pr├®paration.
Aucune mutation de lÔÇÖinvit├® cible pendant cette intervention. Son ├®tat HVCI nÔÇÖa pas ├®t├® interrog├® dans Windows.
Avant toute installation : obtenir accord explicite, authentifier un acc├¿s autoris├® dans cette VM, relever HVCI et lÔÇÖinventaire PnP, importer le seul certificat public n├®cessaire dans cette cible, puis v├®rifier toutes les signatures et lÔÇÖappartenance INF/SYS au CAT.
LÔÇÖinstallation devra relever lÔÇÖInstanceId exact et le PublishedName r├®ellement attribu├®s ; le retrait ne ciblera que ces objets. En cas dÔÇÖ├®chec, utiliser le checkpoint exact apr├¿s contr├┤le de lÔÇÖidentit├® de la VM. Ne pas charger sur la VM WDK, RDC-07 ou SRV-01.

## Tra├ºabilit├®
`summary.json`, `certificate.json`, `target-inventory.json` et les journaux associ├®s contiennent les r├®sultats. Les textes ont ├®t├® r├®encod├®s en UTF-8 pour archivage ; `evidence-manifest.json` conserve les tailles/empreintes des originaux en VM.
Aucun SYS, CAT, cl├® priv├®e ou binaire candidat nÔÇÖa ├®t├® export├®. Aucun pilote install├® ou charg├®.

R├®f├®rences Microsoft : signature de test embarqu├®e, signature de catalogue et v├®rification de la signature de test.
https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing-a-driver-file
https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing-a-driver-package-s-catalog-file
https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature
