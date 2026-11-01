# Premier chargement NDIS Windows et corrections PnP ÔÇö 1er novembre 2026

## R├®sultat r├®ellement observ├®
Dans la VM Windows 11 Professionnel 25H2 build 26200 `KVP-P10-NDIS-TEST-01`, le miniport standard sign├® pour test d├®marre, appara├«t dans Get-NetAdapter et conserve son identit├® apr├¿s un red├®marrage PnP cibl├® puis un red├®marrage complet de Windows.
Ce r├®sultat ne concerne que PnP, le chargement et la persistance. Le chemin TX/RX est ferm├® ; ├®tat Disconnected attendu, aucun ARP/ping/tunnel Windows test├®.

## Cible et conditions
- H├┤te : KERMARIA-SRV-01 ; VM UUID `d581af1b-7270-4374-a5db-fe4f71283374`.
- R├®seau : une seule NIC sur `vSwitch-KVP-P10-NDIS-TEST`, Private, sans lien au LAN.
- Secure Boot Off et TESTSIGNING Yes d├®j├á autoris├®s pour ce laboratoire. vTPM conserv├®. DeviceGuard observ├® : VBS 0, aucun service de s├®curit├® actif ; HVCI non actif, non modifi├® ici.
- Acc├¿s PowerShell Direct avec le compte de test fourni, sans sortie du secret.
- Checkpoint avant essais : `PRE-PNP-A0462A2-AUTHENTICATED`, UUID `f1ac3eb5-0ea3-419e-97a6-da244a6ea565`.
- Les deux tentatives en code 10 ont ├®t├® archiv├®es puis annul├®es par restauration de ce checkpoint. La VM reste sur la troisi├¿me installation r├®ussie.

## Trois essais r├®els
| Essai | Sources | R├®sultat |
|---|---|---|
| 1 | SYS/INF standard a0462a2, version 0.0.1.0 | DevCon 0 et service pilote Running ; p├®riph├®rique ROOT\NET\0000 en code 10, statut 0xC0000001 ; identit├®s priv├®es absentes. |
| 2 | SYS/INF 9dd8d86, version 0.0.1.1 | Verrou corrig├® ; MAC et identit├® opaque g├®n├®r├®es et persist├®es ; code 10 demeure. La cl├® r├®seau indique IfType 1 alors que le pilote annonce Ethernet 6. |
| 3 | M├¬me SYS sign├® 9dd8d86, INF a28b2c3, version 0.0.1.2 | INF d├®clare explicitement *IfType=6, *MediaType=0, *PhysicalMediaType=0. PnP OK, code probl├¿me 0, carte visible avec MAC. |

### Correction noyau
ExAcquireFastMutex ├®l├¿ve ├á APC_LEVEL alors que les appels registre/RNG employ├®s exigent PASSIVE_LEVEL. Le verrou global est remplac├® par KMUTEX/KeWaitForSingleObject non alertable ; une v├®rification PASSIVE_LEVEL est ajout├®e ├á Initialize.
Les valeurs priv├®es deviennent pr├®sentes avec cette correction, avant la correction INF. Il ne faut pas attribuer tout le code 10 initial au seul fichier INF.

### Correction INF
Les trois mots-cl├®s standard NDIS manquaient. Sur cette installation Windows, IfType prenait 1, incompatible avec la d├®claration Ethernet 6 du code. Les trois valeurs explicites coh├®rentes l├¿vent le code 10 au troisi├¿me essai.
InfVerif valide les deux INF corrig├®s ; sa r├®ussite ant├®rieure ne garantissait pas cette coh├®rence ├á ex├®cution.

## Preuve finale
- PnP `ROOT\NET\0000`, mat├®riel `ROOT\KERMARIAVPNLAB`, package publi├® `oem1.inf`, service `KermariaVpnLab` Running.
- Carte : Ethernet 2 / Kermaria VPN Ethernet LAB_ONLY ; statut Disconnected ; version 0.0.1.2.
- MAC : `7E-40-3C-AF-22-8E` ; GUID `{D5C520AE-62A7-4DAD-9413-E68DE27969C9}`.
- Identit├® opaque priv├®e : `32-B6-FC-69-72-B1-AC-76-7E-13-AB-C2-C3-EC-9F-B1`.
- DevCon restart de la seule instance : code 0 ; identit├®, MAC et GUID conserv├®s ; probl├¿me 0.
- Red├®marrage complet observ├® : LastBoot 2026-11-01 11:06:26 +01:00 ; m├¬mes identit├®s, probl├¿me 0, service Running.
- Fichiers : `pnp-success-ethernet-a28b2c3-03/first-success.json`, `after-device-restart.json`, `after-vm-reboot.json`, logs signatures et installation.

## Build et signature
Le correctif C 9dd8d86 est compil├® dans la VM WDK uniquement : Debug/Release code 0, z├®ro avertissement/erreur, InfVerif 0 au second lancement.
Le premier lanceur a produit une erreur de partage de fichier et un Debug non abouti ; ses traces sont conserv├®es. Le second lanceur a aussi une ligne stderr de partage, mais chaque log complet et exitcode individuel final est 0. Ne pas d├®clarer le premier lancement r├®ussi.
Le troisi├¿me paquet r├®utilise exactement le SYS sign├® de 9dd8d86 ; seul INF est modifi├® au commit a28b2c3. Catalogue r├®g├®n├®r├® et sign├® sur ces membres pr├®cis ; aucune recompilation SYS revendiqu├®e pour ce changement INF seul.
Les deux correctifs sont port├®s sur main par `8eb1678` et `99ff877`. Le main complet contenant les candidats RX r├®cents ne constitue pas le binaire test├® ici et ne re├ºoit aucune qualification PnP implicite.
Certificat public de laboratoire `2703A88BAE3B08D14161EF48D818B35186D0630B` ajout├® ├á Root et TrustedPublisher uniquement dans la VM de test. Le magasin TrustedPublisher initialement absent est initialis├® via X509Store. Cl├® priv├®e non export├®e et aucune confiance modifi├®e sur les h├┤tes ni la VM de construction.
SignTool /pa v├®rifie SYS, CAT et appartenance SYS/INF au CAT avec code 0 dans la cible. Signature de test, aucune signature Microsoft/HLK/Secure Boot/HVCI qualifi├®e.

## Refus temporaires de lecture du SYS
Les journaux ESET de SRV-01 indiquent un envoi automatique des SYS de test ├á LiveGuard au moment des transferts. Les fichiers ├®taient provisoirement illisibles malgr├® des ACL administrateur valides, puis lisibles par les m├¬mes commandes sans changement de s├®curit├®.
Le journal de soumission et la reprise de lecture sont observ├®s ; aucun verdict exact de LiveGuard ni causalit├® de chaque refus ant├®rieur ne sont affirm├®s. Aucune exclusion, d├®sactivation ou reconfiguration ESET.

## S├®curit├®, conservation et limites
Aucun pilote install├® dans KVP-WDK-BUILD-LAB, sur RDC-07 ou sur SRV-01. Aucun VLAN, SoftEther, SRV-24/25 ou service de production modifi├®.
Les trois fichiers de tests non suivis pr├®sents avant intervention sont laiss├®s intacts. Aucune cl├® priv├®e, aucun mot de passe ni binaire SYS/CAT export├® vers ce dossier de preuves Git.
Pas de Driver Verifier, test de charge, trafic NDIS, multi-instance, HVCI, Windows Server 2025, HA ou certification d├®montr├®. Le rollback est v├®rifi├® par deux restaurations, mais un retrait PnP/d├®sinstallation du paquet r├®ussi reste ├á tester.

## R├®f├®rences de contrat Microsoft
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirefastmutex
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ioopendeviceregistrykey
- https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom
- https://learn.microsoft.com/en-us/windows-hardware/drivers/network/standardized-inf-keywords-for-network-devices
- https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/miniportgeneralattributes/ns-miniportgeneralattributes-ndis_miniport_adapter_general_attributes
