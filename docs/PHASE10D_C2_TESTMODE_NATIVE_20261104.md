# C2 — qualification native du mode de test et de son retour arrière

Le 4 novembre 2026, sur autorisation explicite pour C2 uniquement, le mode de signature de test a été activé et observé après redémarrage, puis le checkpoint de C2 a été restauré et les paramètres de départ ont été vérifiés. Cela ne signe, n'installe ni ne charge le pilote DATA_TRIAL.

## Prévol

Le [prévol initial](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/preflight-before.json) à 11:05 UTC confirme la VM `KVP-P10D-C2-DISPOSABLE-20261104`, ID `69cc8775-23ae-4651-90e7-1804cf8ad68b`, Gen 2 et Running, et le checkpoint `c64ff38c-d29f-41be-8496-582400930922`. La chaîne est un AVHDX dans `F:\KVP-P10D-C2-DISPOSABLE-20261104` dont le parent est `C2-final-system.vhdx` dans ce même dossier. Une seule NIC, `KVP-C2-Transport`, MAC `00155D00D44E`, est reliée au switch Private `vSwitch-KVP-P10-B`, ID `f0e42b40-096d-4807-aa63-e3dc077f5a96`. Windows répond en PowerShell Direct, `198.18.20.3/24`, sans route IPv4 par défaut ni DNS. Secure Boot est On côté hôte et invité, BitLocker Off, témoin `63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D`, second témoin absent et aucun périphérique PnP Kermaria. Le retour arrière préexistant par ID, sur cette même VM, est décrit dans [la qualification initiale](PHASE10D_C2_VM_NATIVE_20261104.md).

Le premier prévol a échoué avec code 1 avant lecture de VM à cause d'une faute de saisie dans le GUID ; la correction locale a rendu `C2_PREFLIGHT_PASS`, code 0. Une première commande d'arrêt a rendu code 1 parce que `Stop-VM` ne possède pas de paramètre `-Shutdown` ; aucun arrêt n'a été exécuté par cette commande. La commande standard `Stop-VM` corrigée a arrêté C2 proprement, code 0.

## Mode test natif

Sur C2 arrêtée, `Set-VMFirmware -EnableSecureBoot Off` a réussi, puis C2 a redémarré. [Trace firmware](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/firmware.json). Dans l'invité C2, `bcdedit /set {current} testsigning on` a rendu code 0 et la lecture BCD `testsigning Yes` ; [trace BCD](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/testsigning-set.json). Un deuxième arrêt contrôlé et démarrage ont suivi.

Le [relevé après redémarrage](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/verified-testmode.json) a rendu `C2_TESTMODE_NATIVE_PASS`, code 0. Il relève Secure Boot Off côté hôte et invité, `testsigning Yes`, démarrage Windows postérieur à la modification et `NtQuerySystemInformation(SystemCodeIntegrityInformation)` avec statut 0, options `0x280207`, drapeau `0x02` de signature de test actif. EventLog, RpcSs et Winmgmt sont Running ; témoin intact, aucun PnP Kermaria, NIC et switch identiques, IP conservée, aucune route IPv4 par défaut ni DNS. Ces contrôles bornés ne prouvent pas à eux seuls toute l'isolation IPv6 ni l'acceptation d'un paquet.

## Restauration après modification du mode test

C2 a été arrêtée proprement puis `Restore-VMSnapshot` a été exécuté sur le checkpoint exact ci-dessus, code 0 : [trace](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/restored-testmode.json). La première lecture firmware immédiate indiquait encore Off. Un script de rétablissement explicite a été préparé ; sa garde a arrêté l'exécution avec code 1 car la lecture suivante voyait déjà Secure Boot On. Aucune commande `Set-VMFirmware ... On` n'a été exécutée par ce script. L'état stabilisé a été relu avant démarrage et à nouveau dans Windows après démarrage.

Le [prévol après restauration](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/preflight.json) et la [vérification des services et témoins](../lab/evidence/phase10-realdata-trial/c2-testmode-native-20261104/verified-restored.json) donnent `C2_PREFLIGHT_PASS` et `C2_TESTMODE_ROLLBACK_PASS`, codes 0. À 11:12 UTC : C2 Running, Secure Boot On côté Hyper-V et Windows, entrée BCD `testsigning` absente, `nointegritychecks` absent, vTPM prêt, BitLocker Off, services EventLog/RpcSs/Winmgmt Running, témoin initial intact et second absent. La NIC Private, sa MAC et son IP sont conservées, sans DNS ni route IPv4 par défaut ; aucun PnP Kermaria n'est relevé.

Le dossier `C:\LAB_ONLY\DATA_TRIAL-25H2-stage-20261104`, créé après le checkpoint, est absent après restauration : un nouveau staging et une vérification des empreintes seront nécessaires avant toute installation autorisée. Le checkpoint testé reste présent. **La C2 est désormais revenue à Secure Boot On et son mode de test n'est plus configuré** ; la qualification ci-dessus prouve que l'activation et le rollback ont fonctionné une fois, pas qu'un pilote est chargé.

## Gates restants

CAT et SYS restent `NotSigned` selon le chantier WDK. Le refus antérieur de l'outil relatif à la signature n'a pas été relancé ni contourné. Aucun certificat n'a été importé et aucun paquet n'a été installé. Le second miniport, sa MAC PnP et QUAL ↔ QUIC ↔ C2 restent **NO-GO**. La restauration après installation ne peut être qualifiée qu'après l'obtention d'un paquet signé et accepté par une voie autorisée.

**Mise à jour à 12:45 UTC :** les phrases précédentes décrivent la fin de la campagne initiale. Après réception du CAT signé manuellement, C2 a été remise en TESTSIGNING avec Secure Boot Off ; [preuve et état courant](../lab/evidence/phase10-realdata-trial/c2-signed-manual-20261104/README.md). Le checkpoint préinstallation demeure présent. Aucun pilote n'a été installé et aucune restauration postinstallation n'a été tentée.
