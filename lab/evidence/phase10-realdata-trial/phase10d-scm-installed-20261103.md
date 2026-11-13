# Phase 10D — Jalons SCM installés, IPC non validé (3 novembre 2026)

## Provenance
Observations issues de la sortie PowerShell de l'opérateur et du prévol en lecture seule sur KVP-P10-NDIS-QUAL-01 (22:34 heure de Paris, 03/11/2026). Ce rapport ne prétend pas qu'un autotest IPC réel a été exécuté.

## État confirmé
- VM : KVP-P10-NDIS-QUAL-01, VMId 40900de7-8bf6-434e-8575-e626c52ecd14, hyperviseur KERMARIA-SRV-01.home.bzh.
- Isolation : commutateur Hyper-V Private ; deux checkpoints préexistants, aucun nouveau.
- SMBIOS : 13FE9FCB-2000-4CD0-A46A-7D1D2E6ECF10.
- Service Windows KermariaVpnLabAgent : installé, Stopped, Manual, LocalSystem, ServiceSidType=1 (unrestricted).
- Chemin SCM : "C:\Program Files\KermariaVpnLabAgent\Kermaria.Agent.exe" --service-lab.
- Empreinte DLL installée SHA-256 : D8FF31FDEB6E220BCD8D064E0CFEC12942950D94DBC9FA0372CB7BE8C9764575.
- Empreinte EXE installé SHA-256 : F56F4E17D66D7CCFE6A60DDAEC993B56869DA5DF56020749D0DB86B6022EAFE9.
- Pilote noyau KermariaVpnLab : Running ; PnP Kermaria VPN Ethernet LAB_ONLY code 0.
- Carte : Ethernet 2, Disconnected ; MAC C6-6D-DD-FE-5A-FB, NetLuid 1689399699963904 (LUID réel, différent de ifIndex 18).
- Copie du script d'installation signée : Authenticode Valid, SHA-256 EEB0BBCCDC9DD8F340C5EF6926E884C590DC42CAED1AA9832F7627BCF4FA8FDD ; exécutée par l'opérateur pour l'installation.
- Politique de l'invité : AllSigned, certificats publics de l'autorité et de l'éditeur approuvés.
- ZIP corrigé contrôlé : SHA-256 E87BED0ABDD2BF4D6596DC64C72BA344732AD8F7FE8C935DC8C59E2EA3E5D676.

## Autotest IPC : non exécuté
Le code LabKernelControlProbe.Run (windows/client/Kermaria.Agent/LabKernelControlProbe.cs) prévoit un autotest LAB_ONLY sans QUIC : ouverture du contrôle par le jeton SCM, capacité KVC1, identité KVO2, binding KVB1, refus du concurrent et refus TX/RX sans admission. Son activation exige des paramètres de service LAB_ONLY ; aucun résultat kernel_ipc_probe n'a été obtenu.
Une tentative de lancement automatisé depuis l'outil ChatGPT a été bloquée par le contrôle de sécurité de l'outil, avant la création de la tâche temporaire. La tâche et le script d'autotest sont absents sur RDC-07 ; aucune exécution n'est revendiquée. Ne pas réessayer par un autre canal dans le but de contourner ce refus.

## Revue statique du contrat
- Le test limité de binding KVB1 ne démontre pas la voie KVB2 de récupération ni l'admission QUIC.
- DriverControlLab.VerifyUnadmittedDataDeniedLab exige ERROR_ACCESS_DENIED pour TX_PULL et RX_PUSH sans admission ; il ne démontre aucune trame transférée.
- Le service indique par code un démarrage transitoire et un retour Stopped après la sonde ; cette lecture du code ne prouve pas un comportement réel SCM.
- Pas de handshake QUIC, aucun LUID lié à un bail confirmé, aucune transition NDIS Connected, aucune trame TX/RX Windows observée.
- Les preuves du pilote EWDK et du CAT restent celles de la source 572a00b ; aucun nouveau WDK.

## Conditions de clôture
Un essai IPC sur le service SCM installé doit être exécuté via la procédure d'administration autorisée, avec journaux Application/SCM horodatés, identité du jeton et codes de retour. Ensuite seulement : KVB2, bail, admission authentifiée QUIC, TX_PULL d'une trame Windows, RX_PUSH, indication NDIS et réception Windows observées. Phase 10D ouverte ; 10E non commencée.
