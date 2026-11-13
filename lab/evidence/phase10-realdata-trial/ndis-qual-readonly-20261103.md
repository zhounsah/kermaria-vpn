# Qualification NDIS réelle : prévol en lecture seule du 3 novembre 2026

## Périmètre et résultat

Branche `lab/p10-realdata-trial-01`, HEAD au prévol `b07894e75c8f6905c920314cc6374db7a05326dd`, arborescence propre. Source du SYS : `572a00b3eae97eb5f9bc478d480680e4a2f163bf`. L'unique VM examinée est `KVP-P10-NDIS-QUAL-01`, VMId Hyper-V `40900de7-8bf6-434e-8575-e626c52ecd14`, sur `KERMARIA-SRV-01.home.bzh`. L'UUID SMBIOS invité relevé est distinct : `13FE9FCB-2000-4CD0-A46A-7D1D2E6ECF10`.

**Résultat : arrêt avant signature et pose.** Le CAT est `NotSigned`, le certificat de laboratoire n'est actuellement présent ni dans `LocalMachine\Root` ni dans `LocalMachine\TrustedPublisher`. L'utilisateur a signalé qu'une tentative précédente de signature a été refusée par un contrôle de sécurité de l'outil ChatGPT et interdit de contourner ce refus par un autre outil ou canal. Aucune signature, approbation du certificat, installation, charge, création de périphérique PnP, modification Hyper-V ou checkpoint n'a été tentée ici. La raison technique détaillée de ce refus précédent n'a pas été fournie dans ce prévol ; elle ne doit pas être inventée.

## Observations directes

- Hôte Hyper-V : VMId et nom concordants, état `Running`, vSwitch `vSwitch-KVP-P10-NDIS-QUAL-01` de type `Private`, firmware Secure Boot `Off`.
- Deux checkpoints `Standard` existants : `P10-BASE-W11ENT-25H2-OOBE-PENDING` (`1bcf5bff-ea95-4f17-abc1-43a8a4f21bfd`) et `P10-DIAG-STAGED-OOBE-PENDING-20261103` (`98d4b46b-fb5d-4948-bdda-61e771fd8de9`). Leur nom indique un état OOBE en attente ; aucun test de restauration ni de représentativité de l'état actuel n'a été fait.
- Invité atteint par PowerShell Direct sous l'identifiant de laboratoire existant, importé en `PSCredential` sans affichage ni export : Windows 11 Enterprise build `26200`, `Confirm-SecureBootUEFI = False`, `bcdedit /enum {current}` contient `testsigning Yes`. BitLocker n'a pas été modifié ; l'état observé est `ProtectionStatus = Off`.
- Prévol complémentaire `Win32_DeviceGuard` : `VirtualizationBasedSecurityStatus = 0`, `SecurityServicesRunning = 0` ; aucune valeur `Enabled` ou `Locked` relevée pour `HypervisorEnforcedCodeIntegrity`. Le certificat RSA a une clé de 3 072 bits et sa plage de validité couvre l'heure de lecture. Ces observations ne remplacent pas la validation de chargement par Windows.
- `C:\KVP-LAB\Tools\signtool.exe` existe. Paquet `C:\KVP-LAB\Driver-572a00b` :

| Fichier | Octets | SHA-256 dans l'invité | Authenticode |
| --- | ---: | --- | --- |
| `KermariaVpnLabDataTrial.inf` | 1 414 | `1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1` | `UnknownError` (INF) |
| `KermariaVpnLabDataTrial.sys` | 73 216 | `178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E` | `NotSigned` |
| `kermariavpnlabdatatrial.cat` | 1 243 | `EB247832606F28463D2C4F7A8FF538BA1F72DD50841F95CDFFFB8457BBE51A5B` | `NotSigned` |

Ces empreintes concordent avec le [prévol INF/CAT](package-p10-final-package-572a00b-01/README.md). `InfVerif /w`, `Inf2Cat /nocat` et `Inf2Cat` avaient rendu 0 pour ce paquet dans la campagne WDK, sans constituer une vérification d'une signature future.

- Certificat unique correspondant dans `LocalMachine\My` : `EF46841B44C23B4A01BE6A94C101141CA9121743`, clé privée présente et non exportée ; validité du 3 novembre 2026 16:42:42 au 10 novembre 2026 16:52:42, heures de Paris ; RSA avec signature `sha256RSA`, EKU `1.3.6.1.5.5.7.3.3` (Code Signing), Key Usage `DigitalSignature`. Absence observée dans `LocalMachine\Root` et `LocalMachine\TrustedPublisher`. Ces propriétés sont nécessaires au prévol mais ne démontrent pas l'acceptation du CAT par Windows.
- Aucun adaptateur Kermaria dans `Get-PnpDevice -Class Net`, aucun pilote `KermariaVpnLabDataTrial` relevé dans `Win32_SystemDriver`. État NDIS `Disconnected`, ouverture IPC, ACK, Pause/Restart/Halt et retour arrière non observables avant charge.

## Commandes de lecture exécutées et suite conditionnelle

Depuis RDC-07 : `git status --short --branch`, `git log -1`, `Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh` pour `Get-VM`, `Get-VMFirmware`, `Get-VMNetworkAdapter` et `Get-VMCheckpoint`. Depuis l'hôte, `Invoke-Command -VMId 40900de7-8bf6-434e-8575-e626c52ecd14 -Credential <PSCredential importé localement>` a exécuté uniquement `Get-CimInstance`, `Confirm-SecureBootUEFI`, `bcdedit /enum {current}`, `Get-BitLockerVolume`, `Get-ChildItem Cert:\LocalMachine\My`, `Get-ChildItem Cert:\LocalMachine\Root`, `Get-ChildItem Cert:\LocalMachine\TrustedPublisher`, `Get-Item`, `Get-FileHash`, `Get-AuthenticodeSignature`, `Get-PnpDevice` et `Get-CimInstance Win32_SystemDriver`. Aucune valeur de credential ni clé n'a été journalisée.

L'administrateur doit d'abord faire traiter la signature précédemment refusée **par sa procédure d'administration approuvée**, sans emprunter un autre canal pour réaliser la même action. Cette procédure doit confirmer explicitement la possibilité d'approuver le certificat de test dans la seule VM cible, de signer le CAT avec sa clé privée déjà présente, et de vérifier la signature et la chaîne de confiance selon la politique d'intégrité Windows en vigueur. Après cela, relever le nouveau SHA-256 du CAT, conserver les empreintes INF/SYS et une validation de contenu CAT/INF/SYS, puis confirmer que le checkpoint retenu constitue un retour arrière utilisable. Seulement avec ces résultats et une voie autorisée pour la pose, reprendre le [plan de qualification progressive](../../../docs/PHASE10-NDIS-QUALIFICATION-PLAN.md) : inventaire PnP préalable, périphérique racine exact, pose du paquet signé, preuve SYS chargé, lien initial `Disconnected`, IPC et ACK, puis Pause/Restart/Halt et rollback. Aucune de ces étapes n'est déclarée réussie dans ce prévol.
