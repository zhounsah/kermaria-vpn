# Preuve WDK des adaptateurs gérés — 11 novembre 2026

La variante `KermariaVpnLabManagedDataTrial` a été réellement compilée en Release x64 dans `KVP-WDK-BUILD-LAB`, UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`. Les sources du pilote proviennent du commit `4c01fced533be7506e4fd05385712a3ad786bd9a`. L’archive Git transférée a le SHA-256 `2E5D2204AD5C22F8CC1621FCC1615A543676FB91187BD7B19BD6BCCA4451CF38`.

## Résultats

| Contrôle | Résultat observé |
|---|---|
| MSBuild Release x64 | Code 0 ; zéro avertissement et zéro erreur |
| Options | `SignMode=Off`, `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `KvpLabManagedTunnelService=true` |
| InfVerif `/w /v` | Code 0 |
| Inf2Cat pour Windows 11 et Server 2025 | Code 0 ; catalogue généré |
| Vérificateur de paquet en lecture seule | INF/SYS/CAT exacts relus dans la VM |
| Signature du catalogue | `NotSigned` |
| Installation et trafic | Non exécutés |

## Empreintes

| Fichier | Octets | SHA-256 |
|---|---|---|
| KermariaVpnLabManagedDataTrial.sys | 73 216 | `934482E87F57B5B337067045E98ACAF54529444224336916D3EFC61F64C92F55` |
| KermariaVpnLabManagedDataTrial.pdb | 913 408 | `481012EA16A76A6AC199D167113A64E5E378DA62447045C2499317F5512532B1` |
| KermariaVpnLabManagedDataTrial.inf | 1 476 | `4A5124556A47CAFF9E86AEF829DE5CCD1FEB728E476546B27C5223BD9E0F6D31` |
| KermariaVpnLabManagedDataTrial.cat | 1 342 | `E97DB082C2875F7C076D6841B4FBFF51B3353844DD2139F2E666A962DF25D6E5` |

## Conservation et suite

Les journaux et résumés sont conservés sous `.codex/qualification/managed-wdk-20261111` dans le worktree du projet. Les binaires et le paquet sont dans le répertoire de build dédié de la VM. Le catalogue doit obtenir une signature acceptée par la cible avant chargement. Le résultat Inf2Cat pour Server 2025 ne constitue pas une certification.

L’accès de construction a été vérifié avec l’identifiant DPAPI conservé. L’accès au client Speed8 attend la saisie locale de son compte administrateur. Son ancien fichier `windows-admin.secret` a été omis lors de l’archivage AppData. Le formulaire automatique ne figure pas dans l’inventaire UI disponible. Une saisie directe sur le poste est préparée dans le dossier protégé du projet.

Le prévol des deux VM Speed8 a été lu. Elles étaient arrêtées et n’avaient aucun checkpoint au relevé. Aucune installation, signature, modification de protection ou nouvelle campagne réseau n’a été effectuée.
