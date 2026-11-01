# CAB de répétition d'attestation — LAB_ONLY

Le 1er novembre 2026, un CAB **non signé, non soumis et impropre à la recette** a été assemblé dans la VM de construction déjà démarrée `KVP-WDK-BUILD-LAB`, UUID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`, via PowerShell Direct. La VM avait son unique carte sur le vSwitch `Private` de construction et Secure Boot actif. Aucun pilote n'a été installé ou chargé et aucun fichier n'a été exporté vers l'hôte. Il s'agit d'une répétition d'assemblage du build historique `dff47323779fbabdde7f51145b91b6c35822a2eb`, **pas du futur pilote final**.

Les quatre entrées ont été vérifiées par SHA-256 avant assemblage : INF, SYS Release et CAT non signé de [ce paquet 10B](inf2cat-dff4732/summary.json), puis PDB Release de [ce même build](../phase9-wdk-runs/p10b-wdk-05/summary.json). Aucun PDB `vc143` n'a été substitué au PDB pilote. MakeCab a rendu 0 et `expand -D` 0. Une extraction dans un nouveau répertoire de l'invité a rendu 0 : les quatre fichiers sont dans `KermariaLab` et leurs empreintes concordent avec les entrées. Ce résultat contrôle le contenu et la structure, pas l'acceptation Partner Center.

| Élément dans l'invité | Valeur |
|---|---|
| Répertoire | `C:\LAB_ONLY\cab-draft-dff4732` ; fichiers `draft.ddf`, `makecab.log`, `listing.txt`, `extract.log`, sous-dossier de contrôle `verify` |
| CAB | `KermariaDraft.cab`, 116 883 octets ; SHA-256 `8465475C1CB4A0629FBFFD6D71D089904C4941EFAE0CF9F5CB8B2FA47FAFB0C3` |
| Membres sous `KermariaLab` | `KermariaVpnLab.inf`, `KermariaVpnLabScaffold.sys`, `KermariaVpnLab.cat`, `KermariaVpnLabScaffold.pdb` |
| Statut | CAT, SYS et CAB non signés ; aucune soumission, aucune certification ni preuve d'acceptation Windows |

Pour reproduire avec une **nouvelle révision**, reconstruire Debug/Release et InfVerif, générer le CAT à partir de l'INF et du SYS Release correspondants, vérifier l'origine et les empreintes du PDB de ce même build. Utiliser un nouveau répertoire direct sous `C:\LAB_ONLY` dans la VM. Le DDF ci-dessous montre la structure utilisée : remplacer les quatre chemins par les fichiers exacts de cette révision, puis exécuter `makecab /F draft.ddf` dans le nouveau répertoire et contrôler le code de sortie, `expand -D`, l'extraction et les empreintes des quatre membres. Les chemins doivent être locaux et les noms de dossiers respecter les contraintes de [Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation).

```text
.OPTION EXPLICIT
.Set CabinetNameTemplate=KermariaDraft.cab
.Set DiskDirectoryTemplate=.
.Set Cabinet=on
.Set Compress=on
.Set CompressionType=MSZIP
.Set MaxDiskSize=0
.Set DestinationDir=KermariaLab
"<chemin local INF>"
"<chemin local SYS Release>"
"<chemin local CAT>"
"<chemin local PDB pilote Release>"
```

Le contrôle du 1er novembre sur les magasins personnels `CurrentUser` et `LocalMachine` du poste n'a trouvé aucun certificat valide avec clé privée et usage signature de code. Les noms et empreintes de certificats n'ont pas été affichés. Ce contrôle ne couvre ni autres comptes, ni clé matérielle ou service de signature distant, ni l'inscription Partner Center : la disponibilité d'une identité Hardware Developer et d'un certificat EV associé demeure **inconnue**. Sur le poste, `makecab.exe` est accessible ; `signtool.exe`, `Inf2Cat.exe` et `InfVerif.exe` ne sont pas trouvés dans le `PATH`. Dans la VM, MakeCab, Expand, SignTool x64 et Inf2Cat sont présents ; leur seule présence ne prouve pas de droits de soumission.

Microsoft indique que l'attestation est une voie d'essai pour Windows Desktop sans certification HLK ; pour les pilotes de périphérique sur Windows Server 2016 et ultérieur, sa voie documentée exige la réussite HLK et la signature Dashboard. Un compte Hardware Developer avec certificat EV valide associé est requis ; la page sur les certificats permet une signature de soumission par certificat Authenticode enregistré. Un CAB doit être signé avant soumission et Microsoft retourne son propre CAT signé après acceptation. Voir [options de signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings), [attestation](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation), [certificats](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs) et [validation du retour](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-validate).
