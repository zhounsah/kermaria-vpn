# Paquet du pilote — LAB_ONLY

`KermariaVpnLab.inx` décrit un adaptateur Ethernet virtuel racine x64, identifié par `ROOT\KERMARIAVPNLAB`, sans bridge physique. Son commentaire selon lequel l'initialisation échoue systématiquement est périmé : le code 10B acquiert une identité MAC persistante, mais aucune initialisation par NDIS n'a été observée. L'INX est conservé intact pour préserver l'identité de la preuve ; toute correction impose une nouvelle validation de l'INF.

Le [dernier build WDK](../../../lab/evidence/phase10c-wdk/p10d-status-11/README.md) porte sur `de6a75c` et réussit Debug/Release/InfVerif. Le [CAT correspondant](../../../lab/evidence/phase10c-packaging/p10d-status-package-11/README.md) assemble l'INF et le SYS Release exact de ce build : Inf2Cat `/nocat` et la génération pour `10_GE_X64,Server2025_X64` ont réussi. Le [CAB brouillon antérieur](../../../lab/evidence/phase10c-packaging/CAB-BROUILLON-293F527.md) et l'[analyse statique](../../../lab/evidence/phase10c-code-analysis/README.md) portent sur `293f527` et ne qualifient pas les sources courantes. CAT et SYS courants sont **non signés** et aucun binaire n'a été exporté de la VM. Le catalogue ne prouve pas le chargement ; toute nouvelle modification du SYS ou de l'INF impose un nouveau paquet. La [campagne 10B](../../../lab/evidence/phase10b-packaging/README.md) reste une preuve historique distincte.

Le [résumé machine 10B](../../../lab/evidence/phase10b-packaging/inf2cat-dff4732/summary.json) consigne les empreintes et les codes de retour. Le contrôle local ci-dessous vérifie seulement des littéraux et la présence de sources, pas la sémantique INF ni la signabilité :

```powershell
& .\windows\driver\package\tester-coherence-lab.ps1
& .\windows\driver\package\tester-coherence-lab.ps1 -Inx .\windows\driver\package\tests\incoherent-sys.inx
```

Le premier doit réussir et le second échouer. Le 1er novembre 2026, ces résultats ont été observés : 15 sources trouvées et fixture refusée sur `BinaryCopy`.

## Signature Microsoft et qualification

| Cible | Voie documentée | État du projet |
|---|---|---|
| Windows 11 Desktop x64 | Pour des essais, Microsoft propose la signature par attestation sans HLK. Elle n'est pas une certification ni une preuve fonctionnelle ; l'acceptation du paquet et de la configuration exacte reste à vérifier. | Aucun paquet soumis ou signé ; édition et build des futures VM à définir. |
| Windows Server 2025 x64 | Microsoft indique que Server 2016 et versions ultérieures n'acceptent pas l'attestation pour les pilotes de périphérique et filtres : les tests HLK applicables et la signature Dashboard sont requis. | Campagne HLK, soumission et signature non réalisées. Le résultat actuel d'Inf2Cat pour `Server2025_X64` ne constitue pas une certification. |

Sources : [options de signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings), [soumission par attestation](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation) et [exigences des certificats](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs). Microsoft demande un compte Hardware Developer Program avec un certificat EV valide associé ; sa page sur les certificats précise qu'une soumission peut être signée avec un certificat Authenticode enregistré, même si EV est recommandé. La disponibilité du compte, du certificat et des droits de soumission reste inconnue. L'attestation demande notamment SYS, INF, PDB et CAT dans le CAB ; Microsoft remplace le CAT soumis par son propre catalogue signé. Aucune création de compte, acquisition, soumission ou modification de confiance n'a été effectuée.

La voie préproduction exige un provisionnement explicite des systèmes ; elle ne représente pas un chargement accepté sur une installation standard. Aucune modification de politique de confiance n'est autorisée ici. Secure Boot et HVCI restent actifs. Un contrôle de signature et un essai de chargement effectif restent deux preuves distinctes.

## Contrôles sur le paquet final retourné

Après reconstruction des sources retenues et obtention d'un paquet signé, relever versions d'outils, commit, provenance, horodatage, tous les fichiers et leurs SHA-256 avant et après transfert. Depuis un répertoire contenant uniquement le paquet retourné, les commandes suivantes sont **préparées, non exécutées**. Adapter le nom de l'INF et le chemin de `signtool.exe` aux fichiers et outils effectivement fournis :

```powershell
Get-FileHash -Algorithm SHA256 .\KermariaVpnLab.cat, .\KermariaVpnLab.inf, .\KermariaVpnLabScaffold.sys
signtool verify /v /kp .\KermariaVpnLab.cat
signtool verify /v /kp /c .\KermariaVpnLab.cat .\KermariaVpnLab.inf
signtool verify /v /kp /c .\KermariaVpnLab.cat .\KermariaVpnLabScaffold.sys
```

Conserver chaque sortie, le code de retour et la chaîne ; `0` indique succès, `1` échec et `2` avertissement. Examiner aussi l'EKU et l'identité de la signature Microsoft selon sa [procédure de validation](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-validate). `/kp` vérifie la politique noyau et `/c` force le catalogue indiqué pour le fichier ; voir [SignTool WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/signtool). Ces vérifications ne modifient pas le magasin de pilotes ; la validation de chaîne peut chercher des données réseau et dépend des informations de confiance et de révocation disponibles. Sur une machine isolée, un résultat ne démontre pas une vérification actuelle de révocation si les données nécessaires manquent. Refaire la vérification dans le contexte de la cible autorisée ; aucun contournement en cas d'échec.

## Conditions de la recette

Inventorier avant demande d'exécution : paquet final signé et empreintes, versions des outils et cibles, compte et signature, deux VM distinctes avec UUID, édition/build/licence, ressources et checkpoints, deux segments privés séparés, serveur de laboratoire et absence de chemin direct. Définir pour chaque cible le retour arrière par UUID, identifiant PnP et paquet exact ; vérifier l'intégrité des autres cartes après suppression ciblée ou restauration du checkpoint. La [matrice de recette](../../../lab/evidence/phase10-prep/QUALIFICATION-PAQUET-RECETTE.md) détaille les preuves PnP, MAC, ARP, ICMP, TCP/UDP et isolation attendues. La note de cette matrice sur le préprovisionnement `NetworkAddress` décrit l'ancien mécanisme 10A : la persistance de l'identité 10B reste elle-même à vérifier réellement.

Les deux VM de recette, leur serveur, les licences, le paquet signé et les checkpoints ne sont pas établis. Leur création ou démarrage exige l'autorisation préalable demandée par l'utilisateur ; l'installation ou le chargement exige ensuite son autorisation distincte après présentation du paquet signé, des cibles et du retour arrière. Aucun essai Windows n'est revendiqué.
