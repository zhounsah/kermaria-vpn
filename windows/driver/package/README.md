# Paquet du pilote — LAB_ONLY

`KermariaVpnLab.inx` décrit un adaptateur Ethernet virtuel racine x64, identifié par `ROOT\KERMARIAVPNLAB`, sans bridge physique. Son commentaire selon lequel l'initialisation échoue systématiquement est périmé : le code 10B acquiert une identité MAC persistante, mais aucune initialisation par NDIS n'a été observée. L'INX est conservé intact pour préserver l'identité de la preuve ; toute correction impose une nouvelle validation de l'INF.

Le [build WDK intégré](../../../lab/evidence/phase10c-wdk/candidate-bridge-26/README.md) porte sur `a0462a2` et réussit Debug/Release/InfVerif pour les variantes standard et candidate. Le [paquet standard correspondant](../../../lab/evidence/phase10c-packaging/standard-bridge-26/README.md) assemble l'INF et le SYS Release standard exact de ce build : Inf2Cat `/nocat` et la génération pour `10_GE_X64,Server2025_X64` ont réussi ; l'extraction du CAB brouillon confirme ses quatre membres. CAT, SYS et CAB sont **non signés** et les binaires restent dans la VM. Le standard refuse toujours les données TX/RX : sa signature éventuelle ne fournirait pas un tunnel. Le candidat a un nom de SYS distinct, sans paquet installable, et ses durées de vie et résolveurs restent à qualifier. Toute modification du SYS ou de l'INF impose un nouveau paquet.

Le [résumé machine 10B](../../../lab/evidence/phase10b-packaging/inf2cat-dff4732/summary.json) consigne les empreintes et les codes de retour. Le contrôle local ci-dessous vérifie seulement des littéraux et la présence de sources, pas la sémantique INF ni la signabilité :

```powershell
& .\windows\driver\package\tester-coherence-lab.ps1
& .\windows\driver\package\tester-coherence-lab.ps1 -Inx .\windows\driver\package\tests\incoherent-sys.inx
```

Le premier doit réussir et le second échouer. Le 1er novembre 2026, ces résultats ont été observés : 15 sources trouvées et fixture refusée sur `BinaryCopy`.

Le lanceur de packaging `invoke-inf2cat-memory-lab.ps1` exige un résumé de build contenant les empreintes INF relevées avant et après InfVerif, ainsi que leur égalité avec le fichier actuel et sa copie dans le paquet. Les résumés historiques sans ces champs restent des preuves de leur campagne mais ne sont pas acceptés pour un nouveau packaging par ce lanceur : refaire un build pour obtenir une preuve attribuable.

Le [précontrôle en lecture seule](verifier-paquet-lecture-seule.ps1) exige les SHA-256 INF/SYS/CAT issus d'une provenance vérifiée, refuse tout fichier candidat ou objet `.obj`, et vérifie les références standard de l'INF. Avec un `signtool.exe` explicite à signature Authenticode valide et une version cible, il contrôle séparément la politique noyau `/kp` et la version cible `/o`, puis relève les codes et sorties. Exemple pour un dossier et des empreintes **à remplacer par les valeurs vérifiées** :

```powershell
.\windows\driver\package\verifier-paquet-lecture-seule.ps1 -PackageDirectory $packagePath -ExpectedInfSha256 $infHash -ExpectedSysSha256 $sysHash -ExpectedCatSha256 $catHash -SignToolPath $signToolPath -TargetVersion '2:10.0.26100'
```

Sans SignTool et version cible, la vérification de signature est marquée `NON_EXECUTEE`. Avec SignTool, chaque code autre que 0 est un échec, y compris le code 2 d'avertissement. Le script ne prouve pas l'origine Microsoft ni la portée complète de la signature ; l'opérateur doit contrôler la provenance de SignTool, la chaîne et l'EKU, ainsi que les données de révocation disponibles. Il ne crée ni ne modifie de magasin de pilotes ; la vérification de chaîne peut consulter le réseau. Son résultat conserve toujours `Qualification=NON_ETABLIE` et ne remplace ni qualification HLK ni acceptation effective sur cible.

Le précontrôle affiche également les OID EKU du signataire renvoyé par `Get-AuthenticodeSignature` et un indicateur d'attestation. `ATTESTATION_EKU_OBSERVE` signale l'OID `1.3.6.1.4.1.311.10.3.5.1` : la voie Server 2025 exige une autre qualification. `ATTESTATION_EKU_NON_OBSERVE` n'établit pas une certification HLK ; un signataire absent ou un EKU non lisible reste indéterminé. Cette lecture porte sur le signataire renvoyé par Windows et ne contrôle pas à elle seule tous les signataires éventuels, la chaîne Microsoft ou la cible. Voir la [méthode Microsoft de contrôle de l'EKU](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-validate). Le décodage et les indicateurs sont testés sur EKU synthétiques, sans catalogue réellement signé.

Le 1er novembre, le banc [avec fichiers fictifs](tests/verifier-paquet-lecture-seule.test.ps1) a confirmé les refus d'empreinte incohérente, de candidat, d'objet et de SYS supplémentaire. Dans la VM WDK, le précontrôle sur le paquet standard `a0462a2` a retrouvé les trois empreintes et le catalogue `NotSigned` ; les cinq vérifications SignTool ont échoué avec `No signature found`, comme attendu. Aucune signature valide n'était disponible pour tester le cas positif. Les cinq vérifications restent nécessaires sur le paquet signé retourné, avec la version exacte de chaque cible.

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
