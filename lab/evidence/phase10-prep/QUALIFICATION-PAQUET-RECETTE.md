# Qualification du paquet et recette Windows — LAB_ONLY

**Préparation uniquement.** La preuve plus récente [10B](../phase10b-packaging/README.md) porte sur `dff4732` : builds Debug/Release et InfVerif réussis, puis Inf2Cat réussi sur le SYS Release correspondant pour `10_GE_X64,Server2025_X64`. Le CAT et le SYS sont non signés ; aucun binaire n'a été exporté. Toute modification ultérieure exige une nouvelle compilation et une nouvelle preuve. Aucun pilote n'a été installé ou chargé, et aucune initialisation réelle n'a été observée. Le mécanisme 10B lit ou crée une [identité privée par instance](IDENTITE-10B.md) ; sa persistance et son unicité entre clones restent à vérifier.

## Contrat du paquet à revalider

Le projet produit `KermariaVpnLabScaffold.sys` et le candidat INX référence ce même nom pour `CopyFiles`, `SourceDisksFiles` et `ServiceBinary`. Le matériel déclaré est `ROOT\KERMARIAVPNLAB`, le service est `KermariaVpnLab`, `Characteristics=0x1` déclare une carte virtuelle ; `ExcludeFromSelect` n'est pas une preuve d'impossibilité d'installation. La décoration de cible `NTamd64.10.0...25319`, les interfaces NDIS, les propriétés, le mode d'énumération racine et les liaisons réseau demandent validation sur les versions exactes de Windows visées. Deux instances attendues ne sont pas démontrées par un seul Hardware ID. Le projet ne construit pas de paquet depuis l'INX ; le nom du catalogue ne prouve pas son existence.

`tester-coherence-lab.ps1` vérifie seulement quelques littéraux et l'existence des sources du projet ; il ne parse pas les sections INF, ne détermine pas l'ordre ou l'unicité des directives et ne remplace ni InfVerif, ni le WDK, ni la signature. Exécuter depuis le dépôt :

```powershell
& .\windows\driver\package\tester-coherence-lab.ps1
& .\windows\driver\package\tester-coherence-lab.ps1 -Inx .\windows\driver\package\tests\incoherent-sys.inx
```

La première commande doit réussir et la seconde échouer : la fixture remplace volontairement le nom du SYS. Ne jamais utiliser la fixture pour fabriquer un paquet.

## Plan catalogue et signature, sans exécution

1. Recompiler les sources retenues dans la VM WDK isolée en Debug et Release ; archiver versions, source/commit et empreintes, commande et diagnostics. Ne pas confondre l'ancien SYS et les sources actuelles. Examiner la provenance, les ACL et l'intégrité des fichiers à chaque transfert.
2. Créer dans une zone de travail lab à accès restreint un répertoire contenant le véritable INF et le SYS correspondant ; définir versions et dates via le processus WDK, vérifier le contenu et exécuter InfVerif approprié. Déterminer les identifiants `/os` effectivement pris en charge par l'Inf2Cat installé pour chaque cible. Archiver la commande et les sorties. Inf2Cat vérifie la signabilité et produit un **catalogue non signé** : cela ne prouve pas le chargement. [Microsoft : création du catalogue](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/creating-a-catalog-file-for-a-pnp-driver-package).
3. Choisir et confirmer avec Microsoft la voie applicable à la version Windows 11, au pilote et au contexte lab. Les voies Microsoft incluent attestation et certification ; leurs conditions et usages diffèrent. La voie de préproduction peut avoir des conditions d'accès particulières ; aucune n'est présumée disponible. Vérifier notamment l'inscription, le certificat requis et les exigences de soumission sans créer de compte ni acheter de certificat. [Options de signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings), [attestation](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-attestation).
4. Une fois la signature autorisée et réalisée séparément, archiver les empreintes des fichiers finaux, la chaîne de signature et le résultat de vérification du CAT **et de l'appartenance de chaque fichier au CAT** avec les outils WDK et la politique adaptée ; un simple `Get-AuthenticodeSignature` du SYS ne prouve pas sa couverture par le catalogue. Voir [vérification de signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature). Refaire ces contrôles après transfert ; toute modification du contenu exige un nouveau catalogue et une nouvelle signature.
5. Sur chaque VM cible uniquement après autorisation distincte, relever les protections et vérifier l'acceptation effective. Signature acceptée, HVCI opérationnel et test de fonctionnement sont trois preuves distinctes. Conserver Secure Boot, vTPM et HVCI ; ne pas activer de mode de test ni installer de certificat de confiance pour contourner cette exigence. La [compatibilité HVCI](https://learn.microsoft.com/en-us/windows-hardware/test/hlk/testref/driver-compatibility-with-device-guard) requiert des tests spécifiques. Aucun droit commercial ou qualification HLK n'est affirmé.

## Recette future sur deux VM

**Identité à vérifier :** la note [NETWORKADDRESS-BLOCAGE.md](NETWORKADDRESS-BLOCAGE.md) décrit l'ancien mécanisme 10A ; le mécanisme privé 10B a remplacé ce préprovisionnement. Ses garanties réelles sur les instances, redémarrages et clones restent à vérifier selon [IDENTITE-10B.md](IDENTITE-10B.md), après autorisation d'installation distincte.

Préconditions : deux VM identifiées par UUID, checkpoint cohérent, Windows et licence établis, deux vSwitch Private distincts et serveur lab relié aux deux, aucune voie directe entre A et B ; attestations réseau, routes et captures avant/après selon la topologie de référence. À ce jour les deux VM et leur serveur lab restent à préparer et identifier ; ne pas utiliser la VM WDK comme cible. Avant installation, soumettre les UUID, l'INF/SYS/CAT exact, les empreintes, l'identité PnP et le rollback à l'utilisateur et attendre son accord explicite distinct.

Après accord seulement, relever au minimum les preuves suivantes, avec heure et résultat attendu/obtenu ; tout essai non réalisable est `NON EXÉCUTÉ` :

| Domaine | Preuve et cas dégradés |
|---|---|
| PnP et identité | Sur chaque VM, deux instances distinctes, InstanceId, GUID d'interface, MAC locale unique, MTU, état, version et PublishedName ; inventaire avant/après et après redémarrage. Échec de création, retrait ciblé d'une instance sans affecter l'autre ni les autres NIC. |
| OID | Requêtes NDIS pertinentes par outil adapté et traçage contrôlé : liste d'OID, état de liaison, adresses permanente/courante, MTU et filtre de paquets ; requêtes inconnues, tampon trop petit, longueurs exactes, compteurs écrits/nécessaires, absence d'écrasement mémoire. `Get-NetAdapter` seul ne démontre pas toutes les réponses OID. |
| Isolation et contrôle | Attachments/UUID, routes et absence de bridge ; test de contrôle direct négatif interprété avec la topologie. Captures sur chaque segment et vérification qu'aucune trame de données ne contourne le tunnel ; pas de bridge physique. |
| ARP et ICMP | Sur adresses VPN lab seulement, ARP OS réel, tables voisins et PCAP ; `ping -n 3` A→B puis B→A, chacun 3/3. Une trame injectée par un banc n'est pas un ping Windows. |
| TCP et UDP | Échanges applicatifs bidirectionnels de données identifiées, captures et compteurs aux frontières, pertes/échecs observés. Les paquets chiffrés du contrôle QUIC ne prouvent pas seuls leur contenu. |
| Refus et reprise | Refus autre organisation, expiration/révocation, arrêt brutal service, reprise, saturation bornée et absence de faux état connecté ; comparer résultats et compteurs sans journaux de secrets ni trames. |
| Nettoyage | Retirer les seuls objets identifiés et vérifier l'intégrité des autres cartes ; si échec, restauration du checkpoint de la VM concernée et contrôle de la connectivité isolée. Appliquer le rollback détaillé du README. |

Ne jamais inventer de commandes d'installation/retrait ni d'identifiants à partir de noms partiels. L'existence de l'outil, les droits, le paquet et le support du chemin de données doivent être démontrés avant chaque étape.
