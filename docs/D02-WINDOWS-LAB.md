# D02 — Adaptateurs Windows et paquet de laboratoire `LAB_ONLY`

## Phase 6 — blocage externe maintenu

La recherche ciblée n'a trouvé ni média EWDK 26100.6584 officiellement obtenu, ni VM Windows de construction isolée, ni MSVC/WDK sur l'hôte de travail RDC-07. La chaîne proposée et le garde-fou interdisant l'exécution sur RDC-07 restent dans [EWDK-VM-LAB.md](../windows/driver/EWDK-VM-LAB.md). **Aucune compilation WDK réelle n'a eu lieu** ; aucun SYS/INF/CAT validé, signature ou adaptateur n'existe. La mise à disposition par l'utilisateur du média accepté et de la VM est une dépendance externe. Toute installation ultérieure du pilote demanderait une autorisation explicite distincte et un plan de retour arrière vérifié.

Le chantier a composé en code expérimental RX à copie, filtre OID et état pause, et ajouté un dixième banc avec faux NDIS ; [RESULTATS.md](../windows/driver/tests/RESULTATS.md) consigne GCC/ASan/UBSan au vert. La complétion de pause en course avec une réception, les callbacks réels, OID obligatoires, TX/RX et IPC noyau doivent encore être reliés et validés sous WDK. L'initialisation reste volontairement fermée : aucun résultat de ces stubs ne démontre un miniport fonctionnel.

## Phase 5 — dépendance de construction non levée

L'hôte de travail identifié est `RDC-07` ; aucun compilateur MSVC, MSBuild ou WDK n'y a été détecté. Le [protocole de construction en VM isolée](../windows/driver/EWDK-VM-LAB.md) retient EWDK 26100.6584 et VS 2022 Build Tools 17.14, avec vérification des versions et empreintes. Microsoft place le téléchargement EWDK derrière l'acceptation de ses conditions ; aucun média accepté ni VM Windows de construction isolée n'ont été fournis à ce stade. Les scripts refusent RDC-07 et l'absence de la chaîne. **Aucune compilation WDK réelle n'est revendiquée.**

Les sources phase 5 préparent des ressources par instance, une partie des OID, l'admission TX, une indication RX expérimentale, des attributs Ethernet, un modèle de cycle et un candidat INX ; les [tests C avec faux NDIS](../windows/driver/tests/RESULTATS.md) passent sous GCC avec ASan/UBSan. L'initialisation du miniport échoue encore volontairement : callbacks de cycle de vie et datapath complets, OID obligatoires, IPC noyau, INF vérifié, CAT/SYS et signature restent à réaliser. Un test de stub n'est pas une compilation du pilote. Le [script de vérification EWDK](../windows/driver/verify-ewdk-vm.ps1) est préparé mais n'a pas été exécuté avec un WDK. Toute installation de pilote dans une VM de laboratoire demandera une autorisation explicite distincte et un retour arrière précis ; aucune installation sur RDC-07 ou HOME.BZH.

## Complément phase 4 — état au 31 octobre 2026

Les [tests de file et modèles utilisateur](../windows/driver/tests/RESULTATS.md) passent sous Clang Windows. Une file expérimentale avec mémoire non paginée et copie de `NET_BUFFER` est présente dans le projet WDK et a été testée contre un faux `ndis.h` sous WSL avec ASan/UBSan, y compris 20 000 trames concurrentes. Ces stubs ne vérifient ni les véritables verrous/MDL/IRQL, ni le cycle PnP. Le [contrat IPC exploratoire](../windows/driver/IPC-LAB.md) reste du code utilisateur ; aucun chemin IPC noyau n'est branché.

Le script de construction diagnostique les outils locaux, mais **MSVC et WDK n'ont pas été trouvés**. Le squelette refuse toujours l'initialisation ; TX/RX NDIS, OID, paquet INF/CAT/SYS, signature et deux adaptateurs dans Windows restent non développés ou non compilés. Le livrable « paquet compilable et tests statiques WDK » n'est pas atteint. Aucune installation de pilote n'a été tentée. La procédure de VM et de retour arrière ci-dessous reste une proposition, soumise à l'autorisation explicite avant exécution.

**31 octobre 2026 — état : conception et script de construction préparés ; aucun pilote NDIS compilé, signé, installé ou chargé ; aucune carte créée.** Le squelette échoue volontairement à l'initialisation. Les fonctions D02/D03, le transfert de trames et le provisionnement multi-instance ne sont pas développés. Ce document décrit une cible, pas une preuve de fonctionnement.

## Environnement et construction

Les recherches en lecture seule n'ont trouvé ni `cl.exe`, `msbuild.exe`, `inf2cat.exe` ni `signtool.exe` dans le PATH, ni `vswhere.exe` et Windows Kits 10 à leur emplacement usuel. Une installation à un emplacement non standard n'est pas exclue. `clang` llvm-mingw retrouvé sous le répertoire temporaire compile uniquement le modèle C utilisateur. Les tests existants de file FIFO réussissent le 31 octobre 2026 ; ils ne compilent pas le pilote ni ne prouvent concurrence, IRQL, NDIS ou trafic.

Pour une machine de construction dédiée, retenir pour cet essai la combinaison Microsoft référencée Visual Studio 2022 + SDK et WDK **26100.6584**, x64 ; le numéro de plateforme MSBuild `10.0.26100.0` est distinct du numéro complet de publication. Vérifier la disponibilité et les composants C++ requis ainsi que l'extension WDK selon les instructions et problèmes connus de la version choisie. Les kits SDK/WDK doivent avoir des numéros de build correspondants. Consigner versions exactes des installateurs, leur provenance et leurs empreintes, la version de Visual Studio, MSVC, le commit et la version Windows. Ne pas utiliser un kit ancien non pris en charge simplement parce que ses en-têtes sont présents. Microsoft propose également l'EWDK ; son utilisation avec ce projet reste à vérifier.

Depuis une invite développeur x64 convenablement configurée, à la racine du dépôt :

```powershell
.\windows\driver\build-lab.ps1 -Configuration Debug
```

Le script vérifie la présence dans le PATH de MSBuild et de MSVC, affiche leurs versions et appelle le projet pour `Debug|x64` ou `Release|x64`. **La compilation n'a pas été exécutée** : la configuration du projet, la présence effective du WDK, les liaisons et les avertissements restent à valider. Le test négatif du script a confirmé son échec explicite en l'absence des outils. Archiver le journal complet, l'identité de la chaîne et les empreintes des sorties ; un `.sys` éventuel ne valide ni le pilote, ni sa signature, ni son fonctionnement. Le script ne construit pas de paquet INF/CAT et ne déclenche aucune installation.

Sources Microsoft : [kits WDK pris en charge](https://learn.microsoft.com/en-us/windows-hardware/drivers/other-wdk-downloads), [installation et correspondance SDK/WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk), [problèmes WDK connus](https://learn.microsoft.com/en-us/windows-hardware/drivers/wdk-known-issues).

## Conception multi-instance à implémenter

1. Prévoir un contexte propre à chaque instance PnP, associé au handle NDIS, alloué et détruit selon son cycle de vie. Chaque contexte possède ses compteurs et ses files bornées TX/RX. Aucun pointeur ne doit survivre à l'arrêt ; synchronisation, IRQL, annulations et complétions uniques exigent une revue et des tests WDK. Le modèle de file utilisateur n'est pas utilisable tel quel dans le noyau.
2. Concevoir un INF et un provisionneur à liste fermée pour des périphériques logiciels root-enumerated. Faire attribuer les GUID d'interface par Windows ; enregistrer et retrouver l'identité exacte de chaque instance. Les règles de persistance lors de suppression/recréation restent à définir et tester. Ne sélectionner ni supprimer une carte physique ou tierce par son seul nom.
3. Définir une MAC locale unicast persistante par instance, avec détection des collisions, stockage sécurisé et comportement de remplacement explicite. L'algorithme et sa résistance aux collisions ne sont pas choisis. Les interfaces ne doivent pas communiquer entre elles sans politique et datapath explicitement développés.
4. Définir un contrat IPC versionné, limité aux opérations prévues, protégé par ACL et vérifications serveur, avec longueurs bornées, droits, quotas, audit sans trames ni secrets et arrêt sûr. Les callbacks NDIS doivent fournir attributs Ethernet, OID, lifecycle pause/restart/halt, TX par `NET_BUFFER_LIST`/MDL et retour RX corrects. Ni cette interface, ni ces files, ni les callbacks fonctionnels ne sont livrés.

Références : [exemple Microsoft de miniport virtuel](https://learn.microsoft.com/en-us/samples/microsoft/windows-driver-samples/ndis-virtual-miniport-driver/), [attributs de miniport](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsetminiportattributes), [complétion des envois](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete). L'exemple Microsoft n'a pas été intégré ; sa licence doit être examinée avant toute réutilisation.

## Futur paquet et signature

Aucun INF installable, catalogue, SYS compilé ou certificat n'est fourni. Après implémentation et revue, constituer une version figée : sources et dépendances tracées, SYS/PDB, INF propre à l'architecture et aux cibles, catalogue issu des outils WDK, journaux d'analyse, tests, SBOM et empreintes. Vérifier le paquet et les versions cibles avant toute signature ; conserver clés et opérations de signature sous contrôle séparé. Ne pas intégrer de certificat client ou de configuration de production.

La [documentation Microsoft des signatures](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings) distingue signature d'attestation, préproduction et qualification HLK. La préproduction nécessite des machines explicitement provisionnées et un accès partenaire applicable ; elle peut permettre des essais avec Secure Boot actif mais ne signifie pas confiance sur les machines courantes. L'attestation ne suffit pas au chemin Windows Server indiqué par Microsoft ; définir et vérifier la soumission HLK et la politique effective pour chaque cible. Aucune signature ni qualification n'est acquise. Ne pas désactiver Secure Boot, HVCI, pare-feu ou protections de signature.

## Protocole de preuve et retour arrière — non exécutés

Avant essai, obtenir l'autorisation explicite d'installation sur une VM de laboratoire identifiée, isolée de HOME.BZH et de tout bridge physique ; vérifier la politique de signature, l'OS, Secure Boot, HVCI, l'instantané restaurable et l'inventaire initial des adaptateurs et paquets. Si la chaîne de confiance autorisée manque, arrêter l'essai.

Après autorisation et seulement avec un paquet vérifié : créer deux instances distinctes, relever leurs identifiants exacts, GUID, MAC et états via les outils Windows, vérifier leur indépendance, leur persistance après redémarrage et l'absence de modification d'autres NIC. Tester trames et isolation, files pleines, tampons invalides, annulation, arrêt et redémarrage sous charge, puis Driver Verifier et HLK appropriés en VM dédiée. Aucune de ces validations n'a été réalisée.

Retour arrière préparatoire : arrêter le service de labo, identifier par identifiants exacts les seules instances et le paquet Kermaria, retirer ceux-ci avec la procédure validée pour le paquet, comparer à l'inventaire initial et restaurer l'instantané si nécessaire. Le retrait, la restauration et leur non-perturbation restent à tester avant tout changement réel. Ne jamais appliquer cette procédure à HOME.BZH sans approbation et plan distincts.
