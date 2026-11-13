# Stockage Hyper-V Kermaria DEV — 7 novembre 2026

Hôte interrogé explicitement : `KERMARIA-SRV-01.home.bzh`. Relevés initiaux vers 02 h 01–02 h 05 et contrôle final à 02 h 31, heure de Paris. Les tableaux initiaux ci-dessous servent de référence avant migration ; les résultats actuels figurent dans cette section.

## Complément serveur DEV — vers 07 h 04

Un **nouvel export de l'état courant** de `KVP-P10-SERVER`, postérieur au déploiement de la console et à la création de sa clé ECDSA machine, a été créé sous `F:\KermariaVPN\Recovery\20261107\KVP-P10-SERVER-CURRENT-20261107`. Ses quatre disques VHDX/AVHDX passent `Test-VHD` et leur chaîne possède tous ses parents. L'ancien export, antérieur à cette clé, n'a pas servi à cette qualification.

L'export neuf a été importé en copie avec nouvel ID `9a4b20cb-4bd9-47cd-97a0-e89703e119af` sous `F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-SERVER-CURRENT-VERIFY-20261107`. Les deux cartes ont été déconnectées avant démarrage ; les quatre disques de la chaîne importée passent `Test-VHD` et les trois checkpoints sont présents. La copie a démarré depuis l'état sauvegardé, puis a été arrêtée proprement et redémarrée depuis `Off`. Après ce démarrage à froid, pulsation `OK`, vTPM prêt et clé privée ECDSA de métadonnées LAB (certificat public SHA-256 `83662aa541e23d43aeb59e5333976514318b6dda3695efd44f5735713e0ac601`) utilisable : un défi aléatoire signé en mémoire a été vérifié avec la clé publique, sans exporter défi, signature ou secret. Le service `KermariaVpnControlApiLab`, manuel, a été démarré sur cette copie hors réseau ; son seul listener était `127.0.0.1:5088` sous son PID et la page Web a répondu `200`. La copie a ensuite été arrêtée et reste déconnectée sur F: comme recours ; elle ne constitue pas une sauvegarde indépendante de F:.

Après ce test, la VM originale `KVP-P10-SERVER` (ID `c31f4734-7a60-4851-8925-a4c70175a0e1`) a été déplacée **en ligne** de `D:\VMs\KVP-P10-SERVER\KVP-P10-SERVER` vers `F:\KermariaVPN\VM\KVP-P10-SERVER` avec `Move-VMStorage` sur l'hôte explicite. Son ID, l'état `Running`, les trois checkpoints, les deux commutateurs de type `Private`, le vTPM et la pulsation `OK` sont conservés. Configuration, checkpoints, pagination et chaîne VHDX/AVHDX active pointent vers F:. Dans l'invité original, le vTPM est prêt et le défi ECDSA est vérifié ; le service installé de source `508d822` est `Running`, avec pour seule écoute `127.0.0.1:5088`, et la page locale répond `200`. **L'originale n'a pas été redémarrée à froid** afin de ne pas interrompre le service DEV ; le démarrage à froid prouvé porte sur la copie restaurée. Le dossier D: conserve deux anciens exécutables LAB_ONLY non déplacés. Entre le contrôle WDK et ce contrôle, le libre global D: a augmenté de 23 256 100 864 octets, variation qui peut inclure d'autres activités.

Les cinq VM DEV initialement candidates sur D: ont donc maintenant leurs fichiers Hyper-V actifs sur F:. Les deux copies de récupération supplémentaires et leurs exports restent sur F: ; aucun dossier historique ou ambigu n'a été supprimé. Les déplacements ne qualifient ni l'identité mTLS client, ni la distribution d'ordres, ni le tunnel VPN.

## Complément WDK — vers 06 h 54

`KVP-WDK-BUILD-LAB` (ID Hyper-V `e44d8b9f-0649-47e4-be63-065f9a761631`) a été déplacée **en ligne** de `D:\VMs\KVP-WDK-BUILD-LAB\KVP-WDK-BUILD-LAB` vers `F:\KermariaVPN\VM\KVP-WDK-BUILD-LAB` avec `Move-VMStorage` sur `KERMARIA-SRV-01.home.bzh`. Avant le déplacement, le VHDX de l'export distinct sur F: passait `Test-VHD`, le volume F: était `Healthy` avec 4 169 535 397 888 octets libres, la destination était absente, et aucun processus `MSBuild`, `cl`, `link`, `Inf2Cat` ou `signtool` n'était observé dans l'invité original. Ce relevé ponctuel ne prouve pas l'absence de toute activité utilisateur.

La récupération de l'export a été testée avant la migration par import **en copie avec nouvel ID**, sous `F:\KermariaVPN\Recovery\Restores-20261107\KVP-WDK-BUILD-LAB-VERIFY-20261107` : copie `ca1dbc90-9b46-4751-b053-54bd1722c270`, VHDX importé valide, carte déconnectée avant démarrage. La copie a démarré depuis l'état sauvegardé avec pulsation `OK`, puis a été arrêtée proprement et redémarrée depuis `Off` avec pulsation `OK`. Après ce démarrage à froid, le vTPM était prêt ; une signature RSA d'un défi aléatoire en mémoire avec la clé privée du certificat LAB `2703A88BAE3B08D14161EF48D818B35186D0630B` a été vérifiée avec sa clé publique. Ni le défi, ni la signature, ni la clé privée n'ont été exportés. La copie est finalement `Off`, déconnectée, et conservée sur F: comme recours ; elle n'est pas une sauvegarde indépendante du volume F:.

Après `Move-VMStorage`, l'originale conserve son ID, son état `Running` et son commutateur privé `vSwitch-KVP-WDK-LAB`. Configuration, checkpoints, pagination et VHDX actif pointent vers F:. `Get-VHD` montre un disque dynamique sans parent ; la pulsation est `OK`, le vTPM invité est prêt, et le même test de signature locale réussit dans l'originale. **L'originale n'a pas été redémarrée à froid** : une session console était active au relevé, malgré l'absence des processus de build cités. Le démarrage à froid prouvé porte sur la copie restaurée. Le dossier source `D:\VMs\KVP-WDK-BUILD-LAB` contient encore 371 fichiers de sources, logs et artefacts historiques ; ils n'ont pas été déplacés ni supprimés avec le VHDX. Le libre global de D: est passé de 497 835 929 600 octets au contrôle précédent à 523 379 453 952 octets, soit +25 543 524 352 octets ; cette variation peut inclure d'autres activités et n'est pas une mesure exacte de l'effet du seul déplacement.

## Copie distincte pour qualification MSI — 02 h 41

À la demande explicite, une nouvelle copie a été importée avec `Import-VM -Copy -GenerateNewId` depuis l'export de `KVP-P10-NDIS-QUAL-01`, sans modification des trois copies de restauration précédentes ni de la VM RC2 dont une opération avait été refusée.

- Nom : `KVP-RC2-MSI-QUAL-CLONE-20261107` ; ID Hyper-V `a7dc1752-04e2-4854-9e35-e293e7ba4345`.
- Configuration et checkpoints : `F:\KermariaVPN\VM\KVP-RC2-MSI-QUAL-CLONE-20261107` ; disques sous son sous-dossier `Disks`. L'AVHDX actif est `KVP-P10-NDIS-QUAL-01_C95F8E18-E982-4149-9D53-DC577AB1B1B3.avhdx` ; ses quatre parents existent tous dans ce même sous-dossier.
- Deux cartes Hyper-V, `Network Adapter` et `KVP-P10D-QUIC-A`, déconnectées avant la première reprise et toujours sans commutateur au contrôle final.
- Baseline à l'état arrêté : `BASELINE-RC2-MSI-QUAL-20261107`, ID `9c5f31c6-3e5d-42ce-8866-7644a0ddfd20`. La commande de création a produit une erreur lors de la lecture immédiate avec un objet VM périmé ; une nouvelle lecture Hyper-V a confirmé la présence du checkpoint par nom et ID. Aucun second checkpoint n'a été lancé. La copie conserve aussi les trois checkpoints importés.
- Démarrage depuis l'état `Off` après création de la baseline : `Running`, fonctionnement normal et pulsation `OK` à 02 h 41. Accès invité PowerShell Direct confirmé après démarrage.
- Relevé invité réel : `Kermaria VPN Ethernet LAB_ONLY`, classe `Net`, PnP `OK`, version pilote `0.0.1.4`, INF `oem1.inf`, instance `ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}`. Le nom Windows invité est celui de QUAL, `KVP-P10-NDISQ1`.

La copie est un instantané de QUAL, avec son identité Windows, ses configurations, services, certificats et logiciels existants ; elle n'est pas une installation Windows vierge. Aucun pilote ou service n'a été installé, supprimé ou reconfiguré pendant cette préparation. Ses cartes déconnectées empêchent toute communication via les commutateurs Hyper-V tant que cet état est conservé ; une recette de mise à jour réseau nécessite une conception et une autorisation distinctes pour une connectivité de laboratoire. **Après cette préparation**, le nouveau checkpoint a été restauré une fois et l'identité de la VM, le miniport, les cartes déconnectées et la pulsation ont été revérifiés ; voir [la recette MSI](RC2_REPRISE_20261107.md). Les essais MSI et helper ont ensuite modifié uniquement cette copie.

## Résultats de la reprise

Trois VM DEV ont été déplacées en ligne au moyen de `Move-VMStorage`. Pour chacune, un export Hyper-V a précédé le déplacement : l'événement VMMS 18303 confirme son achèvement, les VHDX/AVHDX exportés passent `Test-VHD`, leurs parents sont internes à l'export et `Compare-VM -Copy -GenerateNewId` n'a signalé aucune incompatibilité. Ces exports se trouvent sous `F:\KermariaVPN\Recovery\20261107\<nom-VM>`.

| VM | ID Hyper-V conservé | Destination | Disques actifs et checkpoints | Réseau / état final |
|---|---|---|---|---|
| `KVP-P10-CLIENT-B` | `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | `F:\KermariaVPN\VM\KVP-P10-CLIENT-B` | 2 disques sur F:, 1 checkpoint conservé | `vSwitch-KVP-P10-B`, MAC `00155D00D449`, Running, pulsation OK |
| `KVP-P10-NDIS-QUAL-01` | `40900de7-8bf6-434e-8575-e626c52ecd14` | `F:\KermariaVPN\VM\KVP-P10-NDIS-QUAL-01` | 4 disques sur F:, 3 checkpoints conservés | switches privés QUAL et TEST, MAC `00155D00D44C` / `00155D00D44D`, Running, pulsation OK |
| `KVP-P10-NDIS-TEST-01` | `d581af1b-7270-4374-a5db-fe4f71283374` | `F:\KermariaVPN\VM\KVP-P10-NDIS-TEST-01` | 5 disques sur F:, 4 checkpoints conservés | `vSwitch-KVP-P10-NDIS-TEST`, MAC `00155D00D446`, Running, pulsation OK |

Les chemins de configuration, checkpoints et pagination pointent également vers les destinations F:. Les VM originales sont restées allumées pendant leur déplacement. La présence et la chaîne des VHDX ont été contrôlées par `Get-VHD` ; les disques actifs n'ont pas été soumis à `Test-VHD` pendant leur utilisation.

Après les essais de restauration, `KVP-P10-NDIS-TEST-01` et `KVP-P10-NDIS-QUAL-01` ont chacune reçu un arrêt invité normal `Stop-VM`, puis un démarrage depuis l'état `Off` avec `Start-VM`. Les deux sont revenues `Running`, pulsation `OK`, avec mêmes ID, chaînes sur F:, checkpoints et commutateurs privés. Ces redémarrages ont été engagés avant la consigne complémentaire exigeant de prouver l'absence de campagne ou session active ; cette absence n'avait pas été démontrée et l'effet éventuel sur une activité invitée n'a pas été vérifié. `KVP-P10-CLIENT-B` est restée en marche : **son démarrage à froid après migration n'est pas vérifié**, l'absence de campagne ou session active n'ayant pas été établie. Une copie restaurée a toutefois repris hors réseau avec pulsation `OK`.

Après migration et après le complément de coordination, des essais de restauration ont été effectués sur des copies Hyper-V importées avec de nouveaux ID, sans modifier les originales. Les cartes réseau des copies ont été déconnectées avant la reprise. Chaque copie a repris l'état sauvegardé de l'export, a atteint `Running` avec pulsation `OK`, puis a été remise en état `Saved` ; aucune n'a été supprimée :

| Copie isolée | ID de copie | Stockage de la copie |
|---|---|---|
| `KVP-P10-CLIENT-B-RESTORE-20261107` | `36d1f9fc-226d-4acd-aa41-b363e176eb66` | `F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-CLIENT-B` |
| `KVP-P10-NDIS-QUAL-RESTORE-20261107` | `c89338f6-9e5d-4aed-98a8-cd76658419e7` | `F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-NDIS-QUAL-01` |
| `KVP-P10-NDIS-TEST-RESTORE-20261107` | `34a50c6f-d3f2-47f5-baa6-ee67d8cae89e` | `F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-NDIS-TEST-01` |

Ces essais prouvent l'import et la reprise isolée des copies sur cet hôte. Ils ne prouvent ni un démarrage à froid des copies ni une restauration indépendante du volume F: ou de son hôte. Les restaurations ont été réalisées **après**, et non avant, les migrations ; les contrôles préalables étaient l'export, `Test-VHD` et `Compare-VM`.

À 02 h 31, `KVP-WDK-BUILD-LAB` était restée sur D:. Son export avait réussi, son VHDX passait `Test-VHD` et `Compare-VM` ne signalait pas d'incompatibilité. La première garde d'import avait refusé un répertoire cible déjà créé par `Compare-VM` ; cette tentative fut arrêtée sans suppression. Le complément ci-dessus relate l'import d'essai ultérieur sous un **autre chemin neuf**, la preuve d'accès à la clé sur la copie et la migration ensuite réussie.

À 02 h 31, `KVP-P10-SERVER` était restée sur D: pendant le déploiement de l'agent C. Son premier export, lancé avant ce déploiement, se trouve sous `F:\KermariaVPN\Recovery\20261107\KVP-P10-SERVER` et n'établit pas la récupération de la clé ECDSA créée ensuite. Le complément ci-dessus décrit le nouvel export de l'état courant, sa restauration testée et le déplacement ultérieur de l'originale.

À 02 h 31, D: rapportait 497 835 929 600 octets libres, soit environ 92,2 Go de plus qu'au relevé initial ; cette variation globale peut inclure d'autres activités. F: rapportait 4 252 551 282 688 octets libres et `Healthy`. Les exports et copies de restauration consomment de l'espace sur F:.

La VM `KVP-RC2-MSI-QUAL-01` et son VHDX restent strictement exclus. Une opération de réapplication d'image a été signalée comme refusée par le contrôle d'exécution ; aucune tentative de réparation ou de contournement n'a été effectuée dans ce lot.

## Volume et périmètre

`F:` est NTFS, état Windows `Healthy` / `OK`, capacité 5 399 157 665 792 octets et libre 4 598 274 764 800 octets au premier relevé. Il s'agit de l'état rapporté par Windows, pas d'un examen complet du système de fichiers ni d'une preuve de santé des disques physiques. `D:` disposait de 405 610 582 016 octets libres au premier relevé.

Le chemin `F:\KermariaVPN\VM\KVP-RC2-MSI-QUAL-01` est réservé à la création MSI/update menée en parallèle. À 02 h 01 il n'existait pas et aucun nom ou chemin de configuration de VM ne correspondait ; la VM est apparue ensuite dans l'inventaire. Ce chemin et cette VM sont exclus des déplacements et du rangement de cette intervention. Le contrôle initial ne couvrait pas toutes les références possibles aux fichiers.

## VM candidates situées sur D:

Les cinq VM suivantes étaient `Running`, avec état Hyper-V normal et pulsation `OK`. Les quatre commutateurs `vSwitch-KVP-WDK-LAB`, `vSwitch-KVP-P10-NDIS-TEST`, `vSwitch-KVP-P10-B` et `vSwitch-KVP-P10-NDIS-QUAL-01` sont de type `Private`. Les tailles sont les totaux des fichiers observés sous la racine de chaque VM et peuvent évoluer pendant son fonctionnement ; elles ne préjugent pas de l'espace nécessaire à une exportation ou à une migration.

| VM | Identifiant Hyper-V | Racine actuelle sur D: | Taille relevée | Chaîne de disque active | Réseau |
|---|---|---|---:|---|---|
| KVP-P10-CLIENT-B | `6ccfd791-95fb-407e-8836-0f16d4f20d7e` | `D:\VMs\KVP-P10-CLIENT-B` | 20 279 787 463 o | VHDX + 1 AVHDX ; 1 checkpoint | `vSwitch-KVP-P10-B` |
| KVP-P10-NDIS-QUAL-01 | `40900de7-8bf6-434e-8575-e626c52ecd14` | `D:\VMs\KVP-P10-NDIS-QUAL-01` | 40 206 131 744 o | VHDX + 3 AVHDX ; 3 checkpoints | `vSwitch-KVP-P10-NDIS-QUAL-01`, `vSwitch-KVP-P10-NDIS-TEST` |
| KVP-P10-NDIS-TEST-01 | `d581af1b-7270-4374-a5db-fe4f71283374` | `D:\VMs\KVP-P10-NDIS-TEST-01` | 31 283 150 550 o | VHDX + 4 AVHDX ; 4 checkpoints | `vSwitch-KVP-P10-NDIS-TEST` |
| KVP-P10-SERVER | `c31f4734-7a60-4851-8925-a4c70175a0e1` | `D:\VMs\KVP-P10-SERVER` | 21 704 332 915 o | VHDX + 3 AVHDX ; 3 checkpoints | `vSwitch-KVP-P10-NDIS-TEST`, `vSwitch-KVP-P10-B` |
| KVP-WDK-BUILD-LAB | `e44d8b9f-0649-47e4-be63-065f9a761631` | `D:\VMs\KVP-WDK-BUILD-LAB` | 28 643 112 739 o | VHDX ; aucun checkpoint observé | `vSwitch-KVP-WDK-LAB` |

Les parents des chaînes actives ont été parcourus avec `Get-VHD` jusqu'au VHDX de base ; tous les chemins relevés existaient sur D:. Cette lecture ne vérifie pas l'intégrité logique ou la restaurabilité des disques. Des ISO sur `C:\ISO` restent attachées à certaines VM. La VM WDK héberge une identité de signature de laboratoire dont la clé privée est non exportable d'après le dossier de reprise : sa récupération doit être traitée avec une attention particulière.

Les destinations candidates `F:\KermariaVPN\VM\<nom-VM>` étaient absentes au contrôle initial. Celles des trois VM déplacées existent désormais ; revérifier collision, chemins, chaînes, configuration et capacité avant toute autre opération.

## Récupération et résultat des migrations

La recherche Veeam par nom exact n'a trouvé aucun point de restauration pour ces cinq VM ; une restauration Veeam testée reste non vérifiée. La réplication Hyper-V était désactivée pour chacune. Les checkpoints existants dépendent des chaînes de disques : ils ne prouvent pas une sauvegarde indépendante. Les exports et essais ultérieurs sont décrits dans les résultats ci-dessus.

Pour les candidates restantes, établir et vérifier la restauration avant migration, notamment l'accès aux clés protégées de WDK. Coordonner la VM serveur DEV avec les travaux simultanés. Avant chaque opération, vérifier à nouveau les dépendances, la cible et la capacité, puis contrôler identifiant, chaînes, checkpoints, commutateurs, état invité et démarrage.

## Fichiers présents sur F:

Trois VM DEV sont déjà sur F: : `KVP-P10D-C2-DISPOSABLE-20261104`, `KVP-P10E-ROLLBACK-R-20261104` et `KVP-P10-WPF-NATIVE-20261105`. Leurs disques actifs y sont référencés ; leurs dossiers restent en place. Dix-neuf dossiers `KVP-*-STAGE` ont été relevés à la racine. Aucun service, partage SMB, fichier SMB ouvert ou action de tâche planifiée relevé sur l'hôte ne pointait directement vers un chemin `F:\KVP-*`, mais cette recherche ne prouve pas l'absence de dépendances dans les scripts, manifestes, invités ou autres machines.

Des scripts du dépôt référencent explicitement des dossiers de transit. Le rapport `docs/PHASE10D_10E_RAPPORT_REPRISE_NATIVE_20261104.md` signale en particulier trois dossiers `KVP-P10D-REPRISE-20261104-0640-STAGE`, `KVP-P10D-QUAL-REPRISE-20261104-0640-STAGE` et `KVP-P10D-PEER-20261104-0640-STAGE`, protégés et concernés par un refus antérieur de suppression ; ils restent en place. Aucun élément n'a été établi comme simultanément non référencé et déplaçable en sécurité : aucune archive ou quarantaine créée. Les autres dossiers de F:, sans appartenance DEV démontrée, sont hors périmètre.
