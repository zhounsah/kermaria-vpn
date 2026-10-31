# Phase 9 — observation préalable du laboratoire WDK

Observation en lecture seule le 31 octobre 2026 depuis RDC-07, via WinRM sur `KERMARIA-SRV-01`. Le relevé machine est dans [observation-srv01.json](observation-srv01.json). Cette observation ne constitue ni un démarrage de la VM, ni une vérification de licence ou de l'intégrité des médias.

- `KVP-WDK-BUILD-LAB`, UUID `e44d8b9f-0649-47e4-be63-065f9a761631`, est éteinte ; génération 2, 4 processeurs, RAM de démarrage 4 Gio, minimum 2 Gio, maximum 8 Gio et Secure Boot activé.
- Son adaptateur est connecté à `vSwitch-KVP-WDK-LAB`, de type `Private`, sans adaptateur physique associé.
- Le VHDX dynamique a une capacité de 100 Gio et occupe 4 Mio. Cela ne prouve pas qu'un système d'exploitation y soit installé.
- Le fichier `C:\ISO\EWDK_ge_release_svc_prod1_26100_250904-1728.iso` existe sur SRV-01, pour 20 002 537 472 octets ; il est référencé par un lecteur DVD de la VM éteinte. Selon l'utilisateur, il a été téléchargé directement sur SRV-01. Sa présence ne démontre pas son intégrité ; aucun calcul d'empreinte ISO n'a été effectué dans cette intervention.
- Un média Windows 11 25H2 Business possède le même nom et la même taille, 8 730 361 856 octets, sur RDC-07 et sur SRV-01, selon la vérification locale rapportée. Le mode de transfert est inconnu ; cette comparaison ne prouve pas l'identité du contenu ni les droits d'utilisation pour cette VM. Aucun de ces médias n'a été utilisé.

**Bloquant pour la suite :** établir les droits d'utilisation d'un Windows 11 générique, puis disposer d'un système invité utilisable. Aucune modification de la VM, aucun montage supplémentaire, aucun démarrage, aucune compilation WDK, aucun contrôle InfVerif ni aucune installation de pilote n'ont été effectués. Les diagnostics MSVC/WDK, SYS, INF validé et résultats Debug/Release restent indisponibles.

Le nom « Business editions » d'une ISO ne constitue pas une licence de virtualisation. [Le guide Microsoft sur les bureaux Windows 11 virtualisés](https://www.microsoft.com/licensing/guidance/Windows-11-Licensing-for-Virtual-Desktops) distingue les droits selon la licence, le programme et l'hébergement ; il indique notamment que les droits de Microsoft 365 Business Premium ne couvrent pas, dans sa matrice, une VM Windows 11 sur un serveur local. La licence précise de l'organisation et son éligibilité pour cette VM n'ont pas été fournies ; ce document ne les déduit pas de la présence du média.

## Capacité observée sur SRV-01

Le relevé [capacite-srv01.json](capacite-srv01.json), effectué à 22 h 21, contient les comptes agrégés de VM et les tailles des médias Windows présents. L'hôte dispose alors de 255,63 Gio de RAM physique, dont 87,55 Gio libres ; le volume D: dispose de 482,41 Gio libres sur 1 781,98 Gio. L'inventaire compte 32 VM actives et 11 arrêtées. Les médias Windows 11 identifiés par leur nom occupent respectivement 11 096 901 632 et 8 730 361 856 octets ; leurs droits restent à établir.

À titre indicatif, deux nouvelles VM de test avec 4 Gio de RAM de démarrage et un disque virtuel de 100 Gio chacune entrent dans les capacités libres observées, même en additionnant le démarrage à 4 Gio de la VM de construction. Ce calcul statique ne garantit ni la marge d'exploitation, ni les performances CPU ou disque, ni la capacité au moment d'un futur démarrage. Le commutateur `Private` existe ; la faisabilité complète, l'isolement des futures VM et leurs licences restent à vérifier. Aucune VM de test n'a été créée ou démarrée.
