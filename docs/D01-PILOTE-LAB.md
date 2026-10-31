# D01 — Prototype de pilote Ethernet Windows `LAB_ONLY`

**Statut : modèle de file mémoire compilé et testé ; squelette NDIS non compilé, non installé et incapable de créer une carte.** Aucun pilote n'a été installé ou chargé, et aucun essai sur VM ou interface réseau n'a été exécuté. La preuve de deux adaptateurs indépendants et celle d'un ping réel restent à obtenir.

## Ce qui est livré

- `windows/driver/ndis_skeleton.c` prépare l'enregistrement des points d'entrée d'un miniport NDIS et son désenregistrement. `KvpInitialize` retourne toujours `NDIS_STATUS_FAILURE`, donc aucun adaptateur ne peut démarrer ; les autres callbacks ne constituent pas une implémentation fonctionnelle. Les envois y sont refusés. Ce fichier n'a pas été compilé ni exécuté par NDIS.
- `windows/driver/KermariaVpnLab.vcxproj` est un **projet WDK à vérifier**, sans INF, catalogue ni procédure d'installation. Son XML est syntaxiquement valide ; la configuration MSBuild, les API, la liaison et les avertissements n'ont pas été vérifiés avec un WDK.
- `windows/driver/prototype/frame_queue.{h,c}` est un modèle FIFO portable à huit entrées de 60 à 1518 octets hors FCS. Il comporte bornes, refus en cas de saturation, gestion de sortie trop petite sans retrait et remise à zéro des cases après extraction. Le modèle ne valide pas le contenu Ethernet et exige une synchronisation externe. Il n'est **pas lié au pilote NDIS** et ne prouve ni transfert de trames ni sûreté noyau.
- `windows/driver/tests/frame_queue_test.c` et `test_queue.ps1` exercent les bornes, FIFO, saturation, petit tampon, réutilisation après retour à zéro, intégrité, états incorrects et isolation de deux files mémoire. Avec clang 23.1.4 llvm-mingw sur Windows x64 : **test réussi**. Commande reproductible dans un environnement où `clang` est accessible :

  ```powershell
  .\windows\driver\tests\test_queue.ps1 -Compiler clang
  ```

La file n'a pas été soumise à des essais de concurrence, de pression mémoire ou à une analyse des contraintes IRQL. La remise à zéro ordinaire de C n'est pas une garantie d'effacement cryptographique. Aucun code d'exemple Microsoft ou SoftEther n'a été copié ; les signatures de callbacks suivent la documentation publique Microsoft.

## Détection de la chaîne et construction WDK

Le contrôle en lecture seule de `cl`, `msbuild`, `inf2cat`, `signtool`, `vswhere`, des dossiers Visual Studio usuels et de `Windows Kits/10` n'a trouvé aucun outil exploitable. Cette recherche n'exclut pas une installation non standard. Le compilateur clang utilisé pour la file utilisateur n'est pas un WDK et ne constitue pas une preuve de compilation du pilote.

La [documentation Microsoft du WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) indique qu'un SDK et un WDK doivent avoir le même numéro de build. La [matrice des kits](https://learn.microsoft.com/en-us/windows-hardware/drivers/other-wdk-downloads) référence notamment le kit 26100.6584 avec Visual Studio 2022 et le kit 28000.2526 avec Visual Studio 2026. Leur compatibilité exacte avec le projet et les versions Windows cibles doit encore être vérifiée.

Pour une future machine ou VM de **construction** isolée, choisir et consigner la version exacte Visual Studio + charge C++ et extension WDK, SDK et WDK de même build, ou l'EWDK officiel ; enregistrer provenance et empreintes téléchargées. Avec Visual Studio 2022 et le couple SDK/WDK de build 26100 effectivement disponible, ouvrir l'invite développeur x64 adaptée puis tenter :

```powershell
msbuild .\windows\driver\KermariaVpnLab.vcxproj /m /p:Configuration=Debug /p:Platform=x64 /p:TargetPlatformVersion=10.0.26100.0 /bl:KermariaVpnLab.binlog
```

**NON EXÉCUTÉ :** corriger tout problème de projet, version, liaison ou analyse statique révélé par la première compilation ; conserver le journal et les versions exactes du compilateur, SDK et WDK. La présence d'un fichier `.sys` ne prouvera ni le fonctionnement réseau, ni la compatibilité Windows Server 2025, ni l'aptitude à être installé. Le binaire doit rester hors distribution et ne pas être présenté comme un pilote prêt à installer.

## Étapes pour obtenir deux NIC et un tunnel réel

1. Concevoir un état par instance alloué en mémoire non paginée, avec durée de vie PnP, verrouillage adapté aux IRQL, limites et compteurs. Déclarer les attributs NDIS d'enregistrement et Ethernet généraux ; fournir les OID et le cycle initialize/pause/restart/halt. Le squelette actuel ne fait rien de cela.
2. Définir un INF root-enumerated et une méthode de provisionnement après revue, avec identifiant d'instance distinct, GUID attribué par Windows et MAC locale unicast unique et persistante. Empêcher les collisions et garantir suppression/recréation sans viser une NIC physique. Aucun INF installable n'est fourni à ce stade.
3. Développer des files TX/RX noyau bornées, propres à chaque instance. TX doit gérer correctement les chaînes `NET_BUFFER_LIST`/MDL, l'annulation et les complétions NDIS ; RX doit construire des buffers valides, les indiquer à NDIS puis traiter leur retour. Prévoir purge et synchronisation pour arrêt, saturation et déconnexion. La [documentation des attributs d'initialisation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsetminiportattributes) et celle de la [complétion TX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/nf-ndis-ndismsendnetbufferlistscomplete) sont les références de comportement.
4. Concevoir l'interface service/pilote versionnée à opérations fermées, ACL de périphérique restrictives, validation des tailles et limites, contrôle des privilèges et audit sans trames ni secrets. Connecter les files à une session authentifiée et autorisée par organisation/hub/port ; pas de shell ni de bridge implicite.
5. Produire un paquet dûment signé par une voie acceptable pour la VM et conserver Secure Boot/HVCI et politiques de sécurité. Les démarches de signature de préproduction ou de distribution, leurs conditions d'accès, les contrôles HLK et la compatibilité de chaque OS sont à vérifier dans les [options Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings). Une signature ne prouve pas la qualité du pilote.
6. **Après autorisation explicite de l'utilisateur pour installer le pilote**, préparer deux VM de laboratoire sans connexion à HOME.BZH, avec plan de retour arrière et état initial documenté. Sur la VM pilote, créer deux instances Kermaria, relever noms, GUID et MAC via `Get-NetAdapter`, redémarrer, vérifier persistance, isolement et absence d'effet sur la NIC de gestion. Tester saturation, arrêt du service, suppression et recréation.
7. Relier ensuite deux VM de laboratoire par le serveur Kermaria, avec adresses privées fournies dans leur seule configuration de test, ACL explicites et sans bridge physique. Prouver ARP puis ping IPv4 aller-retour par observations des deux OS et captures, avec test négatif inter-organisation. Ce scénario est **NON EXÉCUTÉ** et les trames simulées ne le démontrent pas.

## Retour arrière et limites

Avant tout futur essai d'installation, identifier les instances et le paquet par identifiants exacts, noter l'inventaire initial et disposer d'un instantané de VM validé. Après l'essai autorisé, arrêter le service de laboratoire, retirer uniquement les instances et le paquet Kermaria identifiés, comparer l'inventaire et restaurer l'instantané si nécessaire. Ne jamais agir par nom approximatif. Le retour arrière n'a pas été exécuté.

Le projet ne contient à ce stade ni file noyau, ni IPC, ni configuration d'adresse MAC, ni pilote testé, ni carte visible dans `Get-NetAdapter`. Les protections de l'hôte et les systèmes HOME.BZH n'ont pas été modifiés. Aucun résultat sur Windows Server 2025, Secure Boot, HVCI, HLK ou coexistence avec SoftEther ne peut être revendiqué.
