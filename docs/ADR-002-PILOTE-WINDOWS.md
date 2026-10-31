# ADR-002 — Faisabilité du pilote Ethernet virtuel Windows

**Date : 31 octobre 2026 — statut : décision provisoire pour un prototype de laboratoire ; aucun pilote développé, compilé ou installé.**

## Décision et portée

Retenir **un miniport virtuel NDIS Ethernet en mode noyau pour la première preuve de faisabilité**, sous réserve de validation du système cible, des tests et du chemin de signature. Le choix est motivé par l'exemple Microsoft `NDIS Virtual Miniport Driver` : il documente un périphérique logiciel énuméré à la racine et plusieurs instances. Il est pédagogique et explicitement impropre à la production. Sa présence ne prouve ni sécurité, ni signature, ni compatibilité d'un futur pilote Kermaria. La preuve devra être indépendante du réseau réel et du switch Hyper-V de production. La décision pourra être revue après essais comparatifs NetAdapterCx.

Le pilote doit présenter une interface Ethernet L2 transportant ARP, IPv4, IPv6, DHCP et diffusion, avec plusieurs instances réellement indépendantes. Une interface IP de type TUN ne satisfait pas ce besoin. Le pilote n'est ni un bridge physique, ni le serveur VPN ; le service Kermaria pilotera les instances et les échanges au moyen d'une interface étroite et contrôlée.

## Comparaison

| Option | Atouts | Réserves / décision |
|---|---|---|
| Miniport virtuel NDIS noyau | Microsoft documente le modèle logiciel et l'exemple multi-instance root-enumerated. | Gestion noyau, annulation, durée de vie, IRQL, sécurité et qualification à développer. Retenu pour l'étude D01, aucune compatibilité de notre code prouvée. |
| NetAdapterCx KMDF | WDF et files réseau fournis par l'extension ; Ethernet documenté dans la matrice Microsoft. | Les pages consultées ne prouvent pas à elles seules la faisabilité du périphérique virtuel, son mode d'énumération ni le support de chaque version Server. Prototype comparatif ultérieur si ces points sont confirmés. |
| NetAdapterCx UMDF | Isolation en mode utilisateur attrayante ; Ethernet documenté à partir de Windows 11 24H2. | La matrice consultée ne mentionne pas Windows Server 2025 ; ni sa disponibilité Server ni l'énumération virtuelle ne sont établies. Ne pas retenir comme solution commune avant preuve explicite. |

Sources : [exemple de miniport virtuel](https://learn.microsoft.com/en-us/samples/microsoft/windows-driver-samples/ndis-virtual-miniport-driver/), [types et miniports virtuels](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/network-interface-card-support), [présentation NetAdapterCx](https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/) et [matrice de versions](https://learn.microsoft.com/en-us/windows-hardware/drivers/netcx/netadaptercx-version-overview).

## Matrice de qualification

| Cible | Éléments vérifiés dans les documents | Reste à établir pour Kermaria |
|---|---|---|
| Windows 11 24H2 x64 | La matrice Microsoft cite NetAdapterCx 2.5 avec KMDF 1.33 et UMDF 2.33 Ethernet. | Construire le pilote choisi et tester installation, charge, redémarrage et trafic en VM dédiée. |
| Windows 11 26H2 x64 | La documentation consultée ne fournit pas de ligne précise pour cette version. | Disponibilité de la version réelle, compatibilité des API, build et essais séparés ; aucune compatibilité revendiquée. |
| Windows Server 2025 x64 | Microsoft indique que le WDK récent peut cibler les versions serveur modernes ; NDIS inclut le modèle miniport virtuel. Cela ne prouve pas notre pilote. La matrice NetAdapterCx consultée ne nomme pas Server 2025. | Vérifier la build exacte, les API disponibles et la compatibilité du paquet ; essais sur VM Server 2025 isolée, puis programme HLK applicable. Aucun essai réalisé. |
| Secure Boot | La voie Microsoft de signature de préproduction permet des essais Secure Boot actif sur machines explicitement provisionnées, sous réserve d'accès partenaire et de conditions propres. | Obtenir et valider la procédure et le paquet autorisés ; preuve réelle distincte. Aucune désactivation demandée. |
| HVCI / intégrité mémoire | Microsoft décrit les règles de code compatible et les tests d'intégrité du HLK. | Implémenter et passer les tests avec HVCI activé sur chaque cible. HVCI n'est pas considéré validé par simple compilation. |
| WDK / compilateur sur ce poste | Recherche en lecture seule dans le PATH pour `cl`, `msbuild`, `inf2cat`, `signtool` ; recherche des dossiers Windows Kits usuels et de `vswhere` : aucun résultat. | Cela ne démontre pas l'absence de toute installation non standard ; aucun WDK exploitable ni compilateur MSVC n'a été détecté par ces contrôles. Compilation D01 non exécutée. |

La matrice NetAdapterCx de Microsoft indique également que les pilotes ciblant des versions antérieures peuvent nécessiter un retargeting : identifier et tester la combinaison exacte, sans extrapoler. [Téléchargement et compatibilité WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) ; [versions WDK prises en charge](https://learn.microsoft.com/en-us/windows-hardware/drivers/other-wdk-downloads) ; [code compatible HVCI](https://learn.microsoft.com/en-us/windows-hardware/drivers/driversecurity/implement-hvci-compatible-code).

## Signature, protections et licence

- Les binaires noyau x64 nécessitent une signature acceptée pour être chargés. Le chemin de livraison Windows Server à examiner est une soumission Microsoft après tests HLK : Microsoft précise que les pilotes de périphérique et de filtre pour Server 2016 et suivants ne sont pas acceptés par la seule signature d'attestation. Une signature d'attestation ne prouve ni certification, ni qualité fonctionnelle. [Options de signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings).
- La préproduction Microsoft peut permettre de tester Secure Boot et HVCI activés sur un appareil expressément provisionné. L'accès, la procédure et les conditions de confiance restent à confirmer. Pas de signature de test présentée comme une signature de production. Aucun contournement de Secure Boot, HVCI ou de la politique de signature n'est autorisé par ce projet.
- Préparer un compte Hardware Dev Center/Partner Center et vérifier les exigences de certificat applicables au moment de la soumission ; gérer les clés dans un coffre, avec accès restreint et révocation. [Exigences Microsoft](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs).
- Le dépôt Microsoft des exemples est sous [Microsoft Public License (MS-PL)](https://github.com/microsoft/Windows-driver-samples/blob/main/LICENSE). En cas de réutilisation, vérifier les notices et licences propres à chaque fichier et dépendance, conserver les attributions et inclure la licence selon ses conditions ; effectuer une revue de conformité avant distribution. Aucun code d'exemple n'a été copié dans ce lot. Ne copier aucun code ni binaire SoftEther sans analyse préalable de ses droits.

## Interface service ↔ pilote à concevoir

La version initiale du contrat doit définir une version majeure, des tailles maximales, des identifiants d'instance persistants et des erreurs explicites. Réserver des opérations à liste fermée : ouvrir une instance autorisée, lire son état, échanger des trames bornées et fermer. Créer/supprimer une instance exige une opération administrative distincte ; l'interface de données ne donne accès ni à un shell, ni aux cartes physiques.

Chaque requête doit vérifier l'ACL de l'objet périphérique et les droits du service, les tailles, offsets et entiers avant lecture, ainsi que l'état de l'instance. Les files TX/RX doivent être bornées, associées à une instance, comptabilisées, annulables et vidées à la fermeture ; leur gestion concurrente doit éviter usage après libération, double complétion et blocage au retrait. Toute erreur doit produire un compteur ou événement structuré sans contenu de trame ni secret. Le format IOCTL et les mécanismes exacts sont **à définir et auditer**, non implémentés.

## Plan reproductible de construction et de preuve

1. Préparer une VM de construction dédiée. Choisir une combinaison Visual Studio/SDK/WDK publiée et figer versions complètes, architecture, sources et hashes dans le futur projet. Microsoft demande que les numéros de build du SDK et du WDK correspondent ; vérifier les notes de version au moment de l'installation. L'EWDK officiel est une alternative autonome. Ces outils n'ont pas été installés ici.
2. Quand D01 existera, depuis l'environnement développeur de la combinaison retenue, construire le projet `Release|x64` avec MSBuild, conserver commande exacte, journal, version de compilateur, fichiers INF/CAT/SYS/PDB et empreintes. Exécuter analyse statique et contrôles INF ; faire échouer la CI sur erreur. Le chemin de projet et la commande précise restent à fixer puisque le projet n'existe pas.
3. Préparer **deux VM de test distinctes**, Windows 11 et Windows Server 2025, sans accès à HOME.BZH, sans pont vers un réseau physique ou de production. Capturer version OS, état Secure Boot et HVCI, instantané de VM et inventaire des interfaces. Installer seulement un paquet autorisé par la politique de sécurité de la VM, signé par une voie acceptée ; sinon marquer l'essai bloqué.
4. Dans chaque VM, créer deux instances du futur périphérique logiciel et vérifier via `Get-NetAdapter` et le gestionnaire de périphériques : deux GUID et MAC distincts, noms, MTU, état de lien ; redémarrer et vérifier la persistance attendue. Les trames envoyées à une instance ne doivent pas atteindre automatiquement l'autre. Tester par service de laboratoire l'injection/réception ARP, IPv4/IPv6, multicast, broadcast et MTU, ainsi que saturation et annulation.
5. Tester cycles création/suppression, fermeture du service en charge, reboot, veille/réveil si applicable, erreurs d'autorisation et tampons malformés. Comparer l'inventaire initial/final et vérifier absence de perturbation de la NIC de gestion isolée. Tester coexistence avec SoftEther **uniquement dans une VM de laboratoire dédiée**, si un échantillon correctement licencié est disponible. Ces essais ne sont pas exécutés.
6. Exécuter Driver Verifier, tests HLK de sécurité/HVCI et tests réseau applicables, puis documenter échecs, résultats, symboles et révisions. Mesurer débit et pertes ; procéder à une revue sécurité indépendante avant tout usage réel.
7. Retour arrière en laboratoire : arrêter le service de test, retirer les seules instances et le paquet explicitement identifiés, comparer l'inventaire puis restaurer l'instantané si nécessaire. Ne jamais cibler une interface par nom approximatif. Aucun processus de déploiement ou rollback production n'est autorisé à ce stade.

## Risques et dépendances ouverts

- La création automatique de plusieurs instances, leur identité stable et les autorisations PnP restent à concevoir et prouver ; le comportement du sample ne les établit pas pour Kermaria.
- Le modèle de signature préproduction dépend d'un accès et de mécanismes externes à confirmer ; ne pas supposer que tout développeur peut s'en servir.
- La compatibilité Windows Server 2025, Windows 11 26H2, HVCI et la cohabitation SoftEther n'ont pas été testées.
- Le modèle de données, les ACL IPC, les files réseau, le cycle de vie PnP, le comportement suspend/reprise, l'analyse de licence des dépendances et la qualification HLK restent à faire.
- Ni protocole HA ni fencing de bridge physique ne sont fournis par un pilote Ethernet. Aucun bridge physique ne doit être activé par ce lot.

## Distribution commerciale et exploitation autonome

Le futur paquet doit être générique et utilisable par chaque organisation qui héberge Kermaria VPN : aucun identifiant, certificat, configuration réseau ou service propre à un client ne doit être intégré au pilote distribué. Les instances et leurs autorisations seront configurées localement par le service de l'organisation, avec isolation et contrôle des accès ; ce cloisonnement reste à concevoir et à tester.

Avant toute distribution, inventorier les licences et attributions des sources et dépendances, vérifier leur compatibilité avec les modalités de commercialisation et conserver les notices requises. Qualifier et signer chaque version et chaque plateforme effectivement prises en charge selon le processus Microsoft applicable ; tracer version, provenance, empreintes, SBOM et résultats de tests. Aucune de ces démarches ne constitue à elle seule une homologation déjà obtenue.

Prévoir une installation et une désinstallation explicites, élevées uniquement pour les opérations qui le requièrent, avec sélection des seules instances Kermaria, restauration ou retrait maîtrisé et preuve de non-perturbation des autres interfaces. Le cycle de maintenance doit couvrir versions compatibles agent/pilote, mises à jour signées, retour arrière testé, correctifs de sécurité, révocation et fin de support. L'installation et le retour arrière sont à valider sur les versions Windows cibles en laboratoire.

Les messages destinés aux utilisateurs et leur traduction relèvent du service et des interfaces ; le pilote expose des codes d'erreur stables, non localisés et sans données sensibles. Le français est la langue initiale ; l'internationalisation et les langues supplémentaires sont à développer dans les couches applicatives.
