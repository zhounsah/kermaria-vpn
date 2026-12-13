# Recette opérateur Kermaria VPN · lundi 14 décembre 2026 après-midi

Cette fiche s’applique à un serveur choisi par l’administrateur et à un ou plusieurs clients Windows compatibles. Un autre client compatible peut être utilisé avec son propre profil, ses droits explicites et son adaptateur vérifié. Les paramètres du site et les reçus de validation des machines restent dans la remise privée de l’opérateur.

## Couple signé pour la prochaine installation manuelle

| Paquet x64 | Source | SHA-256 du MSI |
| --- | --- | --- |
| Serveur 1.0.79 | `e65ed782` | `B1CA636EB518568BF06A8965D17751565BA55ACCE39DD05EE8F1C057469B0BE1` |
| Client 1.0.30 | `46074a93` | `BC97D772EF099A4A6F6DA57BC7DF1B4131A44F7C6E4590BC7AFABE8D1EBC5F4A` |

Les fichiers sont disponibles sous `Releases/Serveur/1.0.79/Recette-interne` et `Releases/Client/1.0.30/Recette-interne`. Vérifier chaque signature Authenticode et comparer les empreintes avant installation. Utiliser un environnement de recette autorisé qui permet le retour à l’état initial. Sur une installation peuplée, vérifier la sauvegarde et le retour possible avant la mise à niveau, puis choisir la conservation des données. Le retour par simple réinstallation d’une version antérieure est bloqué.

Le serveur 1.0.79 corrige la collision constatée sur 1.0.78 entre la gestion locale et le port de statut du moteur. La correction est vérifiée sur la bibliothèque signée. L’installation et le trafic de ce nouveau couple constituent l’essai à réaliser. Vérifier la gestion puis, si l’administrateur a installé le moteur, sa politique effective. Si le service signale 1067 et le journal 10048, suspendre ON et identifier les propriétaires des écoutes locales. Conserver les ports configurés et les protections. Les résultats des autres versions sont délimités ci-dessous.

### Vérifier l’accès Windows du client 1.0.30

1. Fermer le client depuis la zone de notification. Pour une mise à niveau, choisir **Conserver la configuration actuelle**. Une autorisation Windows existante est conservée.
2. Sur un poste sans données client, lancer l’assistant interactif depuis le compte Windows prévu. Vérifier le compte affiché et conserver la case d’autorisation cochée. Un déploiement silencieux ne présélectionne aucun utilisateur.
3. Ouvrir le client sans élévation. Sans profil, vérifier l’état « Déconnecté ». Si l’accès local est refusé, utiliser **Rétablir mon accès Windows** et faire confirmer le compte par un administrateur. L’assistant de récupération ne remplace pas une politique existante. En cas de refus persistant, faire vérifier la politique locale.
4. Vérifier les commandes de lecture ci-dessous et la lisibilité du formulaire Ethernet en thèmes clair et sombre. Une autorisation de contrôle local ne vaut pas droit d’accès au VPN.

### Vérifier le port de gestion avant ON

1. Sur une installation vierge, vérifier le démarrage de la gestion, l’absence d’objets réseau métier et le refus du trafic par défaut. L’installation du moteur est une action distincte de l’administrateur.
2. Sur un serveur de recette déjà configuré, relever le port de statut du moteur avant la mise à niveau. Si la gestion utilise un port dynamique, vérifier que son écoute locale a pris un autre port. Une URL à port explicite doit conserver le réglage choisi.
3. Depuis la gestion, démarrer le moteur s’il est installé et arrêté. Vérifier que son processus détient le port de statut attendu, puis comparer la révision et l’empreinte de la politique réellement appliquée à celles de la publication. Différer ON en cas d’écart ou d’observation indisponible.

Les empreintes ci-dessous proviennent du MSI signé 1.0.79. Les comparer aux fichiers du serveur installé avant d’attribuer un résultat à cette version.

| Fichier relatif à la racine d’installation | SHA-256 attendu |
| --- | --- |
| `host/Kermaria.ServerProduction.Host.exe` | `173C5E5791072C04B735E9C72B5C9ECE3277D4C1BA87CDAB6C81B29BF7787F60` |
| `api/Kermaria.ControlApi.dll` | `79319960C6B5B7EAB07557905B861BA3CB69C8FB396DE3B181B0E7004596BCD2` |
| `engine/kvp-server-production.exe` | `2779F80AF55044DC83A04E4FF8BB8C300FB4E0AC7F727CFF587D4FD4949D5635` |

## Choix du premier essai

Pour une route privée sans DNS de suffixe, commencer en TLS/TCP direct. Le serveur 1.0.75 et le client Wintun 1.0.27 ont été vérifiés avec un pair TAP 1.0.25 sur un second hub routé. L’ancien profil du pair n’a pas fonctionné après la mise à niveau. Vérifier la révision et, si nécessaire, réexporter et approuver le profil courant. Ne pas recopier le profil ni l’identité d’un autre appareil.

Pour Ethernet avec DHCP sur le pont Npcap, choisir le scénario L2 du tableau de verdicts. Les serveurs et clients de la variante **LAB-OPENVPN** utilisent la même famille MSI que les paquets standard. Les réserver à leur propre banc isolé, sans les installer sur le parcours TLS.

## Candidats installés et vérifiés

| Paquet | SHA-256 du MSI | Contrôle d’installation |
| --- | --- | --- |
| Kermaria VPN Server 1.0.73 x64 | B789D26CE2E13BB00986E957C3955B7F243C6B43A75B1363EE8484B57012A96D | Code MSI 0 et 2 396 fichiers concordants |
| Kermaria VPN Client 1.0.25 x64 | 5F5FA7E07E68D4B4185E2001A2CDE424D81C3E46162F82A21DB92E40A50EC89E | Code MSI 0 et 1 118 fichiers concordants sur chacun des deux clients |
| Kermaria VPN Server 1.0.74 x64 | CD42A3B37E21A25D431E6627CDF3231CBC1672D2F350799A7B24BA78C5E9224C | Code MSI 0 et 2 396 fichiers concordants en mise à niveau et en installation neuve |
| Kermaria VPN Client 1.0.26 x64 | FE3414482D59B3F49C016D66944E924EA93E3193D0D9893D62249A998E1A54C5 | Code MSI 0, 1 118 fichiers concordants et journal protégé vérifié après mise à niveau KEEP |
| Kermaria VPN Server 1.0.75 x64 | A3146F84227E3065199F83B3B5FE3FAD6FB53176717B74AD0EE3DB069180C901 | Code MSI 0 et 2 396 fichiers concordants en mise à niveau |
| Kermaria VPN Server 1.0.76 x64 | 5E358FC6386AFDF15DF6D46236C11F52C4FB66852CF2D9BAAC544727687702BE | Code MSI 0 et 2 396 fichiers concordants en mise à niveau |
| Kermaria VPN Client 1.0.27 x64 | 5E8574DF7F0CFA9EBD14DB371AFEEDCF862C4A4F52DE691DCD2CBD7FA1F728EC | Code MSI 0, 1 118 fichiers concordants et profil réutilisé après mise à niveau KEEP |
| Kermaria VPN Server 1.0.78 x64 | C4A525CAA4D3FDC6F2FC9056171F16D76127C31E4C68EAF3F3B9D43FAED3B000 | Code MSI 0 et 2 396 fichiers concordants en mise à niveau |
| Kermaria VPN Client 1.0.29 x64 | 70BC9BF9684A2479BDD2A03B5CCA1FE5BE66700C3B10C1CCF844287D1CF55BF7 | Code MSI 0 et 1 118 fichiers concordants en mise à niveau KEEP |

Le premier couple provient de `e4c2c2096dcc6e23806518a95dd7a9ba45681304`. Le serveur 1.0.74 provient de `aa2273c1cb08bbe77dbb290f31bb5cfd4127061b` et le client 1.0.26 de `2841010291848013054747001d7e096b92640bc9`. Le serveur 1.0.76 provient de `bb7c5f2c059fe11926e671a2153912d84e8889b1`. Les deux MSI standard 1.0.78 et 1.0.29 proviennent de `93eb69d7928130637576729e8263d1fa27cd111a`. Paquets et preuves sous Releases, rubrique Recette-interne. L’empreinte du MSI, la signature Authenticode, la chaîne de révocation vérifiée en ligne et la correspondance des fichiers installés constituent quatre contrôles distincts. La lecture directe des tables Windows Installer est consignée à part des avertissements de décompilation.

| Binaire observé | SHA-256 du fichier installé |
| --- | --- |
| `engine/kvp-server-production.exe` 1.0.73 | 7B143CB96F1E74A7147715CED81F6107D6171016A6ABCEE52C2AAD330CD28DE6 |
| `host/Kermaria.ServiceHost.exe` 1.0.25 | 66A1C3B67F11B0168C0AF35FEE4A82CA8A2AA4D742F066CC790809ACA069FE7C |
| `service/Kermaria.Agent.dll` 1.0.25 | 8CA5D07397ABCEE0B33F36DCFCE3868C61B54AEF48A49B0D91017D56025AF601 |
| `service/wintun.dll` 1.0.25 | E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE |
| `engine/kvp-server-production.exe` 1.0.74 | B8A893B55389B2E9CB575386E97F2E7BF1312DA0D0CCB4B8E65F09B2F0482550 |
| `host/Kermaria.ServiceHost.exe` 1.0.26 | F82352670A6B80107214DB4744F2A24E1BDF679E5CB4473D9E0D05D2069CF16B |
| `service/Kermaria.Agent.dll` 1.0.26 | 0CC6C463AAF15F033F485C68B748966E7CCD20BBF2FDBB0F46D7937842C9128F |
| `service/wintun.dll` 1.0.26 | E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE |
| `engine/kvp-server-production.exe` 1.0.75 | 86D8EEC86BB2530D8B55F8FA29DF70F5D82081295E1AC659C780CA878A514165 |
| `engine/kvp-server-production.exe` 1.0.76 | 53BF06CD6752DEB61A5D81A1C194AF1D365C7F3A9D5F56D96DFB58AAFF65FD49 |
| `api/Kermaria.ControlApi.exe` 1.0.76 | 3993D47C1359160D87B5378225C48E73EA7A90ABC26268D5439E0B300FC35CF9 |
| `host/Kermaria.ServiceHost.exe` 1.0.27 | 68B9BF990605B518919387BFCC02535FD0E369CA4665CFD85EE334D4544C86A9 |
| `service/Kermaria.Agent.dll` 1.0.27 | 142192BF05B16950D27A916EB74D15F7C7483253C201A9DABCC0691F29FE212A |
| `service/wintun.dll` 1.0.27 | E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE |
| `engine/kvp-server-production.exe` 1.0.78 | A773DC88597D949ADE0F9318D167E4A89DC2FDB592C64F34F56FB8FA208FF659 |
| `api/Kermaria.ControlApi.exe` 1.0.78 | 6E4E05EFA53A217A426C40090A4C261D14CA60F89EB8AC2A04AEECB65B0B8605 |
| `host/Kermaria.ServiceHost.exe` 1.0.29 | E534330D65361F68BA57CF6CBFA7BBEB16F589C89BF9090F7D3D3AC776547018 |
| `service/Kermaria.Agent.dll` 1.0.29 | 09C11DB8DE0D6B622897BD2A94DC3FB90B889EE6B95FA2296D70FD338C174DF3 |
| `service/wintun.dll` 1.0.29 | E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE |

## Prévol

1. Choisir le banc isolé, le serveur, le ou les clients compatibles et les pairs de trafic. Relever les identités effectives, les services, les interfaces et les limites de capacité. Vérifier les dépendances, les ressources libres et un retour éprouvé avant tout changement. Pour une instance partagée ou exploitée, exiger un retour limité au produit qui préserve les données et le retrait des droits. En l’absence de cette preuve, utiliser le banc isolé.
2. Relire le SHA-256 de chaque MSI avec Get-FileHash, la signature avec Get-AuthenticodeSignature et la chaîne avec révocation en ligne et vérifications normales. Installer uniquement les paquets approuvés. Relever ensuite les versions, empreintes et états SCM des binaires réellement utilisés. Si le banc restauré utilise le démarrage manuel, démarrer le moteur choisi depuis la gestion officielle après le prévol.
3. Vérifier la période de validité et la révocation des certificats servant aux signatures, à TLS et, si utilisé, au signataire des droits réseau. Si l’administrateur utilise un diffuseur à démarrage manuel, vérifier son état après installation sur système peuplé et le démarrer explicitement depuis la gestion autorisée. Depuis chaque appareil retenu, récupérer la CRL par le trajet prévu, vérifier sa signature, son numéro, son empreinte, son échéance et l’état de révocation de la feuille. Contrôler que la politique signée demeure valide pendant la fenêtre et que sa révision et son hash sont observés par le moteur. En cas d’échéance, faire renouveler par l’autorité habilitée via les procédures du produit et de la PKI, puis vérifier l’état publié. La durée des droits courts et les contrôles d’expiration gardent leurs paramètres.
4. Via la gestion officielle, l’administrateur attribue organisation, hubs, comptes ou identités, droit de mode, adaptateurs, routes, DNS, règles et signataire, selon le scénario. Avant l’installation de l’instance, vérifier la liste de sources si elle est restrictive. Avant ON, contrôler l’écoute du produit et son accessibilité depuis le client sur l’interface et le trajet retenus, selon la politique du pare-feu de l’hôte. Exporter le profil de chaque appareil après application attestée des objets et relever son empreinte et sa révision. Si deux appareils participent, vérifier l’admission et le trafic de chacun, puis observer le second pendant le refus ou le retrait demandé pour le premier. En cas de réponse en attente, relire la révision active et le reçu avant une autre confirmation. Pour le transit Password signé, utiliser un client qui expose le contrôle de cette clé à l’import. Approuver explicitement l’empreinte publique du signataire reçue par un canal indépendant. Une révision ou une clé différente exige un nouveau contrôle.

## ON, trafic et refus

1. Dans une console Windows locale x64, repérer le dossier du client réellement installé. Le binaire de contrôle est `host\Kermaria.ServiceHost.exe` sous ce dossier. Le chemin par défaut est `%ProgramFiles%\Kermaria VPN\Client` dans une console x64. Utiliser le dossier relevé si l’installation est personnalisée. Vérifier la disponibilité de `--client` sur la version installée avant d’appliquer les commandes de cette fiche. Exécuter les contrôles de session sous le compte Windows qui effectuera ON et OFF. Pour un compte standard, vérifier l’autorisation IPC locale du compte sur chaque poste. L’import du profil s’effectue par l’administrateur habilité au repos. Sur le client, vérifier l’état initial avec `Kermaria.ServiceHost.exe --client status`, `--client profiles`, `--client adapters` et `--client diagnostics`. Importer le profil avec le parcours de revue de l’application. En Ethernet statique, attribuer sur le TAP l’adresse et le préfixe prévus par le scénario. En Ethernet DHCP, vérifier le service d’attribution et observer le bail après ON. Démarrer depuis l’application, ou avec `--client on <profil> --layer 2 --adapter <GUID-TAP>` ou `--client on <profil> --layer 3`. Pour Password ou AD, utiliser la saisie interactive protégée de l’application ou la console locale sans entrée redirigée. Les arguments de commande se limitent à l’identité de profil, au mode et à la carte autorisée.
2. Après ON, rapprocher la session réellement admise par le serveur, le transport négocié et la révision du moteur. En L2, vérifier le TAP et l’adresse obtenue ou attribuée dans le scénario. En L3, relever le GUID Wintun, les adresses, la route signée et les règles DNS effectives. Vérifier que le trafic atteint le vrai pair autorisé par le trajet attendu.
3. Effectuer un transfert à partir de chaque extrémité. Contrôler les octets reçus et, pour une charge de référence, l’égalité des empreintes. Pour DNS, interroger le nom de fixture via le chemin du système, vérifier le résolveur signé et corréler sa réponse côté pair. Une simple écoute ou un état Connected reste un contrôle préalable au transfert.
4. Exercer les refus du scénario sur le banc. Demander un mode hors droits, présenter un profil dont le signataire reste à approuver ou une empreinte erronée, puis vérifier qu’une destination hors de la route accordée reste inaccessible. Pour chaque cas, consigner le motif observé, les routes effectives et la session témoin. Les erreurs locales de syntaxe ou de profil absent ont une sortie standard vide, un diagnostic expurgé sur la sortie d’erreur et un code 2 ou 3 selon le cas. Lire le code de sortie immédiatement après la commande. Un code 0 confirme la demande. L’admission et le retour effectifs s’observent dans l’état du client et du moteur. Si ON ou OFF rend un état incertain, relire l’état avant de répéter la demande. Après une révocation ou une expiration, vérifier le retrait du seul accès concerné, l’absence de réadmission et la continuité du témoin quand la cellule la prévoit.
5. Exécuter OFF depuis l’application ou via `Kermaria.ServiceHost.exe --client off`. Vérifier le retour au repos avec `--client status`, la disparition des sockets de session et le retrait des routes et du DNS posés par le tunnel. Contrôler le TAP et retirer les seuls objets temporaires du banc. Relever le retour des services et des configurations convenus.

En cas d’échec après installation, conserver le reçu, mettre les clients de recette sur OFF, puis appliquer la procédure de retour vérifiée pour la cible isolée. Vérifier la version, les services, les données et le plancher de révision et de révocation. Confirmer par un essai d’admission que les droits retirés restent refusés. Une annulation MSI `1602` qualifie la transaction interrompue. Le retour après une installation réussie exige son propre essai.

## Verdicts

| Scénario | Verdict de la campagne |
| --- | --- |
| TLS/TCP L2, profil Password, TAP et DHCP sur pont Npcap en LAN virtuel isolé | **GO de recette LAB** avec le couple 1.0.73/1.0.25, sous réserve du prévol du site choisi. Admission, bail, transferts initiés successivement des deux côtés et OFF observés. |
| CLI de contrôle | **GO de recette LAB** pour les commandes d’inspection et OFF éprouvées, avec les codes de refus vérifiés sur le client installé. |
| TLS/TCP L3 Wintun, transit /32 signé sans DNS | **GO de recette LAB** avec le serveur 1.0.74, le client Wintun 1.0.26 et le pair TAP 1.0.25 au second hub routé. Deux transferts de 1 Mio vérifiés par empreinte. La destination hors du /32 reste sans route. Une nouvelle révision retire l’ancienne session L3 et sa route. Le témoin L2 garde son socket et sa génération. OFF ramène le client Wintun au repos. |
| Rejeu TLS/TCP L3 Wintun sur le couple 1.0.75/1.0.27 | **GO de recette LAB** pour la route /32 seule, avec le pair TAP 1.0.25 au second hub. Transferts initiés et vérifiés dans les deux sens, destination hors droit sans route, OFF observé. Les deux MSI viennent de `373aceeadde9538a07fe24951a4ee57e5fbbdd64`. |
| TLS/TCP L3 Wintun et quota signé de la seule paire routée | **GO de recette LAB** avec le serveur 1.0.76, Wintun 1.0.27 et le TAP 1.0.25 au second hub. Route /32 sans DNS signé, UDP dans les deux sens et OFF Wintun vérifiés. À 16 Mbit/s offerts, le quota signé de paire porte la réception à 16,000 et 15,927 Mbit/s. Son retrait rétablit le débit ordinaire autour de 9,5 Mbit/s. Le témoin TAP conserve sa session pendant les deux révisions. Rejouer avec le quota choisi explicitement dans la gestion et observer le retour s’il doit être retiré. [Mesures natives](evidence/campagne-20261212/maxwell/p0-modes/wintun-routed-budget-1076-aba.json) |
| Couple standard 1.0.78/1.0.29 sur installation peuplée | **Installation, démarrage du moteur et contrôle CLI vérifiés en LAB.** Au premier démarrage, le port de statut était occupé par la gestion locale. Sa réouverture dynamique par le service propre à la fixture a libéré le port, puis le moteur a appliqué la r5 avec le manifeste et les liaisons inchangés. CRL lue depuis les deux clients. La 1.0.29 passe les commandes d’inspection et deux refus locaux. Le profil TAP r5 a été exporté. Les deux clients ont accepté OFF depuis Idle. Aucun ON ni transfert n’a été tenté sur ce couple. [Preuve du couple installé et du démarrage](evidence/campagne-20261212/maxwell/p0-modes/standard-1078-1029-startup.json) |
| L3 Wintun avec DNS signé | **NO-GO pour ce scénario.** Le client installé rend `signed_dns_restitution_unavailable` avant création de l’adaptateur et avant toute écriture DNS. Le fournisseur Windows du parcours Wintun doit permettre de retirer uniquement la règle de la session, y compris face à une modification concurrente. Le client 1.0.26 réconcilie un ancien journal après preuve positive d’absence locale et effective. |
| WSS direct L3 Wintun, route signée sans DNS | **GO de recette LAB** avec le serveur 1.0.74, Wintun 1.0.26 et le pair TAP 1.0.25. L’ajout de l’écoute conserve le témoin TLS. Après contrôle de l’accessibilité de l’écoute, 1 Mio est reçu dans chaque sens avec empreinte concordante. OFF est vérifié. |
| WSS L3 via HTTP CONNECT, route signée sans DNS | **GO de recette LAB** avec le serveur 1.0.74, Wintun 1.0.26 et le pair TAP 1.0.25. Le CONNECT 200 ouvre un seul amont et livre 1 Mio dans chaque sens avec empreinte concordante. Le 407 n’ouvre aucun amont. Le client revient au repos et le témoin TLS reste admis. L’opérateur vérifie la destination et le proxy lors de la revue du profil. |
| TLS/TCP L3 via HTTP CONNECT, route signée sans DNS | **GO de recette LAB** avec les mêmes versions et une revue dédiée du profil TLS/TCP. Un seul amont et 1 Mio vérifié par sens. Le superviseur observe `tls_tcp`, puis OFF retire la route et les sockets. |
| WSS L2 via HTTP CONNECT | Le couple historique 1.0.71/1.0.23 a transféré 1 Mio par sens. Le refus 407 a préservé le témoin TLS sans amont ni repli direct. Les mêmes contrôles sont à rejouer si la recette retient un autre couple pour ce mode. |
| OpenVPN, SSTP, WireGuard, IPsec et PPP sur Windows | **À qualifier** sur des instances et des identités de recette dédiées. Consigner le fournisseur réellement admis, le trafic et les refus propres à chaque protocole. |
| Carte et trunk physiques, HA et retour produit après commit MSI | **À qualifier** après vérification du banc et de sa procédure de retour. |

Le **GO de recette** se prononce scénario par scénario sur les versions, le parcours et le banc effectivement observés. Reporter un blocage avec l’étape, le motif et la preuve manquante. Les essais Npcap sur LAN virtuel, le 802.1Q sur le fil, les charges longues et les fournisseurs natifs sont des cellules distinctes. Les résultats d’un environnement de test local sur sources complètent les preuves des MSI installés.

**NO-GO production.** Le choix du serveur de recette, les prérequis locaux particuliers et les opérations éventuelles de mise en service relèvent des décisions et reçus privés. Cette fiche fournit le parcours à exécuter manuellement après le prévol.
