# SRV‑25 · recette de préproduction du 10 décembre 2026

Au 11 décembre, 07 h 47 Paris, le serveur 1.0.65 négocie TLS 1.3 et ALPN `kermaria/4` sur TCP 18443 et 2026 depuis RDC-07. SslStream valide le nom `KERMARIA-SRV-25.home.bzh` avec révocation en ligne et observe la même empreinte DER sur les deux écoutes. Le relevé Kerberos précédent confirme gestion, moteur, RRAS et SSTP actifs. Verdict transport seulement. L’admission du profil et les flux de recette restent à exercer. [Reçu TLS natif du 11 décembre](srv25-tls1065-current-1211.json)

À 07 h 56, le relevé Kerberos ne compte aucune connexion TCP établie sur les ports 443, 1723, 9443, 18443 et 2026 à cet instant. La gestion et le moteur 1.0.65 restent actifs, avec reçu r6 `applied` au SHA-256 `cea7ddaa2a8d149c5c34076ac57347714b8018b75d47c39a84c2010ca78d369d`. À 07 h 59, le candidat 1.0.69 est déposé dans un dossier de préproduction dédié et passe la vérification d’empreinte, Authenticode et révocation en ligne sur SRV-25. La version installée demeure la 1.0.65. [Prévol 1.0.65](srv25-1069-readonly-preflight.json) · [Dépôt vérifié 1.0.69](srv25-1069-staged.json)

## Mise à niveau SRV-25 vers la 1.0.69

Le 11 décembre, point de retour Hyper-V `086ce994-04fc-403b-87a9-e01d50335302` créé en mode ProductionOnly. La VM reste Running et la filiation active est vérifiée vers le disque de la 1.0.65/r6. Le point contient une capture d’état Off et aucun retour de ce point n’a été exécuté. À 08 h 11 min 42 s, après relecture de zéro connexion établie sur les cinq ports suivis et du reçu r6, Windows Installer lance la mise à niveau exacte, sans redémarrage du serveur. L’opération rend 0 à 08 h 13 min 11 s. Les diagnostics de rattachement et de commit moteur rendent chacun `ok`. SHA-256 du journal `A0FE0C9B45E177C37150D036A0D5A06BBCB49DCFC8E2E58CEB42A7AD0BDB2124`. [Point froid](srv25-1069-checkpoint-r6.json) · [Reçu Windows Installer](srv25-native-1069-upgrade.json)

**PASS mise à niveau, gestion et transport.** La gestion et le moteur 1.0.69 sont Running sans démarrage SCM manuel. RRAS, SSTP, le diffuseur CRL et le service annexe site-à-site gardent leurs PID. À 08 h 13 min 43 s, le moteur confirme le même SHA-256 de politique r6 ainsi que `admissionLoopRunning` et `controlHealthy`. La gestion HTTPS renvoie 200 sur `/api/v1/product`. TCP 18443 et 2026 négocient TLS 1.3 et `kermaria/4` avec le même certificat vérifié en ligne. L’admission VPN, les droits de groupe dans une session, le pont physique et les mesures de débit restent à exercer sur cette version. [Observation moteur](srv25-1069-engine-observation.json) · [API de gestion](srv25-1069-public-management.json) · [Sondes TLS](srv25-1069-tls-native.json)

## Parcours AD depuis la console 1.0.49

À 18 h 15 Paris, sur la console HTTPS de SRV‑25, le hub `Recette SSL HOME` est enregistré dans l’organisation `Kermaria`. La configuration LDAPS existante de l’organisation indique `kermaria-srv-17.home.bzh:636`, `home.bzh` et `DC=home,DC=bzh`.

Le compte individuel `kvp-recette-ssl@home.bzh` est créé dans le conteneur utilisateurs du domaine avec expiration le 10 décembre à 22 h 16 Paris. Le compte est désactivé et ne possède aucune appartenance de groupe ajoutée. La recherche effectuée depuis le formulaire **Liaisons VPN par utilisateur** dans la console retrouve cet UPN et affiche l’entrée comme désactivée, non sélectionnable. **Verdict** — découverte de l’identité depuis la console confirmée. L’attribution du droit, l’authentification avec le client 1.0.20 et le flux iPerf restent à exercer.

## Point de retour serveur

Avant la mise à niveau, SRV‑25 exécute Windows Server 2025 x64 26100 et Kermaria VPN Server 1.0.49, source `34315951`. Aucun socket TCP établi sur les ports 443, 1723, 18443 et 2026 lors du prévol. RRAS et SSTP sont actifs, PID 2260 et 1276. La requête statistique RRAS renvoie RPC indisponible. Le contrôle des sockets porte sur TCP. Les services tiers sont hors de l’opération MSI.

À 18 h 18, un checkpoint Hyper‑V ProductionOnly de SRV‑25 est créé sur SRV‑02 et relu avec sa filiation disque. ID `57104450-c0bf-4398-96ac-008a8a86f69c`, nom `SRV25-before-1064-recette-20261210`. Le MSI interne candidat 1.0.64, source `505e3517`, SHA‑256 `B4FBBEAA72FFD18EE32528067BB0FF39B2B9AF58ABBF0960C47C8AA7B5D69810`, est vérifié sur SRV‑25 avec Authenticode et révocation en ligne en session opérateur Kerberos.

## Premier essai de mise à niveau 1.0.49 → 1.0.64

De 18 h 19 à 18 h 21, `msiexec /i /qn /norestart` rend 1603. Le diagnostic natif de `BindInstalledServerEnginePackage` est `msi_pending_rights_unsupported` (SHA‑256 `CD5046F36C6DAC5406CDE98F295A0D8D4C47D37AC7013C0CE85A76EEA96B1FFF`). Le rollback `restore-engine-binding` rend `ok` (SHA‑256 `0DFAFD4BCDC1B9BDAD277B19B96A39858066AAFA98F6F5B529E2C2ADDEFD7535`). La 1.0.49 seule reste enregistrée, gestion et moteur sont relancés. RRAS, SSTP, le diffuseur CRL et la gestion annexe site-à-site gardent leur PID. L’API produit répond HTTP 200 et le moteur est de nouveau en écoute. Le checkpoint n’est pas appliqué. SHA‑256 du journal MSI `75565242791F69A57375D5EBB6F789771A28810787EA9FCC2EECFDCC23259DD6`.

Le reçu de renouvellement r4 est toujours en attente de clôture malgré la transition résolue avec observation du moteur. La 1.0.49 a écrit `StartWhenStopped`, puis cherche `startWhenStopped` dans le même reçu de transition. L’événement 79313 de la gestion signale `KeyNotFoundException`. À 18 h 24, la seule clé est renommée avec `false` conservé, après contrôle des empreintes de l’état propriétaire et de la transition résolue. L’original protégé est conservé. Propriétaire, groupe et DACL protégée ont été vérifiés avant et après. SHA‑256 initial `C35758DA77DE3B0CADB90E1B521E81D8CCCC2ACA03AE574CE4EAFABBCC89461E`, actif `6AA7EB3CC52077928409BC8B48EC15881A9A92EE06F80AFD6325450342E8F05A`. L’expiration, les droits et la r4 signée sont inchangés.

## Clôture de la r4 et deuxième essai

À 18 h 24 min 58 s, le mécanisme de renouvellement renseigne lui-même `outcome=applied` et crée l’intention observée. La tentative de 18 h 25 à 18 h 27 rend de nouveau 1603, cette fois avec `msi_engine_binding_failed`. Diagnostic SHA‑256 `D5568A6643E26C34ABA6171125491C67953B18A38E6A83452AD4FBF3823858A3`. Le rollback natif rend `ok`, la 1.0.49 seule reste enregistrée et les mêmes services tiers gardent leur PID. À 18 h 27, le contrôle d’admission authentifié du moteur retourne la r4 exacte `f905800867eb62d7084741edc6dcb2b6e685b87d441c33493c465e8f83671509`, valide et active. Journal MSI SHA‑256 `68E45069684EE74E64064873954C792A4EBB88E96200149CFB5DE2B210C347F3`.

La 1.0.49 a réécrit le reçu clôturé et l’intention en omettant les champs nuls. Le code exact de la 1.0.64 exige le champ imbriqué `custodianServerCertificateSha256`. Le correctif durable du lecteur `8adfee89` est postérieur à sa source `505e3517`. À 18 h 29, les seuls champs nuls de garde locale sont rétablis dans les deux documents clôturés, avec sauvegardes exactes et empreintes d’ACL. Le reçu passe de `A28198191CF61ACCC42E6FD6B8AA927A38608D81BAB72DEC9DD1F044A7EEEC66` à `858E46302676A57D7C6C6F6533590F92D4C8B6AE6F299B44913E3EE5741AFA98`. L’intention passe de `4F86DFA4C457110D7B9DCEB681DCCAE97A4811DD3EEFE152F84E3997470458BC` à `06DC2D073F76E2757AFDF47D6E70C35C8DE107717812D2DD4391DDC61FBF8EE2`. La r4, le verdict natif et la délégation restent identiques.

## Mise à niveau et contrôles après installation

De 18 h 30 min 17 s à 18 h 31 min 41 s, le même MSI rend **0**. Le ProductCode `{AA94B98F-ADE5-482F-AA42-636DA6B17025}` identifie la seule 1.0.64 enregistrée. `rebind-engine` et `commit-engine-binding` retournent `ok`. Journal SHA‑256 `C58F2196EB93F5A81EECC64A17DD4A1B2E1DD9388E81B5E9E89D582164599722`. À 18 h 32, la gestion répond en HTTPS et son binaire signé annonce `1.0.64+505e3517cff0bb041f7b67b71e9e1829dff2aeeb`. Le moteur confirme la r4 au SHA‑256 `f905800867eb62d7084741edc6dcb2b6e685b87d441c33493c465e8f83671509`, valide, contrôle sain et admissions actives. RRAS, SSTP, le diffuseur CRL et la gestion annexe site-à-site gardent leurs PID.

À 18 h 33, RDC‑07 négocie TLS 1.3 et ALPN `kermaria/4` sur `192.168.100.225:18443`, en validant le nom `KERMARIA-SRV-25.home.bzh` et la révocation en ligne. Un premier essai avec l’ancien nom public `kermaria-vpn.home.bzh` a été refusé pour discordance de nom. Le certificat présenté correspond au certificat DER configuré. Ce contrôle couvre le transport.

Le port Hyper‑V `Kermaria-L2-VLAN61` est en mode Access VLAN 61. La MAC correspond à `Ethernet 2` dans SRV‑25, GUID `{F8D65E2B-25F2-4A11-AF4A-C1F204014C7D}`, MAC `00-15-5D-64-0B-04`, Npcap 1.10.7 chargé. L’essai suivant exige le pont signé et le droit L2 observés sur ce hub, puis DHCP du TAP, ICMP court vers la passerelle VLAN 61 et déconnexion. TCP 5201 reste réservé à un trajet déjà permis, sans changement UniFi. [Reçus natifs consolidés](srv25-recette-1064-native.json).

À 18 h 49, le même contrôle depuis RDC‑07 réussit sur TCP 2026 avec TLS 1.3, ALPN `kermaria/4` et le même certificat vérifié en ligne. L’inventaire Hyper‑V confirme que le pair DEV est arrêté sur un switch privé de SRV‑01. Kermaria-IPsec-A est arrêté et son interface de service est déconnectée. Le réseau de transport IPsec directement connecté à SRV‑25 reste à établir avec un pair de recette. [Reçus natifs](srv25-recette-1064-native.json).

## Droit L2 signé et régression LDAPS

La 1.0.64 refuse la recherche à la racine HOME. Via LDAPS avec renvois désactivés, le contrôleur retourne un résultat exact et cinq renvois. Il retourne un résultat et zéro renvoi avec `CN=Users,DC=home,DC=bzh` ou avec le contrôle LDAP DomainScope sur la base de domaine. La base a été restreinte par la console de SRV-25 pour la recette. Le compte temporaire s’authentifie par liaison LDAPS depuis RDC‑07. Le correctif durable est intégré dans `af9c6273` avec essais des réponses incomplètes et de l’appartenance AD. La version installée reste la 1.0.64.

Le moteur confirme la r5 au SHA-256 `d7ddf93a2df6672b5a2cb95a52206e2de3de90301f8a47281ef5f9c29e58c0c8`, reçu `applied`. Cette révision rattache le compte temporaire et la MAC du TAP au segment virtuel VLAN 61. La vérification du certificat réussit dans le formulaire client 1.0.20. Le pont, la session et le trafic DHCP ou ICMP restent à exercer. L’expiration du compte de recette est fixée à 19 h 32 Paris. [Reçu du lot](srv25-l2-r5-ldaps.json).

## Pont L2 et restitution

La console 1.0.64 propose quatre filtres NDIS pour Ethernet 2 avec des GUID différents et omet le GUID approuvé. Le pilote Npcap ouvre pourtant exactement `NPF_{F8D65E2B-25F2-4A11-AF4A-C1F204014C7D}` avec le type Ethernet DLT 1. Le contrôle a fermé le descripteur sans lire ni injecter de trames. `GetIfTable2Ex` retrouve la carte sans liaisons IPv4 ou IPv6 et marque les quatre lignes de filtre avec `0x02`. Aucune interface de filtre n’a été sélectionnée.

La base LDAPS `DC=home,DC=bzh` est rétablie dans la console, le compte temporaire est désactivé et sa référence locale supprimée. Le moteur confirme la r6, SHA‑256 `cea7ddaa2a8d149c5c34076ac57347714b8018b75d47c39a84c2010ca78d369d`, reçu `applied`. RRAS et SSTP sont actifs. La lecture directe du document signé reste protégée. La recette DHCP et ICMP attend un candidat où la console présente le GUID de la carte L2. [Reçus d’inventaire et de restitution](srv25-l2-r5-ldaps.json).

## Mise à niveau vers la 1.0.65 et inventaire natif

Le commit `708461ae` remplace l’inventaire dépendant de la pile IP par IP Helper et exclut le bit FilterInterface. La 1.0.65 inclut aussi le correctif LDAPS `af9c6273` et le lecteur des champs nuls du renouvellement `8adfee89`. Tests inventaire, compilation des ponts access/trunk et LDAPS réussis sur le code intégré.

Le MSI interne signé `574A7DB416B8398E652CC3DA08452351ACFD2D20ED91F704F964618D1F02C1AF` a été copié dans Releases et vérifié sur SRV-25 avec chaîne et révocation en ligne. Checkpoint ProductionOnly sur la r6 `43de9ceb-90ed-4ba5-b8ef-547aa9cbb21c`. Mise à niveau 1.0.64 → 1.0.65, code 0 à 19 h 33 min 52 s. Rattachement et commit moteur `ok`. Le moteur confirme la r6 d’origine active et saine. RRAS, SSTP, le diffuseur CRL et le service annexe site-à-site gardent leurs PID.

À 19 h 35, un appel natif en lecture seule au catalogue installé retourne exactement `Ethernet 2` et son GUID `f8d65e2b-25f2-4a11-af4a-c1f204014c7d`, état Up, zéro interface de filtre de cet adaptateur et `InterfacePresent=true`. La recette de signature du pont, d’admission et de trafic reste ouverte. [Reçu du candidat installé](srv25-recette-1065-native.json).

À 20 h 36, la DLL exacte du MSI 1.0.65, de même SHA‑256 que celle installée sur SRV‑25, retrouve une entrée exacte et désactivée sur la base de domaine HOME via LDAPS. La sonde s’exécute sous le compte opérateur de RDC‑07. Le parcours de recherche depuis la console sous l’identité du service reste à exercer. [Reçu du candidat](srv25-recette-1065-native.json).

À 21 h 37, le service du client installé 1.0.20 accepte la revue du certificat de SRV‑25 1.0.65 sur TCP 18443, avec le transport de gestion déjà utilisé sur RDC‑07. L’empreinte correspond à celle publiée pour l’écoute. L’état reste Idle et aucune connexion ou trame du TAP n’est demandée. [Reçu du candidat](srv25-recette-1065-native.json).

## Groupes AD et commandes du client installé

À 22 h 39, le code exact du MSI 1.0.65 exécuté sur RDC‑07 authentifie un compte de recette par LDAPS sur chacun des trois domaines HOME.BZH. Pour chaque base de domaine, l’ajout au groupe de sécurité de recette autorise l’identité, l’énumération retrouve exactement ce membre, puis son retrait et la désactivation du compte rendent chacun un refus. Le compte HOME existant a été réutilisé. Un compte dédié a été créé dans chaque domaine enfant et un groupe dédié dans chacun des trois domaines. Les trois comptes sont désactivés et les groupes vides après l’essai. La console de la passerelle, l’application du droit de groupe et le trafic VPN restent à exercer.

Sur le client 1.0.20 installé, sous jeton Windows standard, les commandes d’état, de liste des profils et d’inventaire retrouvent le TAP de recette. Une demande de revue du certificat par adresse IP est refusée pour le nom du serveur, et le pipe se ferme sur la demande de revue d’un fichier depuis ce jeton. L’état reste Idle et la liste des profils est inchangée. [Reçu du candidat](srv25-recette-1065-native.json).

## Contrôle hors installation des livrables

L’extraction du MSI serveur 1.0.65 confirme les 2 394 associations ID, chemin et empreinte, le CMS détaché et la chaîne avec révocation en ligne. L’audit du contenu extrait ne retrouve aucun des six marqueurs de qualification recherchés. WiX avertit que la décompilation omet une relation de permission. La lecture directe des tables Windows Installer confirme la relation vers la création de SERVERFOLDER, la DACL attendue et l’ordre des actions. Cet essai ne mesure pas l’ACL effective après installation. Les tables du MSI client 1.0.20 confirment l’identité, la mise à niveau de la même famille, le choix de conservation et l’ordre du rollback. [Reçu du candidat](srv25-recette-1065-native.json).

## Non-régression du commit exact de la 1.0.65

Sur le commit `708461ae`, 98 tests Rust passent. Le lot inclut le segment compilé par la console puis traversé par TLS et l’endurance bidirectionnelle en boucle locale de 60 s avec 12 001 trames et 8 344 060 octets vérifiés par sens. Huit exécutions .NET ciblées couvrent l’inventaire et les règles de pont, la recherche et les groupes AD, les droits locaux, le rattachement MSI et la garde de transit. La suite HTTP Control API passe en boucle locale. Ces essais s’ajoutent aux preuves natives du MSI installé et du catalogue sur SRV-25.

La sonde de recherche sous LocalSystem, lancée séparément de la console, s’arrête au chargement d’une dépendance avec `FileLoadException`. Sa tâche temporaire est retirée. Cette sonde ne donne pas de verdict LDAP sous l’identité du service. La recherche et l’autorisation par la console restent à exercer. [Comptes et empreintes des journaux](srv25-recette-1065-native.json).

## Référence RSC avant débit sur SRV-25

À 23 h 38, sur le GUID vérifié d’Ethernet 2, le RSC IPv4 et IPv6 est configuré actif, mais Windows le signale non opérationnel pour les deux avec `NetOffloadGlobalDisabled`. LSO IPv4 et IPv6 est actif. Les deux liaisons IP restent désactivées et Npcap reste lié. Sur SRV-02, le commutateur externe `vSwitch-VM` a son RSC logiciel actif et le port attesté est en Access VLAN 61. Le résultat ne prédit pas la taille des trames remontées par Npcap. Aucun réglage modifié et aucune mesure de débit dans ce prévol. [Relevé natif](srv25-recette-1065-native.json).

## Recherche HOME sous LocalSystem

Le 11 décembre à 00 h 04 min 28 s Paris, une tâche temporaire exécutée sous `S-1-5-18` sur SRV-25 a lancé `LookupUsers` du serveur installé 1.0.65 (`708461ae`). La DLL `0A187958…C8A5` a retrouvé l’unique entrée désactivée par LDAPS 636, à la racine `DC=home,DC=bzh`. Code de tâche 0. Le script de recette utilise les dépendances épinglées du MSI dans un contexte de chargement dédié. Les essais précédents du harnais avaient échoué dans le chargement .NET. PowerShell 7 sur SRV-25 embarque le client LDAP `10.0.0.5`, tandis que le MSI contient `10.0.0.14`. [Reçu et limites](srv25-recette-1065-ldaps-localsystem.json).

La tâche a été retirée. La gestion Kermaria et RRAS étaient actifs au contrôle suivant. Le scénario vérifie la recherche LDAP dans le contexte du compte de service. Les droits VPN par groupe, l’admission et le trafic restent ouverts.

À 00 h 07 min 55 s, la même méthode exerce `LookupUsers` et `LookupGroups` pour `home.bzh`, `clients.home.bzh` et `culturevap.home.bzh`, en paramètres de lecture temporaires. Sur chaque base LDAPS, le résultat désigne exactement le compte désactivé et le groupe de sécurité de recette. Code de tâche 0. À 00 h 08 min 12 s, gestion et RRAS sont actifs et le nombre de tâches temporaires est à zéro. [Reçu trois domaines](srv25-recette-1065-ldaps-three-domains.json).

À 00 h 33, `CommercialAdPolicyMembershipCore.Query` et `QueryGroupMembers` de la DLL installée sont exercés sous LocalSystem sur les trois domaines. Chacun rend `Denied` et zéro membre effectif pour le membre désactivé, `Allowed` et le seul SID attendu pour le membre actif, puis `Denied` et zéro membre après retrait. Les trois tâches rendent le code 0. La durée d’activation des comptes de recette est bornée à cinq minutes. Le retour vérifie les dates d’expiration d’origine, les comptes désactivés et les groupes vides. Les mots de passe et les droits VPN restent intacts. À 00 h 33 min 15 s, gestion et RRAS sont actifs et aucune tâche de recette LDAPS ne subsiste. [Reçu des neuf décisions](srv25-recette-1065-group-decisions.json).
