# Préparation du banc AD P3 sur SRV-01

Le propriétaire a validé deux forêts de fixture isolées. Le commutateur `KVP-P3-AD` (`be042c1c-d41b-4024-9254-966cb6986736`) a été créé en mode `Private`. Le média Windows Server 2025 Standard index 2 a été vérifié avec le SHA‑256 `52519F61D7FAD63B690F0437D5613A00069BD7E4DB239219C8A584E37EA678D7`. Les deux ressources ont un VHDX dynamique autonome sur `F:`, deux vCPU, une mémoire dynamique 2/2/4 Gio, Secure Boot et vTPM. Le prévol prévoyait 16 Gio au maximum avec le banc P5 encore actif, sous le plafond de 24 Gio. [Ressources et média](p3-host-media-and-switch.json) · [Plan P3/P7](PLAN-P3-P7.md)

| VM Hyper‑V et nom Windows prévu | GUID | VHDX |
| --- | --- | --- |
| `KVP-P3-DCA` | `29bbf96b-2033-4836-ad13-16df47d1edf9` | `F:\KermariaVPN\VM\P3-AD-20261210\KVP-P3-DCA\system.vhdx` |
| `KVP-P3-DCB` | `1061fe2b-6686-4d1a-855a-a155af629a00` | `F:\KermariaVPN\VM\P3-AD-20261210\KVP-P3-DCB\system.vhdx` |

Les VM démarrent sans raccordement réseau. Une référence d’amorçage distincte a été préparée par invité dans le coffre opérateur. La référence commune n’est pas introduite dans OOBE. Les deux VM ont avancé avec les paramètres régionaux français et l’option Windows de report de la clé de produit. Les deux consoles VMConnect exactes, titrées `KVP-P3-DCA sur KERMARIA-SRV-01.home.bzh` et `KVP-P3-DCB sur KERMARIA-SRV-01.home.bzh`, sont ouvertes sur **Paramètres de personnalisation**, avec l’initialisation du compte Administrateur intégré. Aucune saisie d’identifiant ou de secret n’a été faite dans la console. [Création DCA](p3-dca-provisioned.json) · [Création DCB](p3-dcb-provisioned.json)

À 12 h 52 min 27 s Paris, DCA et DCB sont les deux seules VM KVP en cours d’exécution, avec **4 Gio alloués**, 8 Gio maximum, battements disponibles et les deux cartes réseau déconnectées. Le commutateur `KVP-P3-AD` reste privé et les deux VM y sont encore non raccordées. L’opérateur doit saisir et confirmer sur chacun des deux écrans un mot de passe Administrateur propre à la fixture, sélectionner **Terminer** et signaler l’écran de connexion. Aucune valeur n’est à envoyer dans le chat. [Reçu du geste opérateur](p3-oobe-operator-handoff.json)

La validation de l’accès initial après la fin de l’OOBE et les checkpoints propres précèdent l’ajout des rôles AD. Les deux serveurs n’ont encore aucun rôle ni forêt de qualification installés. Le plan de recette prévoit ensuite les domaines de fixture et leurs zones DNS privées, sans passerelle ni accès à HOME.BZH. [Accès Windows LAB](../../../lab/common/ACCES-WINDOWS-LAB.md)

## Fin de l’OOBE et points de retour propres

À 15 h 25 Paris, les deux fenêtres VMConnect affichaient le verrouillage Windows. SRV‑01 confirmait 4 Gio alloués au LAB, deux cartes déconnectées et le commutateur `KVP-P3-AD` privé sans membre. PowerShell Direct a ensuite confirmé sur les deux invités `IMAGE_STATE_COMPLETE`, `OOBEInProgress=0`, `SystemSetupInProgress=0`, Secure Boot actif et vTPM présent. Les serveurs étaient hors domaine, sans route par défaut et avec le rôle AD DS disponible avant installation. Aucun champ de mot de passe non vide n’a été observé dans la réponse mise en cache.

| Invité | Accès administratif confirmé | Arrêt invité et point propre hors réseau |
| --- | --- | --- |
| `KVP-P3-DCA` | 15 h 33 min 52 s via la référence DPAPI dédiée du compte intégré, RID 500. La première sonde d’amorçage a été clôturée sans verdict. | 15 h 35 min 32 s, `P3-DCA-WINDOWS-CLEAN-20261210`, `3c4aae25-d98a-4872-b90c-961ed6fc9c94` |
| `KVP-P3-DCB` | 15 h 30 min 10 s via sa référence DPAPI d’amorçage distincte. | 15 h 32 min 03 s, `P3-DCB-WINDOWS-CLEAN-20261210`, `d77ae5e8-0fe7-448c-bb56-b2ec6c7dc569` |

Les deux points ont été relus avec les VM `Off`, aucune session interactive au prévol et leur VHDX système propre comme parent. Autonomes avant raccordement, ils servent de retours pré-AD. Les références du coffre restent sur RDC‑07. Aucun secret ni contenu du fichier de réponse n’a été publié.

## Adressage statique vérifié après redémarrage

À 15 h 42 min 02 s Paris, les deux VM ont confirmé leur IPv4 manuelle `/24`, conservée dans `PersistentStore` et présente à l’état `Preferred` dans `ActiveStore` après un nouvel arrêt-démarrage normal. Le contrôle observe DHCP IPv4 et transfert IPv4/IPv6 désactivés, zéro route par défaut IPv4/IPv6 et aucun serveur DNS IPv4 à ce stade. Le seul commutateur relié est `KVP-P3-AD`, privé, dont elles sont les deux seuls membres. Le total alloué au LAB avant le redémarrage était de 4 Gio, pour une enveloppe maximale de 8 Gio sur ces deux VM.

| Invité | MAC | IPv4 | Dernier démarrage observé, Paris |
| --- | --- | --- | --- |
| `KVP-P3-DCA` | `00155D00D492` | `10.193.73.10/24` | 15 h 40 min 56 s |
| `KVP-P3-DCB` | `00155D00D493` | `10.193.73.20/24` | 15 h 40 min 54 s |

Sur DCB, `Get-NetIPInterface -PolicyStore PersistentStore` renvoyait des valeurs vides pour `Dhcp` et `Forwarding`, tandis que `Get-NetIPAddress -PolicyStore PersistentStore`, `netsh interface ipv4 dump` et son équivalent actif montraient bien l’adresse statique. La relecture du nouvel état actif après redémarrage a confirmé les deux valeurs `Disabled`. Aucune réécriture du réglage DCB n’a été nécessaire.

## Santé native des deux forêts

`Install-WindowsFeature AD-Domain-Services -IncludeManagementTools`, puis `Test-ADDSForestInstallation` et `Install-ADDSForest` ont renvoyé un succès par invité. Chaque forêt a son propre compte de restauration protégé sur RDC‑07. L’avertissement Windows sur la délégation DNS de la zone parente `.test` correspond au banc autonome, qui ne crée aucune délégation parente.

| Invité | Forêt et domaine | Dernier démarrage, Paris | Preuve santé, Paris |
| --- | --- | --- | --- |
| `KVP-P3-DCA` | `p3a.kermaria.test` (`P3A`) | 15 h 54 min 21 s | 15 h 55 min 45 s |
| `KVP-P3-DCB` | `p3b.kermaria.test` (`P3B`) | 15 h 50 min 58 s | 15 h 54 min 15 s |

PowerShell Direct a confirmé le jeton du compte `Administrateur` dans chaque domaine, RID 500. `Get-ADDomain` et `Get-ADForest` confirment deux forêts distinctes, chacune à un domaine, au niveau fonctionnel Windows Server 2025. `NTDS`, `DNS` et `Netlogon` sont actifs. Les deux zones locales, la zone du domaine et `_msdcs.<domaine>`, sont intégrées à AD. Le SRV LDAP retourne le FQDN du contrôleur prévu sur TCP 389, les partages `SYSVOL` et `NETLOGON` sont disponibles et aucune route par défaut IPv4 ou IPv6 n’est présente. Chaque DC utilise son propre résolveur sur `127.0.0.1` après promotion. Cette preuve couvre AD et DNS sur les deux contrôleurs. La preuve LDAPS et celle du service VPN exigent leurs contrôles dédiés.

## Résolution conditionnelle et approbation de fixture

À 15 h 56 Paris, `Resolve-DnsName` a retourné le contrôleur attendu en interrogeant le pair directement et via le résolveur local dans chaque forêt. Chaque redirecteur conditionnel est intégré à son domaine, cible uniquement l’adresse privée du DC de l’autre forêt et désactive la récursion de repli pour cette zone.

À 15 h 58, la relation de forêt unidirectionnelle a été relue `Outbound` sur B et `Inbound` sur A. B conserve l’authentification sélective et le filtrage SID. Un appel Windows `VerifyOutboundTrustRelationship` sur B a confirmé l’approbation à 15 h 59. Aucun droit applicatif n’a été attribué. L’identité effective du service VPN doit d’abord être observée, puis recevoir le droit d’authentification sur la seule cible DCB et les droits de lecture nécessaires sur les objets de fixture. Le test sous cette identité doit confirmer le bind LDAPS, le SID, le groupe et les refus attendus.

## TLS LDAPS de fixture sur DCB

`certreq` a créé sur DCB une demande RSA 3072 pour le seul `kvp-p3-dcb.p3b.kermaria.test`, avec clé machine déclarée non exportable. L’autorité distincte `Kermaria P3 TLS Fixture 20261210` a signé le certificat et la CRL n°1. Sa clé CNG dédiée est non exportable sous l’opérateur RDC‑07. Seuls l’émetteur public, le certificat public et la CRL ont été transférés. La racine publique a été importée uniquement dans les magasins invités de DCB et DCA pour cette preuve. La chaîne de signature de code et le magasin Hyper‑V sont restés intacts.

| Objet public | SHA‑256 |
| --- | --- |
| Certificat LDAPS | `EECAA148DB9250D3CB6A580870FFF155C8C864D650E643D0D10726810F94E249` |
| Autorité TLS de fixture | `BE21680188A054407C255793DE6000EFC448AFDF649C0960359B8B3E6F9346E5` |
| CRL n°1 | `ACAC3CC46F1D9F2B2D1F7D2381A3EC5F5B182989208CC5A2E062CEB8E1E7B65B` |

À 16 h 04, DCB confirme la clé serveur associée, la publication de la CRL sur `http://10.193.73.20:18091/ca.crl` et l’actualisation native `renewServerCertificate` réussie. La règle TCP 18091 se limite à la carte privée de B et aux sources `10.193.73.10` et `10.193.73.20`. La publication est un témoin de recette de 12 h, lancé en tâche dédiée, sans déclencheur au redémarrage. La CRL est valide jusqu’au 13 décembre 2026 à 16 h 00 Paris. Vérifier la disponibilité du témoin et sa fenêtre avant la future recette de service.

À 16 h 06 min 32 s Paris depuis DCA, Windows confirme HTTP 200 au SHA CRL attendu, TLS 1.3, validation de la chaîne `Online/ExcludeRoot/NoFlag` et EKU serveur. Le nom TLS incorrect est refusé. `LdapConnection` sur TCP 636 lit le RootDSE `DC=p3b,DC=kermaria,DC=test` sans authentification applicative. Le bind Negotiate sous l’identité effective de gestion du futur VPN et les lectures SID/groupe restent à établir.

[Reçu natif LDAPS P3](p3-ldaps-native-preflight.json)

## Sauvegarde des contrôleurs

Les deux exports Hyper‑V en mode `CaptureDataConsistentState` ont abouti alors que les DC restaient `Running`. À 16 h 09 min 07 s Paris pour DCA et 16 h 10 min 41 s pour DCB, la configuration `.vmcx` était vérifiée par SHA‑256 et chaque image différentielle pointait sur le `system.vhdx` de son propre export. Les points propres antérieurs à AD sont conservés. Le LAB utilisait 4 Gio. Les exports sont protégés sur `F:\KermariaVPN\VM\P3-AD-20261210\P3-DC-BACKUP-20261210`, sur le même hôte. Leur restauration conjointe reste à qualifier. [Reçus d’export et chaînes](p3-dc-vss-export.json)

## Invités VPN et client P3

Après validation des exports, `KVP-P3-VPN` (Windows Server 2025 Standard) et `KVP-P3-CLIENT` (Windows 11 Pro 25H2) ont démarré depuis leurs VHDX autonomes, issus des WIM épinglés. Chaque invité a deux vCPU, une mémoire dynamique 2/2/4 Gio, Secure Boot, vTPM et une réponse OEM sans secret. À 16 h 25 Paris, les deux cartes des nouveaux invités étaient déconnectées. Le LAB allouait 8,28 Gio, pour un maximum configuré de 16 Gio et 59,38 Gio libres sur SRV‑01. Les points de retour propres et les jonctions aux forêts attendent la fin de l’OOBE et la vérification des accès initiaux. [Reçus de provisionnement](p3-endpoints-provisioned.json)

Les MSI 1.0.64 serveur et 1.0.20 client correspondent aux SHA‑256 `B4FBBEAA72FFD18EE32528067BB0FF39B2B9AF58ABBF0960C47C8AA7B5D69810` et `F0A87F619CA2091023633343AC39E1A03316661A65952279AD98B263AE29C6EE`, avec Authenticode `Valid` sous l’opérateur RDC‑07. Le contrôle LocalSystem sur les invités cibles et les installations ne sont pas encore exécutés.

Les deux consoles VMConnect exactes sont ouvertes. Sur `KVP-P3-VPN` (`af6c3b69-e1fa-43ce-9eba-1720c6b3ddad`), le report natif de l’activation mène à **Termes du contrat de licence**. Sur `KVP-P3-CLIENT` (`165b78e9-b3ba-4ac5-a383-b4d7c7e219d1`), l’écran affiche **Veuillez consulter le contrat de licence**. Les deux validations restent au propriétaire. Après la personnalisation hors réseau, les références DPAPI propres aux deux administrateurs locaux sont nécessaires pour confirmer les accès, sans valeur dans le chat.

### Dernier état avant changement de priorité

L’OOBE et l’accès administrateur ont ensuite été vérifiés sur les deux invités. Les points propres hors réseau sont `7baed87c-2821-4acd-9fcb-e1893f04a9ac` (VPN) et `d70f46fd-0d68-48d5-a1a0-2761cda2eea6` (client). Le mode `ProductionOnly` a été utilisé pour chaque capture, puis le réglage initial a été remis.

À 16 h 47 Paris, VPN était joint à A avec canal sécurisé vérifié, `10.193.73.30/24`, DNS A et aucune route par défaut. L’opération de préparation, preuve SYSTEM et installation du MSI serveur a été rejetée avant exécution par `CreateProcess … blocked by policy`. Le service de gestion était absent lors de la lecture indépendante. Le client restait hors réseau et hors domaine, avec une session locale ouverte et `Restricted` observé. Aucune installation ni jonction du client n’a été lancée dans cette fenêtre.

MSI-FRESH a seulement démarré hors réseau avec son parent HVCI préservé. À 16 h 50, l’installation 1.0.64 existante et le jeton du service sous LocalSystem ont été relus sans exécuter de MSI. La réorientation vers SRV‑25 a arrêté le lot avant le raccordement ou la jonction de cette VM. [Inventaire SRV‑25](../srv25-readonly-20261210/RELEVE.md)

Le 11 décembre à 05 h 41 Paris, `KVP-P3-VPN` a été arrêté normalement pour réserver 4 Gio d’enveloppe LAB. Le prévol de cet invité membre de la forêt A confirmait zéro session interactive, service Kermaria, rôle DC actif et route par défaut. Son point de retour et sa liaison privée ont été conservés. [Relevé de libération](p3-vpn-off-p1-window.json)
