# Proposition de remplacement pour la qualification native

**État : proposition préparée, non autorisation. Aucune révision 2 publiée et aucune nouvelle identité activée au moment de cette rédaction.** La revue interactive doit encore être préparée dans la console 1.0.18 et confirmée par l'administrateur.

## Périmètre proposé

- SRV-25 uniquement pour le moteur Kermaria ; client de fixture `KVP-NDIS080-CLIENT-B-20261111` sur SRV-01, adresse de transport constatée 192.168.100.151.
- Organisation `org-7dff84e7-3ebc-4fa1-8423-b77a0920af26`, hub `hub-f6644268-2305-46bb-a645-26af7c332e03`.
- Même autorité de politique `authority-ff550940-a6aa-4bf8-a3b2-7f7cb92b5e9a`, même émetteur protégé et même continuité de publication : ADVANCE 1 → 2, sans nouvelle GENESIS.
- Remplacer la seule liaison cliente sélectionnée ; conserver port 2900648088, MAC 02:17:11:00:00:02, VLAN virtuel 4017, modes L2/L3, voisin 10.254.217.2 et routeur 10.254.217.1 sur 10.254.217.0/30, règles existantes et plafond de deux sessions.
- Politique de sept jours à partir de sa publication. Les matériaux PKI de cette fixture doivent couvrir cette échéance ; leur plus petite expiration est le 25 novembre 2026 à 07:08:49, heure de Paris. La publication de sept jours doit donc intervenir avant le 18 novembre à 07:08:49, heure de Paris.
- TLS moteur 18443, contrôle local 19443 ; MGMT 9443 et SSTP/443 conservent leur configuration. Aucune règle de pare-feu supplémentaire sur SRV-25 n'est proposée.

## Identités publiques

| Élément | SHA-256 du DER ou de la CRL |
| --- | --- |
| Ancien client, retiré de cette liaison seulement | `1051D3D2269A42506590958F772B6A0394AD559096451922B7807F9326DCA3FB` |
| Nouveau client sur LAB_B | `59B398C091A0A08DF7D09A0D0FE9EC852C640D5EE5BAA4BC6B3B699AEC618298` |
| Nouvelle racine X.509 de fixture | `A1A8480129486BBAC7D5130F7E511A1ABC3CF2C74585F3DB8A421E60ED689BFE` |
| Nouvelle feuille serveur moteur | `2CC79B35E47B7004A3EAF4D57A0DBC47E3B8029C98E17DB866DC86D659A60747` |
| CRL de fixture numéro 1 | `85FF20E0689F7749D8D782D00D78AFFB2AE6A402405D7F51EC4E5A11E0078E3D` |

La nouvelle racine est une autorité indépendante de test, créée dans la VM LAB. La CA HOME.BZH n'a pas été modifiée. Le retrait de l'ancien client de cette liaison ne révoque pas son certificat auprès de sa CA et ne modifie pas ses éventuels autres usages.

Les clés cliente et d'émetteur restent non exportables sur LAB_B. La clé serveur reste non exportable sur SRV-25 ; seul son CSR public a été transféré pour signature. La feuille serveur a été associée à cette clé dans MachineMy après validation de chaîne avec confiance personnalisée et révocation Online. Aucune racine LAB n'a été ajoutée au magasin Root global de SRV-25. La nouvelle feuille n'est pas celle du listener MGMT.

La CRL publique est servie par un service de fixture sur LAB_B, à `http://192.168.100.151:18080/client-base.crl`. La règle entrante de cette seule VM est limitée à ce port/adresse et aux sources de qualification .151, .152 et .225. La signature et la fraîcheur restent contrôlées ; HTTP ne transporte aucune clé privée.

## Conservation et retour arrière

Les fichiers de préparation originaux, l'ancienne identité serveur, les métadonnées des services et les sauvegardes privées locales sont conservés. Les nouvelles configurations doivent réutiliser les références des journaux, clés HMAC et jetons existants. Le dernier état vérifié du journal anti-rejeu est 306 octets, SHA-256 `165E05C5D3BA35C9516BCAAEEBD422F6045E4FB466CEA1B8635727927D95372B`.

Après publication/application de la nouvelle révision, un retour aux anciens droits se ferait par une nouvelle révision signée conservant la continuité. Aucun journal plus ancien ne doit être restauré. Le point de contrôle de révision 2 doit être placé et vérifié séparément avant démarrage avec cette politique. Aucun droit ne découle de ce document ni du profil client préparé.

## Vérifications déjà exécutées et limites

OpenSSL a vérifié signature propre de la racine, signature de la CRL, chaînes strictes avec contrôle de révocation, usages client/serveur et nom DNS du serveur. L'association CNG côté SRV-25 a confirmé la chaîne Online, la clé machine non exportable et l'absence de modification de la confiance Root globale.

Le profil public candidat a passé `ProductionProfileReview.Inspect` du vrai client. Son hash typé est `FE1E3CB1821637A354745FCA45EBE793BE7E2B5C5580B1AA20DECEF5F7665E74`. Cette inspection ne lance ni réseau ni VPN ; il n'est pas encore installé comme profil actif.

La nouvelle UI a passé TypeScript et 21 tests, dont les interactions FR/EN avec API simulée. La version serveur 1.0.18 est installée. Admission KVP, interfaces et trafic natifs L2/L3, captures, révocation, reconnexion, HA et mises à jour restent à tester.
