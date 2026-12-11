# MSI serveur 1.0.66 — mise à niveau neutre avant recette SSL

Le 11 décembre 2026 à 03 h 36 Paris, `KVP-SSL-MSI-FRESH` (`a2e92f39-ca7e-4212-8c24-db74665e9eb8`) a terminé la mise à niveau **1.0.64 → 1.0.66** avec Windows Installer `0`. Le MSI interne exact porte le SHA-256 `6056D82064025BC6DA92B4B88B85FAA44A8EF4AD5EAEB75D266C702E0F999A46`. L’invité Windows Server 2025 build 26100 est resté sans carte, sans route par défaut et avec Secure Boot, vTPM et HVCI actifs.

| Contrôle | Constat natif |
| --- | --- |
| Chaîne et empreintes | Sous LocalSystem `S-1-5-18`, Authenticode `Valid` et chaîne `Online / ExcludeRoot / NoFlag` pour le MSI et le binaire installé. Celui-ci correspond à `1690E6162B81A1103E2871426E9CFEE6005EA714F414A70C20CE538F4BF1F04A`. Les deux tâches de relevé ont été retirées. |
| DACL de la racine serveur | DACL protégée, propriétaire SYSTEM. Les ACE binaires concordent avec la table MSI. SYSTEM et Administrateurs ont le contrôle total, les Utilisateurs ont lecture et exécution. |
| Gestion locale | `KermariaVpnServerManagement` tourne sous LocalSystem. Le seul listener relevé est `127.0.0.1:49672`. `GET /api/v1/product` renvoie `200`, `configured=false`, `administratorConfigured=false`, `authenticationMode=unconfigured` et admission fermée en attente de politique autorisée. `GET /api/v1/configuration` sans authentification renvoie `401`. |
| Mise à disposition | MSI-FRESH reste `Running` hors réseau, sans service moteur ni frontal. Les 14 checkpoints sont conservés, retour froid `fc4c2963-0a24-458e-b38f-f33e0a06e1d1`. Speed8-CLIENT et le gateway historique sont `Off`. Le LAB alloue 10,01 Gio avec une enveloppe maximale active de 20 Gio. |

Le journal MSI brut est conservé sur RDC‑07 sous `.codex/builds/server-msi-1.0.66/ssl-msi1066-native-20261211/msi-1.0.66-upgrade.log`, SHA-256 `0C820B31D557939F76B60CE899BD33F599973E42E3DB35811BA9C040BFADDF5A`. [Provenance du paquet](../campagne-20261210/MSI-SERVEUR-1.0.66.md)

## Prévol des deux TAP dédiés

À 03 h 37 Paris, la lecture MSI-FRESH du registre de désinstallation, des périphériques réseau PnP, du magasin de pilotes et des services ne trouve ni OpenVPN, ni TAP-Windows6, ni Wintun, ni Npcap, ni client Kermaria dans le périmètre contrôlé. La coexistence du MSI client 1.0.20 avec le serveur et HVCI a déjà été observée sur cet invité. L’admission du pilote TAP sous HVCI reste à exercer.

Le paquet OpenVPN et son transform TAP vérifiés localement portent les SHA-256 `33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F` et `A4F3EF2629CAB76D2EEB86A043B5A2F6395D48981E5D6B074E3E827A3AF8ED5F`. Le pilote 9.27.0.0 a déjà passé un cycle natif sans réseau sur un Windows 11 distinct. La 1.0.20 exige l’empreinte `581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1` et l’identité propre du TAP. Le MSI OpenVPN contient des règles de mise à niveau. Avant toute installation, vérifier les produits apparentés et les pilotes en service pour écarter un remplacement. Un TAP officiel conforme et libre peut être attribué à sa seule session de fixture par GUID, instance PnP et MAC. [Preuve TAP Windows 11](client-windows11-tap-1020.json) · [Coexistence client et HVCI](client1020-server2025-hvci-native.json)

Le commutateur `KVP-SPEED8` `76a538b7-e6b0-4a7c-aefa-12283e8cce68` est privé sans port hôte. Les seuls ports sont ceux de Speed8-CLIENT et du gateway historique. Le prévol invité autorisé de Speed8-CLIENT à 03 h 41 Paris a confirmé les deux adresses historiques du lien, `198.18.90.2/30` et `198.18.10.2/24`, aucune route par défaut et aucune adresse du plan proposé sur cette carte. La proposition sépare le transport `10.245.244.0/29` et les adresses de données `10.245.246.1/30` et `10.245.246.2/30` sur les TAP. L’enveloppe maximale des deux VM avec P3 est de 24 Gio.

Sur Speed8-CLIENT, aucun OpenVPN ni TAP n’a été observé parmi les logiciels, périphériques réseau, pilotes ou services. Kermaria VPN **0.8.4** est présent, avec deux instances Wintun, les pilotes Wintun et WireGuard et cinq services historiques, dont quatre démarrent normalement avec Windows. Le MSI 1.0.20 déclare cinq noms SCM distincts, tous préfixés `KermariaVpnClient`, et les entrées `LEGACYACTIVEPRODUCTS` et `LEGACYPASSIVEPRODUCTS` servent à la détection. Vérifier la préservation des dossiers et profils de l’ancienne installation avant de qualifier la coexistence des deux clients. Pour les deux TAP, l’inventaire permet d’envisager l’ajout d’un pilote et d’une instance dédiés par VM, avec le transform TAP seul et sans toucher aux miniports Wintun et WireGuard observés. L’admission native du pilote sur ces deux cibles et sa liaison aux profils restent à vérifier.

Speed8-CLIENT a été arrêté normalement à 03 h 41 min 23 s Paris, avec sa seule liaison initiale et le checkpoint `53b64525-5238-4ead-ae3e-fa7ddc476385` conservé. Le gateway est resté arrêté. Aucun client ni TAP n’a été installé pendant le prévol. [Preuves de l’isolement Speed8](../p7-windows-20261210/SCM-1065.md) · [Reçu du lot](msi66-ssl-neutral-native.json)

## Préparation L2 arrêtée au contrôle OpenVPN

Les deux prévols avant installation ont confirmé des cibles et services 1.0.20 libres. Aucun flux TCP établi ni socket UDP hors boucle locale n’a été relevé pour les processus des services historiques. Les deux invités disposent de Windows PowerShell 5.1. `pwsh.exe` est absent des chemins contrôlés. Le checkpoint froid 1.0.66 neutre `f612f7e0-ab97-4271-ace7-a97185e40e1f` a été créé et sa filiation disque est confirmée.

Sur MSI-FRESH, le contrôle Authenticode du MSI OpenVPN exact a passé avant la construction `X509Chain` en ligne du signataire à la date courante. Cette seconde vérification a renvoyé `PartialChain`, `NotTimeValid`, `RevocationStatusUnknown` et `OfflineRevocation`. Les statuts par élément n’ont pas été collectés. La lecture publique de l’artefact exact sur RDC‑07 confirme la présence d’un horodatage et l’expiration du certificat de signature au **4 décembre 2026 à 00 h 59 min 59 s Paris**. L’arrêt est intervenu avant toute invocation de Windows Installer pour le client 1.0.20 ou le TAP, avant la configuration des adresses de fixture, et avant le lancement de l’initialiseur serveur.

À 04 h 00 Paris, le paquet OpenVPN 2.7.10-I001 de la distribution éditeur a été comparé sur RDC‑07. SHA-256 `77B20C83628280422CA04D8979FF61E5871592283231B258EEC63AFD1E8F3BC3`, Authenticode `Valid` avec horodatage, empreinte du signataire `32BF9F103192726DAA416FEF348066E5F2D831CF`, identique à la 2.7.8-I002. Le contrôle de chaîne `Online / ExcludeRoot / NoFlag` à la date courante a renvoyé uniquement `NotTimeValid`. Ce contrôle distinct ne conclut ni sur la révocation en ligne dans l’invité ni sur l’admission du pilote. Le paquet n’a pas été transféré sur le banc. [Paquet officiel OpenVPN 2.7.10-I001](https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.10-I001-amd64.msi)

À 03 h 59 min 40 s Paris, la relecture Hyper-V confirme MSI-FRESH `Off`, sans NIC, avec les 15 checkpoints et le parent disque du point froid neutre. Speed8-CLIENT est `Off` avec sa liaison d’origine. Le gateway est `Off`. Le LAB alloue 8,01 Gio pour 16 Gio d’enveloppe active. [Reçu de préparation et de restitution](msi66-ssl-tap-preparation.json)

## Catalogue TAP autonome

Le 11 décembre 2026 à 04 h 22 Paris, MSI-FRESH a validé le catalogue officiel autonome TAP-Windows6 9.27.0 de Microsoft Windows Hardware Compatibility Publisher. `WinVerifyTrust` sous la politique pilote `DRIVER_ACTION_VERIFY`, avec hash catalogue SHA-256, révocation en ligne hors racine et horodatage natif, renvoie `0x00000000` pour `tap0901.sys` et `OemVista.inf`. Le SYS est au pin produit `581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1`. Le catalogue autonome et le MSI OpenVPN utilisent des signataires distincts. [Archive d’origine](https://github.com/OpenVPN/tap-windows6/releases/tag/9.27.0)

Le contrôle a laissé zéro instance TAP avant et après lecture et zéro adaptateur. À 04 h 22 min 58 s, MSI-FRESH est revenue `Off`, sans NIC et avec le parent confirmé du point 1.0.66 neutre. L’enveloppe maximale du contrôle était de 20 Gio. [Reçu catalogue MSI-FRESH](tap-windows6-927-catalog-msi-fresh.json)

## Catalogue pilote autonome vérifié sur RDC-07

L’archive `dist.win10.zip` publiée par OpenVPN pour TAP-Windows6 9.27.0 a le SHA-256 `36E2609B7CEEFEDCB978CE5C48CAF9E0E5AF83423717C4E2E3C1D7EBCA8F62A5`. Son pilote AMD64 correspond à l’empreinte exigée par Kermaria 1.0.20. Le catalogue est signé et horodaté par Microsoft Windows Hardware Compatibility Publisher, certificat `6C582870828074ABF44AA0D61070E04036D9115B`. [Distribution autonome officielle](https://github.com/OpenVPN/tap-windows6/releases/tag/9.27.0)

Le 11 décembre à 04 h 11 Paris, le lecteur Windows PowerShell 5.1 a vérifié l’appartenance des fichiers au catalogue avec `WinVerifyTrust` (`DRIVER_ACTION_VERIFY`), les empreintes membres SHA-256 et la révocation de chaîne hors racine. Il laisse Windows traiter l’horodatage Authenticode. Aucun réglage de confiance ou de révocation n’a été modifié. Un ajout de six octets à une copie de l’INF fait passer son résultat de `0x00000000` à `0x800B0100`, et le fichier SYS intact continue à passer. [Lecteur de contrôle](Test-TapDriverCatalogTrust.ps1) · [Action Windows de vérification des pilotes](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)

| Fichier exact | SHA-256 | Résultat Windows |
| --- | --- | --- |
| `tap0901.cat` | `EE062E5EF2743CEAB10C64830E4CEFE52E35CC1ECE85947AC4E61DDD1C0B05F7` | Authenticode `Valid` |
| `tap0901.sys` | `581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1` | `0x00000000` |
| `OemVista.inf` | `1327AB3A8C50691F04BEA8E2CA356C5B604092A719E219464F8CC4B42E192DE9` | `0x00000000` |

Reçus bruts sous `.codex/builds/server-msi-1.0.66/tap927-official-dist/`, SHA-256 `FF5845D69579B073EB85D2956B382FDDAD6C879F5BA5C19452C7CE53DE806EC6` et `AA40457929C1C7075C5C1FA17AC71E16EE66EBF60CA6A57A6C68D893FD53A7CC`. La chaîne X.509 du certificat Microsoft vérifiée à la date courante, indépendamment de l’horodatage, renvoie `NotTimeValid`. Ces résultats attestent la vérification des fichiers sur disque. Le chargement du pilote sous HVCI et le trafic SSL restent à exercer.

À 04 h 12, le lecteur Authenticode de Kermaria a également validé en lecture seule la signature primaire horodatée de `devcon.exe`, l’outil PnP Microsoft fourni dans cette archive. SHA-256 de l’exécutable `BEE3A63DB18565AB77AD5714594B658C1D47C7E475009B25D430DF9ED634EA46`, SHA-256 du certificat `9406808DFFD22AF703070F39AEF66208D113859FA99ACC6217A8F879AA56E315`. L’outil n’a pas été exécuté.

## Installation autonome PnP des deux TAP

Le 11 décembre 2026, le catalogue et les deux membres ont de nouveau obtenu `0x00000000` sous `DRIVER_ACTION_VERIFY` dans chaque invité. La signature primaire Microsoft de DevCon a été vérifiée sous `WinVerifyTrust` avec révocation en ligne hors racine et le pin DER prévu. Sur chaque invité, un appel unique `DevCon install` pour `root\tap0901` et le MSI client 1.0.20 signé ont rendu 0. Le pilote 9.27.0.0 publié et chargé correspond à `581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1`. Les deux nouvelles instances sont saines.

| Nœud | TAP natif | Point froid préparé | Point de retour |
| --- | --- | --- | --- |
| A · MSI-FRESH | `{6FCBD846-F379-4D64-8EF8-3CCEEFF5A220}`, `ROOT\NET\0000`, `00:FF:6F:CB:D8:46` | `712fb5eb-8b6c-41f5-be4d-df54189bc5bc` | `f612f7e0-ab97-4271-ace7-a97185e40e1f` |
| B · Speed8-CLIENT | `{1D8D8EBC-B2D3-4AB1-9828-C96632C3BCCD}`, `ROOT\NET\0000`, `00:FF:1D:8D:8E:BC` | `4773ce4d-27d2-4e2c-8833-c8f31f5874e3` | `53b64525-5238-4ead-ae3e-fa7ddc476385` |

Sur A, HVCI et Secure Boot sont actifs et la gestion 1.0.66 répond `200` en boucle locale en état neutre. Sur B, le client 0.8.4 reste enregistré, avec les mêmes processus, services, paquets Wintun et WireGuard et adresses historiques. Les deux clients 1.0.20 sont installés avec leurs services arrêtés et zéro profil. A et B sont revenus `Off`, A sans NIC Hyper-V, B avec sa seule liaison privée d’origine. Le gateway historique est resté arrêté. Aucun moteur ni trafic SSL n’a été exercé pendant cette installation. [Reçus d’installation et checkpoints](tap-windows6-927-standalone-pnp.json)

## Contrats de la recette L2

Sur RDC-07, les vérifications avec les assemblages exacts 1.0.66 et 1.0.20 ont reproduit puis corrigé sur copies trois erreurs du harnais avant connexion. Les expressions MAC utilisent des API disponibles sous Windows PowerShell 5.1, la requête de préparation du profil fournit les champs requis, et le lecteur traite `EthernetDhcp` absent comme `false`. La variante `true` et les valeurs invalides sont refusées. Le validateur client exact accepte le profil généré. Les contrôles des deux charges de 1 Mio vérifient les données de fixture. L’application moteur, la connexion et les transferts sur le banc restent à exercer. Patch local `.tmp/campaign-1210/ssl1066-script-contract.patch`, SHA-256 `F0A30DC050D421AABA300FB74C35DDB88BCB49C25043DA985F9D84C74703296C`. Copies vérifiées sous `.codex/builds/server-msi-1.0.66/ssl1066-l2-reviewed`.
## Moteur installé, deux connexions et retour OFF

À 04 h 49 Paris, la gestion confirme le moteur du MSI 1.0.66 (`d47f561d`, SHA-256 `6056D820…9A46`) en service sous SYSTEM sur MSI-FRESH, en enveloppe LAB maximale de 24 Gio. Speed8-CLIENT récupère la CRL en HTTP 200 au SHA-256 attendu. [Reçu du moteur et de la CRL](ssl1066-engine-native.json)

À 04 h 59, les deux clients issus du MSI 1.0.20 (`4ddddd28`, SHA-256 `F0A87F61…C6EE`) atteignent `Connected` et TAP `Up` sur `ssl1066-test`. Les deux comptes Password ont les droits L2 observés par le moteur sur la r2 `be5ecffce67b6a3867d7621659d2c205748f4e8afa185eb5b5ea780944ddba1a`. L’export du profil répond après conversion explicite du corps JSON en octets UTF‑8 sous Windows PowerShell 5.1. Le premier transfert est arrêté avant observation utile par Windows, qui ne trouve pas la route du pair dans le scénario TAP statique. Les deux demandes OFF sont acceptées. L’état revient à `Idle`, média `Disconnected`, zéro adresse de test et zéro route de test. Verdict **PASS connexion/OFF, trafic non mesuré**. [Reçu ON, OFF et diagnostic de transfert](ssl1066-l2-connected-off.json)

À 05 h 03, le rejeu attribue les adresses de recette `10.245.246.1/30` et `10.245.246.2/30` aux deux TAP exacts via le magasin actif Windows. Les deux adresses sont `Preferred`. Chaque client envoie et reçoit **1 048 576 octets TCP via son TAP**. Les deux empreintes SHA-256 reçues correspondent aux empreintes émises par le pair. Le chemin de données appartient aux TAP du sous-réseau dédié. OFF ramène chaque client à `Idle` et chaque média à `Disconnected`. Les adresses et routes de test sont retirées et les états DHCP antérieurs relus. Verdict **PASS trafic bidirectionnel L2 et OFF** sur le duo privé. [Reçu des transferts et du retour](ssl1066-l2-bidirectional-1mio.json)

À 05 h 06 Paris, le retrait de la seule liaison Hyper-V de Speed8-CLIENT du commutateur `KVP-SPEED8` se traduit par `Faulted` et TAP `Disconnected`. La même liaison privée est rétablie après 3,210 s. Le client retrouve `Connected` et TAP `Up` **8,398 s après le retour du lien**, sous observation de statut seule. Les clients échangent de nouveau **1 Mio TCP par sens**, SHA-256 croisés identiques. OFF, retrait des adresses et routes de test et restitution de l’état DHCP passent. Verdict **PASS reconnexion automatique après coupure de la liaison de B**, sur une coupure observée. Le pont physique, l’asymétrie Npcap et les autres types de panne gardent leurs propres critères. [Reçu de reconnexion et de trafic après reprise](ssl1066-l2-reconnexion-native.json)

À 05 h 08 Paris, les deux VM sont arrêtées et remises à leurs points froids préparés avant configuration TLS, `712fb5eb…` sur MSI-FRESH et `4773ce4d…` sur Speed8-CLIENT. Les deux parents et les points d’origine sont vérifiés. MSI-FRESH est sans NIC Hyper-V, Speed8-CLIENT conserve sa seule NIC d’origine, et le gateway historique reste Off. Le LAB revient à 8,01 Gio alloués et 16 Gio d’enveloppe active. [Reçu Hyper-V de restitution](ssl1066-l2-restitution-native.json)
