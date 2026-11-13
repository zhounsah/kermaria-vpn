# RC1 Rust / Speed8 — résultats du 13 novembre 2026

## Verdict

**PARTIAL pour la mission complète. PASS pour le moteur Rust intégré à la Control API,
à la console Web et au service Windows 0.8.4, avec trafic IP réel et révocation.**

La recette WPF visible n’a pas été exécutée : aucun utilisateur Windows n’était
connecté au client. `quser` rend 1, aucun processus WPF ; le service a été commandé
par une sonde utilisant le même contrat IPC, explicitement marquée
`native_service_ipc_not_wpf`. La demande d’ouverture de session a été transmise à
l’utilisateur. Ni cette sonde, ni une ancienne démonstration WPF ne valent un clic
WPF dans cette campagne. Le parcours d’une machine vierge reste distinct, préparé
mais non qualifié. L’édition MAC/ACL est implémentée et testée sur contrats ; sa
mutation native distincte n’a pas été qualifiée.

## Périmètre réel

Worktree exclusif `.codex/worktrees/rc1-rust-speed8`, branche
`codex/rc1-rust-speed8-20261113`, départ observé `0e1c79339fc2844acad6deaedcff5677d1333723`.
Sources fonctionnelles du banc : `17c59ab03b0d7ed5d04ddaf4055dcd27ed171047`.
Une mise en forme Rust ultérieure est séparée de ce point fonctionnel.

Les deux VM sont sur `KERMARIA-SRV-01.home.bzh`, vSwitch privé `KVP-SPEED8`.
Le helper vérifie l’UUID Hyper-V, le nom, l’état Running, l’unique carte attachée
à ce switch Private et l’absence de domaine dans l’invité avant les opérations.

| Rôle | VM / UUID Hyper-V | Invité / UUID SMBIOS |
| --- | --- | --- |
| Contrôleur | KVP-MANAGED-CTRL-LAB / 0634154f-b832-42cd-8d81-d556349e5a4f | KVP-MCTRL-LAB / 28a326a2-2bb1-4480-899e-71825c2b9405 |
| Client | KVP-SPEED8-CLIENT-20261110 / d65dce9c-1f70-4285-b57d-f2cbeb847b72 | KVP-SPEED8-CLI / ad8b4d49-9fc3-420a-885f-636d2980675c |

Les deux OS observés sont Windows Server 2025 Standard, build 26100. Cela ne
qualifie ni Windows 11, ni un déploiement en production. Les VM NDIS080, les
sources KVD2 et la production n’ont pas fait l’objet de travaux dans ce lot.
Les deux VM Speed8 restent dans leur état d’alimentation initial, Running.

## Correctifs livrés

1. **Identité CNG native.** `rustls-cng` 0.7.1 fournit le `SigningKey` au moteur.
   Sélection SHA-256 exacte dans LocalMachine/My, comparaison du DER public,
   acquisition silencieuse de la clé du KSP existant ; aucun export PKCS#8,
   nouveau certificat TLS ou nouvelle CA. Les deux clés TLS ont `ExportPolicy=None`.
   Le contrat et la rotation sont décrits dans [RC1_CNG_WINDOWS_20261113.md](RC1_CNG_WINDOWS_20261113.md).
2. **Compatibilité explicite du client existant.** Opt-in LAB_ONLY pour l’ALPN
   `kermaria/3` sur le listener QUIC isolé. mTLS, CRL WebPKI et contrôle CryptoAPI
   complémentaire des CRL de base/delta ; tickets TLS et reprise désactivés.
   Le client installé 0.8.4 conserve son certificat et son profil existants.
3. **Extrémité OS intégrée au moteur.** Port local Wintun 800, même fabric et
   mêmes ACL signées que le port QUIC 801. La DLL officielle existante est
   épinglée SHA-256 ; le port local exige configuration signée, binding du
   certificat serveur/MAC, UUID du contrôleur, nom et GUID réservés au lot.
   Aucune identité serveur utilisée comme certificat client : son EKU est
   uniquement Server Authentication. Le port local est déclaré dans `localPorts`,
   distinct des sessions TLS et des clients distants.
4. **Administration réelle des droits.** Demande durable liée à l’organisation,
   au certificat, au port, au hash/révision de base, au motif et à la clé
   d’idempotence ; signataire CLI séparé ; confirmation uniquement sur la
   politique effectivement vérifiée et chargée. Les intentions d’enrôlement
   ne sont plus promues `applied` à la simple création administrative.
5. **Révocation des données.** Chaque poll d’écriture est sérialisé sous le
   verrou de génération/révision. Les anciennes files ne peuvent plus confier
   de nouveaux octets au transport après la barrière. La réception vérifie
   aussi la génération. Des octets déjà transmis avant la barrière peuvent
   rester en vol ; aucune rétraction de paquets déjà envoyés n’est annoncée.
6. **Console.** Page Ports reliée à la politique réelle, export/reprise d’une
   intention, confirmation de la révision appliquée et distinction du port
   local Wintun. RBAC serveur, CSRF, audit et refus fermés conservés.

## Parcours intégré réellement observé

Il s’agit du même banc et du même moteur, pas de deux démonstrations séparées :

`Console Web → Control API réelle → intention Rust → signataire Ed25519 séparé
→ politique chargée par Rust → service Windows 0.8.4 → QUIC/mTLS Rust
→ fabric signé → Wintun du contrôleur`.

Organisation `org-lab`, hub `speed8-l3`, ports 800/801, VLAN 88,
MAC `02:88:00:00:00:01` et `02:88:00:00:00:02`,
IP `10.254.88.1/30` et `10.254.88.2/30`.
Transport privé `198.18.10.2 → 198.18.10.1:4438` ; le pair Windows historique
n’est pas le serveur de données de cette campagne.

| Mesure finale sur Rust a6 | Client → contrôleur | Contrôleur → client |
| --- | --- | --- |
| ICMP | 3/3 | 3/3 |
| TCP, routage automatique par le tunnel | 32 768 octets envoyés et autant relus, hash vérifié | 32 768 octets envoyés et autant relus, hash vérifié |
| UDP fonctionnel | 8/8 | 8/8 |

Ce sont des essais fonctionnels, pas un benchmark. Les compteurs du port local
atteignent 77 520 octets et 96 paquets dans chaque sens avant la révocation.
Les rejets ambiants IPv6/multicast du codec local restent comptés séparément ;
aucune affirmation générale « zéro perte » n’est faite. PktMon a converti
529 enregistrements, sans événement perdu annoncé, sur le filtre UDP 4438 des
adresses de transport. La capture est chiffrée, limitée à 128 octets par paquet.

### Révocation et persistance

- La console a créé l’intention `fa53cd94-266c-4641-93c7-3e88074e7842` : HTTP 201.
- Le signataire local a vérifié l’intention et la politique de base, puis signé
  la révision 2. Sa clé de politique n’est pas dans le service Web ni dans la VM.
- Politique appliquée : `79ff4e4b0895afc9f334487b47062898340b6f2a9d5220ad77c542c64a3e5444`.
  Publication à 09:11:47.533 UTC ; événement `policy_applied` à 09:11:50.459 UTC.
- Le port 801 passe déconnecté, aucune session distante ; l’adresse cliente est
  retirée. Nouvelle demande de connexion : `conflict`, code 1, aucune adresse VPN.
- La gestion WSS continue : observation à 09:13:10 UTC, révision désirée/appliquée
  3 et `useVpn=true`. Ce n’est donc pas une coupure WSS utilisée comme preuve VPN.
- La console reprend l’intention et confirme réellement la révision 2 : HTTP 200.
- Après arrêt, une tentative de démarrage sur l’ancienne révision 1 encore dans
  sa période de validité est refusée. Le journal anti-rejeu reste identique.
  Le redémarrage avec la révision 2 conserve la révocation et refuse encore le client.

### Cycle de vie et refus

Arrêt coopératif Rust : adresse et carte locales retirées, écoute UDP fermée.
Redémarrage sur la même politique signée et le même journal : reprise du client
observée avant une nouvelle commande Connect. Après coupure physique de la carte
cliente pendant 8 secondes, le client a fini à Idle ; une nouvelle demande
explicitement autorisée a rétabli le trafic. **La reprise automatique de cette
coupure n’est pas acquise.** Le statut Connected initial pendant la coupure courte
était celui du transport encore établi, pas une mesure de joignabilité.

Refus natifs : anonyme 401, auditeur 403, organisation étrangère 403,
administrateur 200. Mauvais UUID/protocoles et états incohérents restent couverts
par les tests de contrats, sans les présenter comme de nouveaux essais WPF natifs.

## Empreintes, builds et vérifications

| Artefact testé nativement | SHA-256 |
| --- | --- |
| kvp-server-lab.exe a6 | 0B1FE181171C3AD952DEDB87735EEA95E50FF01F815CE873BDC979FEDCCD00F3 |
| Kermaria.ControlApi.dll a1 | 7B0F098614B7A4280027A70B03287FFF2EF3ECAC0463DD424BB0536EEA5D7528 |
| Politique signée révision 2 | 79FF4E4B0895AFC9F334487B47062898340B6F2A9D5220AD77C542C64A3E5444 |
| Capture PCAPNG | 2FF2BF309DE5CA003762C5589778072E631F12F9C1A9D367E92E8C63B236183B |

Le manifeste source porte les octets des blobs Git du commit fonctionnel
`17c59ab0`, indépendamment des fins de ligne du worktree. Le manifeste binaire
porte les fichiers conservés dans `.codex/delivery-rc1`. L’API a été construite
pendant le chantier : son ProductVersion contient `430b36e7`, avec les correctifs
alors non commités ; les mêmes sources sont ensuite commitées dans `0714e682`.
Ne pas interpréter son seul ProductVersion comme l’intégralité de ses sources.
Le build Rust Release a été revérifié sans recompilation, avec le même hash a6.

- Rust Release et builds agent/WPF/API : PASS.
- 108 tests Rust des trois crates concernées, zéro échec, quatre ignorés : PASS.
- `scripts/Test-RC1-Integration.ps1` : 13 contrôles PASS.
- Suite HTTP complète Control API : PASS ; fixtures/serveurs locaux distincts du natif.
- Web : build PASS, 55 tests PASS ; navigateur Edge 1440×1000, identité de page,
  contenu rendu, absence d’overlay, console sans erreur, actions natives et captures.
  Browser plugin absent ; Playwright local utilisé, sans interception des réponses.
- `cargo fmt --all -- --check` : PASS après mise en forme finale.
- **Clippy strict : échec conservé.** Nouvelle fonction `propose_port_change`
  à dix arguments ; alertes antérieures sur `Session` et deux helpers à huit
  arguments. Le détail est dans `checks/clippy.txt` ; aucun PASS global de lint.

Les preuves et leur vérificateur hors ligne sont dans
[lab/evidence/rc1-rust-speed8-20261113](../lab/evidence/rc1-rust-speed8-20261113/).
Aucun nouveau MSI intégré n’est revendiqué ; aucune commande MSI n’a été exécutée
et la référence cliente 0.8.4 reste installée avec les mêmes fichiers.

## Retour arrière et conservation

Le banc est revenu au baseline : 350 fichiers API restaurés avec zéro différence,
configuration d’origine `24141AF7AA72E985CB9E09B5D5484E50B0B760323536C8B9A9ADF06785347A12`,
service API Running et santé LAB_ONLY avec moteur indisponible, comme avant le lot.
Tâche Rust et règle pare-feu propres au lot retirées ; capture arrêtée et son filtre
retiré. Côté client : profil d’accès conservé, autorisation antérieure restaurée,
zéro adresse et route de tunnel, zéro route par défaut, MTU observé 65 535 sur la
carte Wintun préexistante déconnectée. Les quatre services clients restent Running,
Updater Stopped. Les clés et certificats existants ne sont pas retirés.

Les politiques, journaux de campagne et sauvegardes nécessaires au retour restent
protégés dans le dossier de campagne des invités. Les binaires vérifiés et sources
archivées sont conservés sous `.codex/delivery-rc1` ; les secrets du signataire
restent sous `.codex/private-rc1`, exclu de Git, ACL restreintes. Le nettoyage local
et ses mesures figurent dans `cleanup-local.json`.

Le sous-lot a reçu un refus automatique de suppression de `.codex/target-policy`
(`blocked by policy`, sans autre motif fourni). Ce dossier est conservé ; aucune
nouvelle tentative ni canal alternatif n’est utilisé pour sa suppression.

## Incident de permissions du staging et nettoyage refusé

L’archive initiale de staging contenait les jetons éphémères moteur/contrôle et
la clé HMAC du journal de cette campagne, sans clé TLS CNG ni clé privée du
signataire Ed25519. Sur l’hôte, elle héritait un droit de lecture du groupe
Utilisateurs. Ce défaut observé a été corrigé sur les copies hôte et contrôleur :
ACL protégées, SYSTEM et Administrateurs uniquement. Les jetons runtime ont été
remplacés à froid ; le journal de révocation et son hash restent conservés.
Les lectures antérieures de cette archive n’ont pas été auditées : aucune
absence d’accès historique n’est affirmée.

Le copieur protège désormais un répertoire dédié avant chaque transfert et
le répertoire de destination avant extraction, avec refus d’écraser une archive préexistante. Un premier essai a révélé que Copy-Item réinitialise l’héritage du fichier ;
la protection du conteneur a corrigé ce point. Un transfert public sans secret
a ensuite vérifié ces ACL dans le vrai laboratoire ; voir
`staging-acl-native-test.json`. Cette campagne est close : ne pas réutiliser sa
clé HMAC pour une autre campagne. Conserver son journal et le checkpoint de
révocation ; tout nouveau provisionnement doit garder cette révocation et les
révisions monotones, sans effacement de l’état.

Le nettoyage de 38 dossiers locaux représentant **7 669 579 090 octets de
fichiers planifiés** a également été rejeté avant lancement par le contrôle
automatique (`blocked by policy`). Les caches, sorties et payloads refusés
restent présents, ainsi que le fichier de token local sous ACL restreintes.
Le nettoyage des payloads dans les invités a reçu le même refus. **Zéro octet
libéré par ces nettoyages n’est revendiqué** ; le retour arrière des services,
interfaces et configurations a, lui, été exécuté et vérifié séparément.

## Convergence et suite décisive

Commits fonctionnels isolés : `00aa0844` (CNG), `430b36e7` (port local/barrières),
`0714e682` (administration/signature/révocation), `17c59ab0` (console),
`0e47dd0c` (staging protégé avant transfert).
Le dernier commit de livraison ajoute rapports, scripts, preuves, formatage et protection des archives de staging avant écriture.
Pour `integration/v08-rc1-20261113`, reprendre ces commits dans cet ordre, puis
le commit de livraison, dans un worktree d’intégration distinct. Aucun merge
vers main ni modification directe de la branche d’intégration n’a été fait.

La suite utile est la recette WPF avec une session Windows ouverte, suivie de
l’édition native MAC/ACL si elle fait partie du périmètre de qualification retenu.
La révocation ne doit pas être annulée en effaçant le journal ou en rejouant la
révision 1 : toute réattribution doit être explicite et signée à une révision
supérieure, ou utiliser une identité LAB approuvée selon la PKI existante.
Voir [la procédure](DEMONSTRATION_RC1_RUST_SPEED8.md) et
[la préparation machine vierge](RC1_PROVISIONNEMENT_INITIAL_PREPARATION.md).
