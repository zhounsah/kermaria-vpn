# Sprints 12.5 à 12.7 — bilan intermédiaire du 6 novembre 2026

**Décision : progrès de code et d'inventaire, mais 12.5, 12.6 et 12.7 ne sont pas terminés. NO-GO pour une admission ou une interopérabilité native de ces nouveaux providers.** Le résultat `Candidate`, une présence de pair, un service actif ou un compteur ne démontrent pas une connexion VPN utilisable. La phase 10E reste suspendue.

## Périmètre et provenance

Le point de départ demandé pour le chantier RRAS et le contrat OpenVPN était `749ac13`. La mission nocturne mentionne aussi le point de départ historique `4dca818` sur la branche pilote `lab/p10-realdata-trial-01`. Le worktree documentaire `codex/s12-final-docs-50f` a été créé depuis `50f079a90d912626e0feef2aa004992fd30a8d14` ; le **HEAD code pilote examiné pour ce bilan final de session est `18cbe3d97a52fa7d502ba99468bff3f42d002ea2`**, arbre propre au contrôle. Le précédent bilan documentaire `0d7ab1d` est intégré sous `ef1d75f`. Ce dernier addendum doit être intégré séparément sur le pilote.

Ce bilan s'appuie sur le code et les rapports présents à ce HEAD ainsi que sur les résultats RRAS rapportés dans la conversation de développement. Il ne suppose pas que des branches extérieures ont été intégrées et ne déduit pas une exécution de la présence d'un test. Les anciens rapports 12.1–12.4 décrivent leur propre date et leur propre commit ; leurs mentions d'absence de journal Always On ou de verrou HA sont historiques, complétées ci-dessous.

Le bilan initial était arrêté à `e4da784`. Cette actualisation du 6 novembre inclut les commits jusqu'à `18cbe3d` et les résultats communiqués, en conservant la révision et l'environnement propres à chaque essai. **Bilan final de session, non qualification finale du produit : 12.2–12.7 restent inachevés et NO-GO natif.**

## Matrice des chantiers 12.2–12.7

| Lot | Livré au HEAD examiné | Preuve disponible | Décision et blocage |
| --- | --- | --- | --- |
| 12.2 Always On | `501d672` ajoute des motifs d'audit bornés, le refus d'état incertain et un contrôle d'annulation avant demande. | Test ciblé .NET réussi sur doubles, dont arrêt et reprise. | **NO-GO opérationnel** : adaptateur de politique/identité installé indisponible, pas de connexion automatique ni réconciliation native prouvée. |
| 12.3 HA | `f77a400` combine partition simulée et crash/reprise du témoin et du fencing simulé. | 14 tests de modèle et multiprocessus réussis. | **NO-GO HA réelle** : pas de consensus distribué, d'ancrage indépendant ni de fencing matériel prouvé. |
| 12.4 IKEv2 | Précontrôle de politique consultatif et inventaire RRAS en lecture seule, enrichi par `7b7dde1`. | Tests sur doubles/structures ; prévol Hyper-V en lecture seule. | **NO-GO natif** : identité RRAS DEV et PKI actuelles non établies ; protocole/certificat non corrélés. |
| 12.5 OpenVPN | Banc Windows loopback fermé, lecture management `version` et préservation du tampon `832f7b8`. | 21 tests Windows intégrés rapportés, avec faux backend et fixtures. | **NO-GO protocole réel** : aucun serveur Community qualifié, canal et identité non authentifiés, PKI/TUN/ACL non prouvés. |
| 12.6 SSTP/WireGuard | Instantané RRAS fermé ; observation de handshakes et refus de l'absence WG CLI non prouvée `18cbe3d`. | Test RRAS ciblé et 31 tests WireGuard WSL intégrés rapportés ; doubles et données fabriquées. | **NO-GO natif** : SSTP reste `Unknown`, aucun backend WG réel qualifié ; ancrage externe et ouverture du journal Windows manquent. |
| 12.7 intégration | Demande API/Web fermée ; preuve moteur/API avec contrôle d'expiration `64aa4c5`. | Tests API, Web et serveur WSL rapportés ci-dessous. | **NO-GO intégration complète** : preuve de propriété indisponible, aucun candidat, grants effectifs/ressources non reliés au planificateur. |

## Matrice des protocoles

| Protocole | Code au HEAD pilote examiné | Inventaire moteur 12.7 | Preuve et limites |
| --- | --- | --- | --- |
| QUIC Kermaria | Moteur existant L2/L3 ; ce chantier expose son inventaire et le nombre de sessions admises observées par ce moteur. | `unavailable`, capacités L2/L3 déclarées ; disponibilité non vérifiée. | Les preuves historiques LAB_ONLY ne prouvent pas la disponibilité courante. Le compteur du moteur ne valide ni les nouveaux providers ni un accès de bout en bout. |
| IKEv2 | Précontrôle Rust `VerifiedPolicy` consultatif et adaptateur RRAS .NET consultatif ; source native RRAS locale de niveau 0. L3, sans port L2. | `unsupported`, L2/L3 `false` dans cet inventaire. | Source RRAS non qualifiée sur serveur actif ; protocole et certificat non corrélés de façon vérifiable. Aucune admission ou interopérabilité IKEv2 native démontrée ici. |
| OpenVPN | Contrat L3, parseur borné, management refusant les admissions, sonde de processus Windows et corrélation de provenance consultative. | `unsupported`, L2/L3 `false`. | OpenVPN Connect client trouvé localement ; aucun backend serveur OpenVPN qualifié. Pas de TLS, TUN ou trafic OpenVPN validé par ce bilan. TAP/L2 exige un contrat séparé. |
| SSTP | Adaptateur RRAS .NET consultatif et source locale RRAS niveau 0 partagée avec IKEv2. Accès L3 visé. | `unsupported`, L2/L3 `false`. | Le niveau 0 ne permet pas de classifier SSTP de façon certaine ni d'attester une liaison certificat/principal ; conversion en observation admissible refusée. Pas de session SSTP native démontrée. |
| WireGuard | Modèle L3, frontière `wg.exe` d'observation/révocation et vérification séparée d'un grant signé donnant au plus un candidat consultatif. | `unsupported`, L2/L3 `false`. | Pas de création ni admission de pair. Autorité de politique courante/anti-rejeu et propriété exclusive externes non livrées ; aucun backend WireGuard réel qualifié ici. |

Les valeurs `false` ci-dessus décrivent ce qu'expose le moteur intégré, pas une affirmation générale sur les possibilités des protocoles. Les modules expérimentaux séparés ne sont pas raccordés au plan de données du moteur. L'inventaire ne constitue pas une découverte dynamique de fournisseurs installés.

## 12.5 — OpenVPN

- `749ac13` ajoute la valeur de protocole et les contrôles structurels TUN/L3 ; les protocoles non QUIC ne reçoivent pas de port L2 dans ce contrat.
- `5730130` et `f0f6548` ajoutent et documentent un parseur d'instantané `status-version 3` borné. Identifiants client et compteurs sont des diagnostics non attestés ; un identifiant peut être réutilisé.
- `7d8bc03` et `dfbafdb` ajoutent la fondation management et un superviseur Linux isolé LAB_ONLY. Le code refuse CONNECT/REAUTH, maintient le backend en attente et n'autorise aucune session. Le superviseur vérifie notamment PID/UID du processus enfant sur socket Unix ; binaire et configuration restent à la charge d'un appelant de confiance. Les tests de supervision prévus utilisent un backend fictif, pas OpenVPN. Cette voie n'est pas disponible sous Windows.
- `b2f5d4f` ajoute un précontrôle autonome de politique signée : `Candidate` ne prouve pas l'origine des variables, la validité de chaîne ou de CRL, la politique courante ni l'application route/ACL. Il n'est pas raccordé à la gestion management et ne produit pas `client-auth`.
- `9e3f3bd` ajoute une sonde Windows LAB_ONLY de cycle de vie d'un exécutable fourni par l'appelant avec `--version` ; le superviseur Windows de backend demeure `Unsupported`. La sonde ne vérifie ni identité/signature du binaire, ni version lue, et ne garantit pas le nettoyage des descendants après arrêt brutal.
- `e4da784` ajoute une corrélation consultative sur instantané TCP fourni : tuple loopback, PID et fraîcheur. Cette fonction seule ne lit aucune table TCP native, ne prouve ni provenance ni identité du processus et ne débloque aucune commande management.
- `dde2bf8` ajoute ensuite une collecte Windows de la table TCP IPv4 via `GetExtendedTcpTable`, corrélant les extrémités d'une socket acceptée au PID d'un processus enfant dont le handle est conservé et dont la sortie est contrôlée avant et après lecture. L'essai natif utilise une boucle locale et de faux processus, pas OpenVPN. L'instantané n'établit pas une association atomique avec l'usage ultérieur du socket ; duplication ou héritage de handle, réutilisation du tuple et interférence privilégiée restent possibles. L'authentification du canal, du serveur et du binaire/configuration demeure à établir ; la collecte est consultative et le superviseur Windows reste `Unsupported`.
- `ce7cefa` ajoute un banc Windows à écoute loopback exclusive `SO_EXCLUSIVEADDRUSE`, avec délai, collecte et arrêt/récolte d'un faux enfant ; il ne libère pas `management-hold`. `c36a673` ajoute séparément une requête `version` bornée sur flux fourni, testée sur réponses fictives et non raccordée au superviseur. Ces composants ne prouvent pas l'identité du pair, la sécurité du canal ni un backend OpenVPN réel.
- `832f7b8` conserve le lecteur tamponné après `END` pour éviter la perte de notifications déjà reçues. L'appelant doit continuer avec ce même lecteur ; le test utilise un flux fictif et vérifie notamment le refus de la notification client conservée.

**Découverte locale, 6 novembre :** `C:\Program Files\OpenVPN Connect` et `OpenVPNConnect.exe` sont présents. `Get-Command openvpn.exe` n'a retourné aucun exécutable et les emplacements OpenVPN classiques inspectés n'étaient pas présents. L'agent OpenVPN a exécuté le binaire signé avec `--version` sans obtenir de sortie ni de code exploitable. La version **3.9.0** provient des métadonnées et du registre, pas de cette sonde. Il s'agit d'OpenVPN Connect client, sans preuve d'un serveur OpenVPN Community qualifié ; cela ne démontre pas l'absence d'une installation située ailleurs.

Prévol complémentaire rapporté : OpenVPN Community n'est pas disponible pour la campagne et l'isolation WSL requise n'est pas établie ; aucune interopérabilité ou installation n'est déduite. La présence de Connect client ne remplace pas un backend serveur maintenu et vérifié.

Restent une source d'identité de certificat attestée, la PKI/révocation, une politique courante et anti-rejeu, le cycle de vie de la session, l'imposition et le retrait des ACL/routes, la supervision Windows et une interopérabilité de laboratoire avec backend maintenu. La licence et la distribution des composants externes restent à examiner avant livraison.

## 12.4 et 12.6 — RRAS / SSTP / WireGuard

`822763b` intègre les adaptateurs consultatifs .NET SSTP/IKEv2 et l'inventaire SCM local. Les assertions de signature, de révocation et de droits sont fournies par l'appelant : elles ne sont pas vérifiées par cet adaptateur. Son provisionnement retourne toujours `Unavailable`.

`973e135` ajoute une énumération locale RRAS en lecture seule via `MprAdminConnectionEnum` niveau 0, avec refus des erreurs et instantanés partiels. Le résultat est classé `Unknown` et ne peut devenir une observation de préadmission : le protocole exact et la liaison principal/certificat manquent. Aucun examen d'une session RRAS native active n'est rapporté. Le précontrôle Rust IKEv2 de `28f06be` reste autonome et consultatif ; il n'est pas relié à cette source .NET.

`b78abf4` durcit la validation des structures natives et des chaînes UTF-16 ; ses tests utilisent des structures fabriquées x86/x64. `1269b71` ajoute les valeurs strictes SSTP et WireGuard aux contrats v2 et les restreint aux routes L3, sans admission ni port L2.

`7b7dde1` valide et copie l'instantané RRAS en un seul parcours, en refusant une source changeante ou de taille incohérente. Cela ne fournit toujours ni type SSTP/IKEv2 certain ni liaison certificat/principal.

`704ec0b`, `9f9cbd2` et `c45380b` ajoutent la proposition structurale de pair, une frontière d'observation/révocation par `wg.exe` et des bornes de processus/sortie. L'interface de propriété exige un bail et une sérialisation externes, sans implémentation livrée ; `wg` ne fournit pas de suppression atomique conditionnée à la propriété. La primitive de suppression existe, mais n'a pas été qualifiée contre un backend réel dans ce bilan. `18cbe3d` refuse les lignes tronquées et traite l'absence du pair dans une sortie CLI comme **non prouvée** : le backend `WgCli` conduit alors à `Quarantine`, y compris après une demande de suppression. Dans les tests actuels, seul `MockBackend` peut fournir une absence confirmée conduisant à `RevokedObserved` ; cela ne démontre aucune révocation réelle ou persistante. `dae83c2` vérifie des éléments de politique existants, puis refuse toujours : la politique signée ne lie pas encore la clé publique WireGuard au principal et ne fournit pas d'autorité de révocation de cette clé.

`4f7c431` ajoute séparément la vérification d'un grant LAB_ONLY signé : un résultat `Candidate` ne configure aucun pair et dépend d'une autorité de politique courante et d'anti-rejeu durable. Le journal local ajouté ensuite reste tributaire d'un ancrage externe non fourni. La validation de possession et de révocation du certificat, la confiance dans la clé de signature et l'application des ACL restent externes. Le chemin historique `verify_binding` reste fermé en l'absence de liaison de clé dans la politique v2.

`a05f818` ajoute un journal anti-rejeu LAB_ONLY authentifié et verrouillé, partiel : il exige un fichier initialisé et une clé fournie par l'appelant, et compare ses révisions tout en déléguant l'actualité de la politique et l'ancrage à une interface externe. Cet ancrage indépendant, durable et résistant aux restaurations n'est pas implémenté ; les ACL et la protection des chemins sont des prérequis non vérifiés par ce module. Un fichier local seul ne détecte pas la restauration d'un ancien snapshot valide. Aucun pair, tunnel ou droit réseau n'est créé par ce journal.

`a6f4b27` et `0be6dd8` intègrent les travaux d'origine `77e2684` et `066e408` : prototype isolé de protection DPAPI machine et d'inspection ACL Windows sur handle, avec correctif de test d'ACL temporaire. Ces primitives ne prouvent pas la sûreté des composants parents du chemin ni l'absence de remplacement concurrent. Le garde `require_machine_storage` refuse toujours ; **`FileGuard::open` échoue donc systématiquement sous Windows**, avant ouverture du journal. Aucun ancrage externe n'est livré et le chemin complet n'est pas qualifié ; ces tests ne constituent pas un stockage WireGuard utilisable.

`f68ac77` ajoute une lecture bornée des derniers handshakes via `wg show <interface> latest-handshakes`, sans demander de clés privées ; `7bb26e0` compare deux lectures et refuse les divergences ou erreurs. Deux observations concordantes ne prouvent ni atomicité, ni propriété, ni connectivité ou révocation. Le prévol Ubuntu WSL a trouvé `wg` absent ; le dépôt Ubuntu était injoignable lors du téléchargement du paquet, donc aucun binaire WG réel n'a été qualifié ni lancé pour cette campagne. Un espace réseau WSL a pu être créé dans ce prévol WG ; cela ne démontre pas l'isolation requise pour l'essai OpenVPN ni celle d'une VM Windows.

### Prévol RRAS natif du 6 novembre 2026 — NO-GO

Vers 00:00–00:02 UTC, la passerelle Hyper-V a vu `KVP-P10-SERVER` et `KVP-P10-WPF-NATIVE-20261105` en marche sur SRV-01, avec pulsation `OK`. Le serveur possède deux cartes sur `vSwitch-KVP-P10-NDIS-TEST` et `vSwitch-KVP-P10-B` ; la VM WPF possède une carte observée sur ce dernier. Les deux commutateurs ont été lus `Private`. Le checkpoint serveur `PRE-IP-KVP-P10-20261101` et le checkpoint WPF `KVP-WPF-NATIVE-ROTATED-20261105` sont présents ; seule la restauration historique du second a été documentée. Leur présence ne prouve pas un retour arrière adapté à une configuration RRAS.

L'inventaire Hyper-V local sur RDC-07 a été refusé pour défaut d'autorisation et n'a pas été contourné. Aucun accès invité n'a été établi pendant ce prévol : rôle/service RRAS courants, routes invitées et PKI utilisable restent non vérifiés. Le relevé du 1er novembre identifiait le serveur comme Windows Server 2025 et RRAS arrêté ; celui du 5 novembre ne trouvait pas de certificats Kermaria sur la VM WPF. Ce sont des observations historiques, pas l'état courant. Aucune configuration, nouvelle PKI ou opération refusée n'a été tentée.

Restent une source fiable de protocole et d'identité RRAS, des certificats et une révocation vérifiés, un mapping indépendant organisation/politique/session, l'application des routes et ACL, une propriété exclusive réellement imposée au backend WireGuard, ainsi que des essais natifs isolés et un retour arrière autorisé. Aucune PKI ne doit être créée ou renouvelée par contournement d'un refus.

## 12.7 — inventaire intégré, portée limitée

`21703a9` expose `/internal/v1/providers` côté moteur, relayé par `/api/v1/engine/providers` puis affiché dans les diagnostics Web. Le moteur exige le jeton interne et borne la portée à l'organisation ; l'API contrôle notamment version, mode `LAB_ONLY`, organisation, provenance, taille et cohérence des valeurs, et répond 503 si l'inventaire n'est pas acceptable. Les tests intégrés dans le code couvrent notamment authentification, organisation et données incohérentes ; leur présence seule n'atteste pas une exécution sur ce HEAD.

L'inventaire est une liste conservatrice codée par le moteur : QUIC `unavailable`, quatre autres providers `unsupported`, `fallback=false`. Seul le nombre de sessions QUIC provient de l'instantané moteur. Ce chemin n'installe, ne découvre et ne sélectionne aucun backend SSTP/IKEv2/OpenVPN/WireGuard.

`0227972` ajoute dans `kvp-core` un planificateur de **candidat** : choix explicite d'un seul provider et protocole, contrôle de portée organisation et couche, exigence d'un état `Ready` déclaré, refus sans repli et détection de chevauchements de routes ou suffixes DNS dans l'instantané fourni. `a03ef01` restreint les préfixes IPv4 à des réseaux canoniques entièrement RFC1918 ; routes publiques, route par défaut et IPv6 sont refusées. Ces contrôles couvrent aussi les ressources existantes déclarées.

Le planificateur candidat n'est pas raccordé à l'exécution : il n'authentifie pas ses entrées, ne vérifie pas des **grants signés** sur chaque route ou suffixe DNS, et ne réserve aucune ressource de façon atomique. Son instantané peut être incomplet ou devenir périmé ; le propriétaire devra vérifier la politique effective et revalider/réserver avant tout effet. Un candidat ne lance pas de provider et ne prouve pas de connexion.

`5f8491a` ajoute une demande de planification API/Web avec contrôle de rôle, audit et idempotence, mais répond `503 unavailable`, `fallback=false` faute d'entrées et de liaison sûres. `50f079a` expose séparément une preuve moteur/API en lecture seule, sous autorisation et portée d'organisation : révision et empreinte de la politique issue du moteur, avec `ownershipSnapshot` et `candidate` à `unavailable`. `64aa4c5` ajoute l'expiration de politique à cette preuve et son contrôle côté API, y compris avant réponse ; l'expiration passée est refusée. Le handler ne revérifie pas lui-même la signature ; il s'appuie sur la politique préalablement vérifiée par le moteur. Le contrôle d'expiration ne prouve pas à lui seul révocation ni droits effectifs. Ce pont ne raccorde pas la demande de plan au planificateur et n'ouvre aucun provider.

`64ea3f0` ajoute dans WPF un catalogue statique de cinq protocoles, tous affichés indisponibles avec disponibilité et configuration non vérifiées ; IPC v1 ne fournit pas leur inventaire et aucun contrôle de sélection n'est ajouté. Les tests de vue utilisent un service double : son éventuel état de session ne devient pas une observation de provider. Restent les états et métriques réellement observés, la sélection et le repli supervisés, la réservation effective des routes/DNS, la persistance et la réconciliation après crash, ainsi que la traversée complète jusqu'aux providers et au datapath. Aucun sprint 12.7 terminé n'est revendiqué.

`2741e0d` ajoute un **contrat candidat** de réponse d'inventaire et un validateur strict sur des données de test. Il vérifie notamment la version, le profil, l'organisation, la fraîcheur, l'absence de doublons et les états conservateurs ; une validation structurelle ne prouve pas l'origine. Ce contrat n'est relié ni au transport IPC ni à l'interface ; IPC v1 refuse toujours l'opération `providers`. La chaîne authentifiée, la provenance du moteur et les autorisations restent à établir avant toute utilisation effective.

## Frontières de confiance

```mermaid
flowchart LR
    U[Administrateur authentifié] --> A[API .NET : identité et organisation]
    W[Web : affichage] --> A
    A -->|jeton interne, organisation, validation bornée| M[Moteur Rust : inventaire LAB_ONLY]
    M -->|capacités conservatrices et compteur QUIC| A
    P[Politique signée vérifiée] -.->|actualité et anti-rejeu à établir| C[Précontrôles consultatifs]
    O[RRAS / management OpenVPN / wg : observations] -.->|origine et identité à authentifier| C
    B[Association indépendante principal / organisation / session] -.-> C
    C -.->|aucune autorisation effective livrée| D[Application future route et ACL]
    D -.-> T[Trafic L3 réel à qualifier]
```

Les flèches pointillées sont des frontières encore à établir ou des entrées déclaratives, non des liaisons opérationnelles garanties. Ni l'inventaire, ni une observation de backend, ni un précontrôle positif ne remplacent la validation du certificat, de la révocation, de la politique courante, de l'organisation et de l'ACL à l'endroit où le trafic est réellement admis.

## Compléments 12.2 et 12.3 intégrés

- `dd56180` ajoute un plancher de révision Always On sur deux journaux préexistants, synchronisés avant demande de connexion. Absence, divergence, erreur ou concurrence bloquent le superviseur sans devoir empêcher le démarrage SCM. L'adaptateur de politique reste indisponible. Une restauration coordonnée des deux fichiers et un administrateur privilégié ne sont pas contrés ; initialisation, récupération et garanties de coupure restent à qualifier. **NO-GO Always On opérationnel.** Voir [prototype du journal](../windows/client/Kermaria.Agent/ALWAYS_ON_REVISION.md).
- `0d07d6a` ajoute l'ouverture exclusive des journaux durables du banc HA et des tests de concurrence/reprise. Sous Unix, le verrou reste consultatif ; remplacement de fichiers et restauration coordonnée ne sont pas empêchés. Aucun consensus distribué ni fencing d'infrastructure n'est démontré. **GO limité au modèle et banc LAB_ONLY ; NO-GO HA réelle.** Voir [banc HA](../crates/kvp-ha-lab/README.md).
- `501d672` ajoute l'audit des refus Always On et le contrôle de l'arrêt ; la politique installée reste indisponible. `f77a400` combine partition simulée et crash/reprise du témoin et du point d'accès durables, avec refus de l'ancien propriétaire. Ces tests restent des doubles et processus locaux, sans SCM ou bridge réel.

## Tests et preuves disponibles

Ces résultats sont ceux déjà rapportés pour les révisions indiquées. Les résultats intégrés sur `21703a9` ci-dessous proviennent de la relance communiquée dans la conversation ; aucune suite n'a été relancée dans le worktree documentaire. Ils ne sont pas extrapolés aux commits ultérieurs.

| Périmètre | Résultat rapporté | Nature et limite |
| --- | --- | --- |
| Contrat `749ac13` | `cargo +1.88.0 test --offline -p kvp-protocol -p kvp-core` : code 0, 9 tests ; formatage et Clippy ciblés : code 0. | Tests locaux de contrat, sans VPN réel. |
| Parseur OpenVPN intégré `5730130` / rapport `f0f6548` | Tests offline parseur/protocole/core : code 0, 13 tests ; formatage et Clippy ciblés : code 0. | Fixtures ; pas de daemon OpenVPN ni trafic. |
| Travail RRAS d'origine `0c2c8b6`, intégré sous `822763b` | `dotnet run ...Kermaria.Rras.Tests.csproj -c Release` : code 0, 52 vérifications sur doubles ; lecture SCM locale : `Stopped`. | Lecture SCM réelle uniquement ; pas de session RRAS ou trafic démontré. |
| Travail RRAS d'origine `b468f07`, intégré sous `973e135` | Même suite : 52 vérifications et 4 groupes additionnels sur doubles, code 0, rapportés dans la conversation. | Aucun serveur RRAS actif interrogé pour qualifier la nouvelle énumération ; aucun certificat corrélé. |
| 12.1–12.4 antérieurs | Tests ciblés, builds et limites détaillés dans [résultats 12.1–12.4](SPRINT12_1_12_4_RESULTATS.md) et [12.4](SPRINT12_4_IKEV2_LECTURE_SEULE.md). | Les échecs Windows GNU liés à `dlltool.exe` et les limites de cache WSL y restent consignés ; deux tests IKEv2 WSL sont rapportés dans un autre worktree. |
| Relance intégrée Windows sur `21703a9` : protocole, core et HA | `cargo +1.88.0 test --offline -p kvp-protocol -p kvp-core -p kvp-ha-lab` : code 0, **22 tests** (6 + 3 + 13). | Contrats et banc HA ; pas de consensus ni fencing réel. |
| Relance intégrée Windows sur `21703a9` : OpenVPN et WireGuard | OpenVPN autonome : **4 tests management**, code 0. La chaîne combinée s'arrête ensuite sur WireGuard/dépendances : code **101**, `dlltool.exe` absent. | Tests management ; **aucun test WireGuard Windows intégré réussi** dans cette chaîne. Pas d'OpenVPN natif déduit. |
| Relance intégrée sur `21703a9` : .NET RRAS et Always On | RRAS : code 0, **52 vérifications et 4 groupes** ; Always On ciblé : code 0. | Doubles pour RRAS et tests ciblés Always On ; aucune session native démontrée. |
| Relance intégrée sur `21703a9` : API et Web | Tests d'intégration API : code 0, parcours Web → API → moteur **double** ; `npm test` : **16/16**, code 0 ; `npm run build` : code 0. | Le parcours avec moteur double ne prouve ni un provider réel ni du trafic VPN. |
| Planificateur au HEAD `a03ef01` : rapport de l'agent code | `cargo +1.88.0 test --offline -p kvp-core -p kvp-protocol` : **15 tests**, code 0 ; Clippy et formatage : code 0. | Résultats rapportés par l'agent, non relancés dans le worktree documentaire ; tests de planification sur données fournies, sans intégration API/moteur ni grants signés. |
| RRAS `858c6a9`, intégré sous `b78abf4` | `dotnet run --project windows/server/Kermaria.Rras.Tests/Kermaria.Rras.Tests.csproj -c Release` : code 0, 52 vérifications, 4 groupes et fixtures de structures x86/x64 avec cas malformés. | Doubles et structures fabriquées ; pas de lecture de session RRAS active ni validation ABI sur serveur réel. |
| Prévol RRAS 6 novembre | Lectures Hyper-V et type `Private` observés ; appel `Get-VM` local refusé. | Ce sont des observations d'hôte, pas un test RRAS ou PKI invité. |
| OpenVPN sur `e4da784` | **11 tests**, résultat réussi rapporté après le premier bilan. | Tests ciblés ; ils ne prouvent ni serveur OpenVPN réel ni tunnel. |
| Contrats/core/HA intégrés sur `a05f818` | **31 tests Rust**, résultat réussi rapporté après le premier bilan. | Contrats et bancs locaux ; ne démontrent ni consensus distribué ni trafic. |
| Catalogue WPF sur `64ea3f0` | Test ciblé WPF et build séquentiel réussis. Une première build concurrente a échoué sur une collision de `MainWindow.g.cs` ; la relance seule a réussi. | Test avec service double et build ; ni disponibilité des providers ni VPN natif. |
| WireGuard sur `a05f818` | L'agent rapporte **17 tests WSL** réussis dans son environnement. | Preuve distincte de la relance intégrée ultérieure ; ne qualifie ni Windows ni backend réel. |
| Stockage WireGuard `a6f4b27`/`0be6dd8` | L'agent rapporte **3 tests Windows natifs isolés** sur son prototype ; résultat non relancé dans ce worktree documentaire. | Primitives DPAPI/inspection ACL et refus, sans qualification du chemin complet ; `FileGuard::open` reste fermé sous Windows. |
| Relance WireGuard WSL intégrée sur le pilote `0be6dd8` | Premier essai bloqué avant compilation et tests : `libc` absent du cache Cargo par défaut. Relance avec `CARGO_HOME=/mnt/c/Users/zhounsah/.cargo`, Cargo système 1.93.1, `--locked --offline` : **18 tests réussis** (12 unitaires + 6 intégration), code 0. | Résultat WSL communiqué pour le pilote ; aucun backend WireGuard réel, aucune qualification Windows ni ancrage externe démontrés. |
| Contrat candidat IPC `2741e0d` | Test ciblé passé sur le pilote, résultat communiqué pour cet addendum. | Fixtures et refus ; contrat non branché, aucun inventaire IPC réel. |
| OpenVPN intégré `dde2bf8` | **13 tests OpenVPN** réussis sur le pilote, résultat communiqué pour cet addendum. | Le collecteur interroge réellement la table TCP Windows dans le test local avec faux processus ; aucun serveur OpenVPN, canal management authentifié ou tunnel n'est validé. |
| Relance pilote `50f079a` — RRAS et Always On | Test RRAS snapshot ciblé : code 0 ; test Always On ciblé : code 0. | Doubles, contrôles de refus et reprise ; aucun service RRAS ou SCM natif qualifié. |
| Relance pilote `50f079a` — OpenVPN | **20 tests** réussis. | Mélange de fixtures et d'opérations Windows locales avec faux processus/socket ; aucun protocole VPN réel. |
| Relance pilote `50f079a` — WireGuard et HA | **26 tests WireGuard sous WSL** et **14 tests HA** réussis. | Doubles/fixtures et processus HA locaux ; aucun binaire WG réel, peer, bridge ou fencing réel. |
| Relance pilote `50f079a` — moteur, API et Web | **12 tests `kvp-server` sous WSL** réussis ; intégration API code 0 ; **17 tests Web**, puis build Web code 0. | Les scénarios API utilisent notamment un moteur double ; tests du serveur WSL distincts. Aucun parcours complet de provider VPN réel. |
| Correctif OpenVPN `832f7b8` | **21 tests Windows intégrés** réussis, résultat communiqué. | Faux backend et fixtures ; notifications après `END` conservées si le même lecteur est réutilisé ; aucun serveur OpenVPN réel qualifié. |
| Expiration de preuve `64aa4c5` | Intégration API pilote : code 0, résultat communiqué. | Cas de preuve moteur/API ; ne démontre ni admission ni actualité/révocation complète d'une politique réelle. |
| Correctif WireGuard `18cbe3d` | **31 tests WSL intégrés** réussis, résultat communiqué. | Doubles et parseurs ; absence CLI non prouvée → `Quarantine` ; aucun backend WireGuard réel. |
| Autres suites non détaillées | Code et tests présents ; aucune sortie supplémentaire propre au HEAD examiné n'est établie ici. | À relancer et archiver par révision ; la présence d'un test ne démontre pas sa réussite ni un fonctionnement natif. |

Le résultat SCM local historique ne vaut pas observation de session. Les tests sur doubles, fixtures ou processus fictifs ne constituent pas une preuve de certificat, tunnel, route, révocation ou trafic natifs. Les essais historiques QUIC/NDIS LAB_ONLY ne valident pas ces nouveaux chemins.

## Conditions de reprise

1. Vérifier à nouveau le HEAD pilote courant avant d'intégrer ce bilan après revue ; conserver les worktrees d'origine et les preuves par révision. Les résultats sont rattachés aux révisions indiquées et n'ont pas été relancés dans le worktree documentaire.
2. Exécuter les suites ciblées manquantes sur le HEAD intégré, sans présenter un test de modèle comme une recette native ; traiter explicitement les échecs ou dépendances absentes.
3. Établir des sources authentifiées d'identité et de révocation, une politique courante anti-rejeu, des liaisons indépendantes organisation/session/protocole et l'imposition effective route/ACL ; concevoir la propriété et le nettoyage sûrs des ressources.
4. Pour une recette native, identifier des VM DEV isolées, des outils et une voie PKI autorisés, un plan de retour arrière et des critères de trafic et de refus. Ne pas modifier HOME.BZH production ni contourner les refus ; aucun GO n'est acquis par ce document.
