# Sprints 12.5 à 12.7 — bilan intermédiaire du 6 novembre 2026

**Décision : progrès de code et d'inventaire, mais 12.5, 12.6 et 12.7 ne sont pas terminés. NO-GO pour une admission ou une interopérabilité native de ces nouveaux providers.** Le résultat `Candidate`, une présence de pair, un service actif ou un compteur ne démontrent pas une connexion VPN utilisable. La phase 10E reste suspendue.

## Périmètre et provenance

Le point de départ demandé pour le chantier RRAS et le contrat OpenVPN était `749ac13`. La mission nocturne mentionne aussi le point de départ historique `4dca818` sur la branche pilote `lab/p10-realdata-trial-01`. Le worktree documentaire distinct `codex/s12-7-results-overnight` a été créé depuis `21703a941e0a7874398f0a31707dd63f9ea92e3f`. Le **HEAD pilote final examiné est `a03ef01e01bf9626b5be5b4c14a91d8cae1fd2d3`**, arbre propre au contrôle ; il inclut ensuite `0227972` et `a03ef01`. Ces deux commits ont été examinés dans le dépôt mais ne sont pas parents de la branche documentaire, qui ne contient que les modifications documentaires à intégrer séparément sur le pilote.

Ce bilan s'appuie sur le code et les rapports présents à ce HEAD ainsi que sur les résultats RRAS rapportés dans la conversation de développement. Il ne suppose pas que des branches extérieures ont été intégrées et ne déduit pas une exécution de la présence d'un test. Les anciens rapports 12.1–12.4 décrivent leur propre date et leur propre commit ; leurs mentions d'absence de journal Always On ou de verrou HA sont historiques, complétées ci-dessous.

## Matrice des protocoles

| Protocole | Code au HEAD de départ | Inventaire moteur 12.7 | Preuve et limites |
| --- | --- | --- | --- |
| QUIC Kermaria | Moteur existant L2/L3 ; ce chantier expose son inventaire et le nombre de sessions admises observées par ce moteur. | `unavailable`, capacités L2/L3 déclarées ; disponibilité non vérifiée. | Les preuves historiques LAB_ONLY ne prouvent pas la disponibilité courante. Le compteur du moteur ne valide ni les nouveaux providers ni un accès de bout en bout. |
| IKEv2 | Précontrôle Rust `VerifiedPolicy` consultatif et adaptateur RRAS .NET consultatif ; source native RRAS locale de niveau 0. L3, sans port L2. | `unsupported`, L2/L3 `false` dans cet inventaire. | Source RRAS non qualifiée sur serveur actif ; protocole et certificat non corrélés de façon vérifiable. Aucune admission ou interopérabilité IKEv2 native démontrée ici. |
| OpenVPN | Contrat `OPENVPN` limité à une route L3 ; parseur status v3 borné ; management expérimental refusant les admissions ; précontrôle séparé sur politique signée. | `unsupported`, L2/L3 `false`. | Tests du parseur rapportés sur fixtures ; superviseur LAB_ONLY Linux avec backend fictif dans le code. Aucun OpenVPN réel, TLS, TUN ou trafic validé par ce bilan. TAP/L2 exige un contrat séparé. |
| SSTP | Adaptateur RRAS .NET consultatif et source locale RRAS niveau 0 partagée avec IKEv2. Accès L3 visé. | `unsupported`, L2/L3 `false`. | Le niveau 0 ne permet pas de classifier SSTP de façon certaine ni d'attester une liaison certificat/principal ; conversion en observation admissible refusée. Pas de session SSTP native démontrée. |
| WireGuard | Modèle de proposition de pair et préfixes privés, frontière `wg.exe` d'observation/révocation et contrôle de politique signé qui refuse faute de liaison de clé et révocation. Accès L3 visé. | `unsupported`, L2/L3 `false`. | Pas de création ni admission de pair. Aucun fournisseur de propriété exclusive livré ; absence de pair observée ne prouve ni handshake, ni révocation persistante, ni blocage du trafic. Aucun backend WireGuard réel qualifié ici. |

Les valeurs `false` ci-dessus décrivent ce qu'expose le moteur intégré, pas une affirmation générale sur les possibilités des protocoles. Les modules expérimentaux séparés ne sont pas raccordés au plan de données du moteur. L'inventaire ne constitue pas une découverte dynamique de fournisseurs installés.

## 12.5 — OpenVPN

- `749ac13` ajoute la valeur de protocole et les contrôles structurels TUN/L3 ; les protocoles non QUIC ne reçoivent pas de port L2 dans ce contrat.
- `5730130` et `f0f6548` ajoutent et documentent un parseur d'instantané `status-version 3` borné. Identifiants client et compteurs sont des diagnostics non attestés ; un identifiant peut être réutilisé.
- `7d8bc03` et `dfbafdb` ajoutent la fondation management et un superviseur Linux isolé LAB_ONLY. Le code refuse CONNECT/REAUTH, maintient le backend en attente et n'autorise aucune session. Le superviseur vérifie notamment PID/UID du processus enfant sur socket Unix ; binaire et configuration restent à la charge d'un appelant de confiance. Les tests de supervision prévus utilisent un backend fictif, pas OpenVPN. Cette voie n'est pas disponible sous Windows.
- `b2f5d4f` ajoute un précontrôle autonome de politique signée : `Candidate` ne prouve pas l'origine des variables, la validité de chaîne ou de CRL, la politique courante ni l'application route/ACL. Il n'est pas raccordé à la gestion management et ne produit pas `client-auth`.

Restent une source d'identité de certificat attestée, la PKI/révocation, une politique courante et anti-rejeu, le cycle de vie de la session, l'imposition et le retrait des ACL/routes, la supervision Windows et une interopérabilité de laboratoire avec backend maintenu. La licence et la distribution des composants externes restent à examiner avant livraison.

## 12.4 et 12.6 — RRAS / SSTP / WireGuard

`822763b` intègre les adaptateurs consultatifs .NET SSTP/IKEv2 et l'inventaire SCM local. Les assertions de signature, de révocation et de droits sont fournies par l'appelant : elles ne sont pas vérifiées par cet adaptateur. Son provisionnement retourne toujours `Unavailable`.

`973e135` ajoute une énumération locale RRAS en lecture seule via `MprAdminConnectionEnum` niveau 0, avec refus des erreurs et instantanés partiels. Le résultat est classé `Unknown` et ne peut devenir une observation de préadmission : le protocole exact et la liaison principal/certificat manquent. Aucun examen d'une session RRAS native active n'est rapporté. Le précontrôle Rust IKEv2 de `28f06be` reste autonome et consultatif ; il n'est pas relié à cette source .NET.

`704ec0b`, `9f9cbd2` et `c45380b` ajoutent la proposition structurale de pair, une frontière d'observation/révocation par `wg.exe` et des bornes de processus/sortie. L'interface de propriété exige un bail et une sérialisation externes, sans implémentation livrée ; `wg` ne fournit pas de suppression atomique conditionnée à la propriété. La primitive de suppression existe, mais n'a pas été qualifiée contre un backend réel dans ce bilan. Une erreur ou propriété incertaine conduit à `Quarantine` dans l'adaptateur ; `RevokedObserved` ne garantit pas qu'une configuration persistante ne rétablira pas le pair. `dae83c2` vérifie des éléments de politique existants, puis refuse toujours : la politique signée ne lie pas encore la clé publique WireGuard au principal et ne fournit pas d'autorité de révocation de cette clé.

Restent une source fiable de protocole et d'identité RRAS, des certificats et une révocation vérifiés, un mapping indépendant organisation/politique/session, l'application des routes et ACL, une propriété exclusive réellement imposée au backend WireGuard, ainsi que des essais natifs isolés et un retour arrière autorisé. Aucune PKI ne doit être créée ou renouvelée par contournement d'un refus.

## 12.7 — inventaire intégré, portée limitée

`21703a9` expose `/internal/v1/providers` côté moteur, relayé par `/api/v1/engine/providers` puis affiché dans les diagnostics Web. Le moteur exige le jeton interne et borne la portée à l'organisation ; l'API contrôle notamment version, mode `LAB_ONLY`, organisation, provenance, taille et cohérence des valeurs, et répond 503 si l'inventaire n'est pas acceptable. Les tests intégrés dans le code couvrent notamment authentification, organisation et données incohérentes ; leur présence seule n'atteste pas une exécution sur ce HEAD.

L'inventaire est une liste conservatrice codée par le moteur : QUIC `unavailable`, quatre autres providers `unsupported`, `fallback=false`. Seul le nombre de sessions QUIC provient de l'instantané moteur. Ce chemin n'installe, ne découvre et ne sélectionne aucun backend SSTP/IKEv2/OpenVPN/WireGuard.

`0227972` ajoute dans `kvp-core` un planificateur de **candidat** : choix explicite d'un seul provider et protocole, contrôle de portée organisation et couche, exigence d'un état `Ready` déclaré, refus sans repli et détection de chevauchements de routes ou suffixes DNS dans l'instantané fourni. `a03ef01` restreint les préfixes IPv4 à des réseaux canoniques entièrement RFC1918 ; routes publiques, route par défaut et IPv6 sont refusées. Ces contrôles couvrent aussi les ressources existantes déclarées.

Le planificateur n'est branché ni à l'API ni au moteur d'exécution : il n'authentifie pas ses entrées, ne vérifie pas des **grants signés** sur chaque route ou suffixe DNS, et ne réserve aucune ressource de façon atomique. Son instantané peut être incomplet ou devenir périmé ; le propriétaire devra vérifier la politique effective et revalider/réserver avant tout effet. Un candidat ne lance pas de provider et ne prouve pas de connexion. La représentation WPF, les états et métriques réellement observés, la sélection et le repli supervisés, la réservation effective des routes/DNS, la persistance et la réconciliation après crash, ainsi que la traversée complète jusqu'aux providers et au datapath restent ouverts. Aucun sprint 12.7 terminé n'est revendiqué.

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
| Politique OpenVPN et autres suites non détaillées ci-dessus | Du code et des tests sont présents au HEAD ; aucune sortie de test correspondante n'a été communiquée pour cette relance. | À vérifier séparément avant de revendiquer leur réussite sur le HEAD intégré. |

Le résultat SCM local historique ne vaut pas observation de session. Les tests sur doubles, fixtures ou processus fictifs ne constituent pas une preuve de certificat, tunnel, route, révocation ou trafic natifs. Les essais historiques QUIC/NDIS LAB_ONLY ne valident pas ces nouveaux chemins.

## Conditions de reprise

1. Vérifier à nouveau le HEAD pilote courant avant d'intégrer ce bilan après revue ; conserver les worktrees d'origine et les preuves par révision. Les résultats intégrés à `21703a9` doivent être relancés après les deux commits suivants avant de les attribuer à `a03ef01`.
2. Exécuter les suites ciblées manquantes sur le HEAD intégré, sans présenter un test de modèle comme une recette native ; traiter explicitement les échecs ou dépendances absentes.
3. Établir des sources authentifiées d'identité et de révocation, une politique courante anti-rejeu, des liaisons indépendantes organisation/session/protocole et l'imposition effective route/ACL ; concevoir la propriété et le nettoyage sûrs des ressources.
4. Pour une recette native, identifier des VM DEV isolées, des outils et une voie PKI autorisés, un plan de retour arrière et des critères de trafic et de refus. Ne pas modifier HOME.BZH production ni contourner les refus ; aucun GO n'est acquis par ce document.
