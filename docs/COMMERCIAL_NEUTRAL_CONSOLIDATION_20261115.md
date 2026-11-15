# Kermaria VPN — consolidation commerciale neutre

## Verdict et périmètre

**Le lot de code et son audit local sont livrés sur `integration/commercial-neutral-20261115`. La livraison commerciale signée, l'installation native et le VPN natif restent NO-GO.** Ne pas confondre les publications de validation avec des installateurs qualifiés.

Worktree vérifié avant édition : `commercial-neutral-integration-20261115`, sous le dossier du projet. Base propre `fc89eb04` ; photographie de code compilée et auditée **`27bb77cbfcd40d3d297c974c3fc89d0c743e9601`**, version produit commune **1.0.0**. Les ajouts documentaires postérieurs ne sont pas le commit source incorporé aux binaires de cette preuve.

Les objets d'exploitation sont fournis par l'administrateur. L'état neuf ne crée aucun tenant, hub, client, tunnel, pool IP, VLAN, ACL métier, route, DNS, DHCP, PKI ou module actif. Les paramètres réseau et identités n'ont aucune valeur d'infrastructure personnelle par défaut. Le port du transport est explicite et configurable ; 9443 n'est pas une obligation commerciale. La console locale n'est pas un listener VPN.

Aucune campagne de production, Hyper-V, NDIS ou VPN native, aucun appel au signataire historique rev3, aucune suppression de branche/worktree et aucune promotion de fixture en autorisation réelle n'ont été exécutés. Les anciennes politiques, révocations et preuves restent des archives récupérables. Les essais cryptographiques décrits utilisent des fixtures indépendantes.

## Inventaire global et classification

| Objet | Base `fc89eb04` | Photographie de code `27bb77cb` |
| --- | ---: | ---: |
| Fichiers suivis inventoriés | 6 734 | **6 823** |
| Branches locales | 246 | **246** |
| Branches ancêtres de l'intégration / non ancêtres | 27 / 219 | **27 / 219** |
| Patches distincts initialement recensés | 95 | **95 décisions nominatives** |
| Enregistrements de worktrees | 52 | **52**, dont 18 chemins absents |
| Statut local de main / fichiers individuels | 14 / 17 | **14 / 17 conservés** |

Une reprise sélective modifiée ne transforme pas magiquement le tip d'une branche en ancêtre. **Les 219 branches ne sont donc pas déclarées fusionnées.** Le [dry-run versionné](evidence/commercial-neutral-20261115/consolidation-dry-run.json) donne les 246 noms/tips, patches uniques, occupations et les 52 chemins/statuts ; les inventaires détaillés restent aussi dans l'audit ignoré.

Chaque fichier suivi de la photographie de code a une entrée de classification et une inspection textuelle ou de métadonnées dans `.codex/audits/neutralization-20261115/final-tracked-files.json`. Les fichiers sensibles sont traités par métadonnées, sans lecture des clés/journaux réels. Le scan connu trouve 1 575 fichiers dans l'ensemble historique ; les **54 candidats de distribution trouvés par le classement initial** ont une [disposition explicite](evidence/commercial-neutral-20261115/known-value-dispositions.json) : tests, preuves, outils privés/LAB non distribués, ancien installateur exclu, définition du scanner lui-même ou module Rust `cfg(test)`. Ils ne sont pas effacés pour améliorer artificiellement un compteur.

Graphify installé a cartographié les **6 823 fichiers**, demandé l'AST de **3 135 sources** et produit **26 339 nœuds / 50 888 arêtes**. Les caches/builds/Git sont exclus. **Limites : six extractions syntaxiques partielles ; Cargo.toml sans AST, mais conservé au niveau fichier ; références externes et regroupements visibles dans les diagnostics. Aucune lecture sémantique LLM exhaustive n'est revendiquée.** Sorties : `.codex/audits/neutralization-20261115/graphify-final/`.

## Contributions : décisions et provenance

Le [registre des 95 patches](evidence/commercial-neutral-20261115/contribution-disposition.json) conserve SHA source, motif, disposition et récupération :

| Disposition | Nombre |
| --- | ---: |
| Code repris sélectivement et adapté | **30** |
| Mécanismes représentés par le code actuel, sans remplacer les protections récentes | **6** |
| Outils de campagne/livraison LAB non promus | 8 |
| Ancienne interface WPF non distribuée | 1 |
| Contrôle CRL du client Rust QUIC différé | 1 |
| Équivalence de l'ancien drainage RX non démontrée | 1 |
| Documentation / preuves historiques conservées | 18 / 26 |
| Expériences à risque conservées sans activation | 3 |
| Doublon technique représenté une fois | 1 |

Les conflits ont conservé les champs de profils et gardes de confiance récents, les sélecteurs de tests existants et les exclusions de fixtures. L'ancien mécanisme MTU a été adapté au bail MTU plus strict déjà présent ; la validation MAC unicast non nulle n'a pas été remplacée par une contrainte de bit U/L. Les fichiers/binaires de campagnes n'ont pas été copiés en bloc dans le produit.

Les deux reports de code sont explicites :

- `c97a7792` : le contrôle du certificat serveur par le **client Rust QUIC** n'est pas équivalent au contrôle des certificats clients côté serveur. Le développement QUIC reste suspendu ; ce parcours n'est pas qualifié ni activé par une installation vide.
- `1e3dbcd5` : des protections plus récentes de drainage existent, mais l'équivalence complète de ce patch ancien n'est pas prouvée. Aucun rétroportage aveugle n'est présenté comme un succès natif.

Les outils de livraison NDIS liés à un commit de campagne et à un collecteur personnel restent historiques. Le parcours NDIS d'installation d'un nouveau paquet est **refusé avant PnP et avant réservation de reçu** : l'attribution native sûre reste à implémenter/qualifier. Les nouvelles commandes ne sont pas raccordées au MSI générique. Le retrait ne parcourt plus tous les paquets homonymes ; il exige une attribution vérifiée et cible un nom OEM exact. Les fixtures n'établissent aucune propriété réelle d'un pilote installé.

## Commits de code livrés

| Commit | Objet |
| --- | --- |
| `6f7a8f72` | feat(core): establish empty administrator-configured commercial shell and neutral trust inputs |
| `6a10b244` | feat(always-on): add guarded adapter for owned managed Wintun sessions |
| `3a5741d5` | feat(always-on): verify policies against independent key pin |
| `8c549bd9` | fix(core): preserve machine ownership and quarantine incomplete module lifecycle |
| `539e2a9a` | feat(listeners): consolidate durable attempts and allow explicit idle configurations |
| `3a327f4c` | fix(installer): bind the console to an explicit owner-approved management URL |
| `f22c9cf5` | feat(driver): consolidate opt-in KVD2 and authenticated generation retirement models |
| `568d39f3` | feat(client): consolidate bounded datapath and fresh-authority PnP recovery |
| `43394e27` | fix(server): keep an empty engine idle until reconfiguration or shutdown |
| `5615f263` | fix(transport): leave isolated unicast ranges to explicit owner configuration |
| `27bb77cb` | feat(packaging): isolate the commercial host and gate payloads before signing |

## Comportement du socle commercial

- Modèle typé vide : organisations, hubs L2/L3, pools, routes, DNS/DHCP, ACL, transports, PKI, modules et ancrages configurés par l'administrateur ; validation, révisions CAS, historique et rollback sous une nouvelle révision. La configuration n'est jamais un grant de données. Les ancrages établis ne sont pas retirés/réinitialisés par un rollback ordinaire.
- Console Web/API/CLI : authentification administrateur explicite, acteur d'audit réel, contrôle d'origine, aucun jeu de démonstration dans l'entrée commerciale. **Le nouveau `CommercialHost` compile seulement son entrée, `CommercialControl` et le SDK**, et non les anciennes routes LAB/autorités de mise à jour. La racine des contenus est celle de l'application publiée, indépendamment du répertoire courant SCM.
- Modules : implémentations chargées depuis des paquets contrôlés, activation/désactivation, dépendances, mises à jour arrêtées, restauration arrêtée et désinstallation explicite. Un démarrage partiellement échoué déclenche le nettoyage ; un nettoyage incertain bloque les opérations et met le registre en quarantaine. Les imports natifs différés restent explicitement refusés. La signature est injectée uniquement dans les tests de fixtures, jamais dans l'entrée publique de production.
- Stockage machine neuf : propriétaire commun Administrators/System et ACL protégée, y compris verrou/historique/credential créés. Aucune migration automatique de fichiers existants au propriétaire incompatible. **Le passage positif réel administrateur → LocalSystem n'a pas été testé** : les contrôles positifs sont des descripteurs simulés ; le token de cette session n'est pas élevé.
- Client/driver : aucun profil connectable à neuf ; reprise PnP bornée, nouveau contrôle du manifeste avant réadmission, nettoyage explicite sans bail lorsqu'un refus précède l'ouverture. L'identité de contrôle LAB/production est choisie explicitement, sans détection ni fallback. Capacités KVD2 validées par bits connus/bornes, y compris file de 64 ; KVD2 reste désactivé par défaut dans le build du pilote. Aucun pilote n'a été installé.
- Rust : configuration vide ou tous listeners désactivés acceptée, moteur restant en attente de reconfiguration/arrêt ; tentatives refusées observables sans écraser la configuration active ; TLS/WSS et contrôles CRL récents conservés. Le prédicat partagé des endpoints TLS laisse à l'administrateur ses plages unicast isolées et conserve le refus des endpoints inutilisables. Aucun port de banc forcé.
- Packaging : identité commune sans port, choix explicite de l'URL de gestion stable dans l'approbation du propriétaire, installateur serveur vide, données séparées conservées. Les contrôles de signatures/politiques existants ne sont pas neutralisés. Le scanner de valeurs connues s'exécute **avant signature** dans les deux chaînes ; les chemins de développeur sont remappés pour les builds. Le premier scan réel a détecté le provisionneur RAS LAB dans `Kermaria.NativeVpn.dll` ; il est désormais compilé uniquement dans l'outil de qualification séparé.

## Preuves fraîches et limites de qualification

La [synthèse versionnée](evidence/commercial-neutral-20261115/validation-summary.json), l'[index des 32 journaux](evidence/commercial-neutral-20261115/proof-index.json) et les [hashes du payload](evidence/commercial-neutral-20261115/validation-manifest.json) rendent les résultats contrôlables. Les copies textuelles versionnées sont normalisées en UTF-8/LF sans espaces finales ; les hashes bruts et normalisés sont dans l’index, les originaux sont conservés dans l’audit.

| Contrôle | Résultat observé | Portée réelle |
| --- | --- | --- |
| Configuration / ACL / modules | **28 / 9 / 38** assertions PASS | Fixtures ; positif LocalSystem simulé ; charge CLR/natif de test réelle, vérification de signature injectée seulement dans cette suite |
| API commerciale | **12** assertions HTTP PASS | Vrai listener loopback ; vide, auth, CAS, origine, acteur, refus de modules/désinstallation |
| Navigateur | **1** flux Edge PASS, desktop/mobile, aucune erreur de page | Vrai React + nouvelle API ; credential de fixture utilisateur, pas provisionnement machine |
| Hôte publié | **PASS** console statique depuis un autre répertoire courant ; configuration vierge ; 401 sans credential | Vrai processus publié ; aucun service installé ni VPN |
| Listeners | **5** tests PASS et **4** tests de bootstrap PASS | Le test de boucle complète reproduit l'ancien arrêt RED, puis GREEN après correction ; fixture vide sans binding/grant |
| Politique/historique | **2** régressions ciblées PASS | Fixtures indépendantes, pas d'autorité réelle ni recul de journal réel |
| Plages d'endpoints | **RED puis GREEN**, test ciblé | Prédicat partagé utilisé aussi par TLS, sans campagne QUIC |
| Lots, backpressure, révocation, PnP, codecs, namespaces, MAC | **PASS** sélecteurs ciblés | IO/doubles ; aucun NDIS/VPN natif ; ancien échec de fixture MAC conservé, corrigé par un test multicast et unicast distincts |
| Pilote portable | **PASS**, modèles C avec ASan/UBSan et faux NDIS | Aucun build WDK, chargement ou signature de pilote |
| Auteur MSI | **9** tests, **1 ignoré** | Contrat/tables sources ; aucun MSI commercial construit ou installé |
| URL de gestion | **11** assertions PASS | Validation/commande pures, aucun SCM |
| Auditeur de payload | **7** tests PASS | Racine/ancêtres contrôlés avant résolution ; refus de conteneur opaque, données sensibles non lues ; pas une preuve sémantique universelle |
| Builds finaux | Rust release + **8** publications .NET win-x64 + Web PASS | Les publications .NET de cette preuve sont **framework-dependent**, non les futurs installateurs self-contained signés |
| Payload compilé | **148 fichiers**, **26 692 584 octets**, **0 constat** parmi les valeurs personnelles recherchées | Gate de motifs connus seulement, pas certification exhaustive |
| Signatures | **38 binaires propres contrôlés, 38 `NotSigned`** | État réel non signé ; aucune opération de signature exécutée |

Les suites globales historiques Rust/Web inchangées n'ont pas été relancées pour gonfler ces résultats. Les preuves de source/modèles ne constituent pas un tunnel IP/TCP/UDP natif, une qualification de révocation sous LocalSystem, un upgrade/rollback MSI réel, une interopérabilité complète ou une HA physique.

## Main préservé et rapprochement préparé

Main reste au commit **`cc5c66e7f596998d09ae8727a428527d9ae6180b`**, avec les **14 entrées de statut et 17 hashes individuels identiques**. Copie byte à byte et patch suivi sont conservés sous ACL restreinte dans l'audit ignoré ; aucun stash, reset, clean global ou déplacement forcé de main.

Le [manifeste de préservation](evidence/commercial-neutral-20261115/main-preservation.json) couvre les 17 fichiers. Les propositions trois voies des deux documents suivis (`backlog/LOTS_CODEX.md`, `docs/ETAT_IMPLEMENTATION.md`) sont **sans conflit textuel** et conservent les mêmes hashes que les modifications originales ; elles ne sont pas appliquées. Les quinze fichiers non suivis sont préservés à leur chemin d'origine et dans le snapshot privé. **La préparation du rapprochement est faite ; main n'a pas été avancé.**

Incident conservé pour exactitude : un sous-agent avait signalé une édition transitoire de quatre fichiers L3 dans main, puis son retrait. Les recontrôles de HEAD, statut et 17 hashes correspondent au manifeste initial. On ne transforme pas ce recontrôle final en affirmation qu'aucune édition transitoire n'a eu lieu.

## Nettoyage : noms exacts, aucune suppression

Le [dry-run complet](evidence/commercial-neutral-20261115/consolidation-dry-run.json) conserve tips, occupation et récupération. Les neuf branches ci-dessous sont ancêtres/inoccupées et **candidates à une approbation séparée seulement** :

```text
codex/chantier-d-sidecar-20261105
codex/openvpn-management-real
codex/rc2-baseline-1c00a69
codex/rc2-integration-20261107
codex/s12-6-wg-native-lab
codex/s12-rras-cswin32
codex/s12-rras-enumex
feat/softether-active-admin-20261110
lab/p10-realdata-trial-01
```

Aucun worktree sale/occupé, chemin absent/prunable ou branche non ancêtre n'est déclaré supprimable. Les preuves et fichiers non suivis des autres worktrees restent à préserver avant toute action future. Aucun effacement n'a été exécuté.

**Le contrôle automatique a rejeté la suppression du seul build temporaire neuf `.codex/commercial-validation-27bb77cb/build` avec « blocked by policy », avant création du processus.** Ce répertoire et les caches antérieurement refusés sont conservés sans nouvelle tentative ni canal alternatif. Le [résultat de nettoyage](evidence/commercial-neutral-20261115/cleanup-result.json) ne revendique aucun octet ni espace libéré.

## Matrice de sortie et prochaines actions

| Gate | Verdict |
| --- | --- |
| Inventaire/classification et 95 décisions de patches | **PASS local documenté**, sans assimilation des 219 branches à des fusions |
| Socle vide, API réelle et SDK contrôlé | **PASS ciblé**, avec limites natives explicites |
| Recherche de valeurs connues dans les publications finales | **PASS ciblé**, 148 hashes conservés |
| Installer signé / lifecycle natif / migration et restauration réelles | **NO-GO — non produits/non exécutés dans ce périmètre** |
| Autorité et politique Rust réelles, G1/G2 d'admission de données | **BLOCKED_EXTERNAL / NO-GO**, aucune nouvelle approbation réelle obtenue ni signataire historique relancé |
| LocalSystem, CNG/mTLS/CRL de machines réelles, vrai VPN IP/TCP/UDP, HA/performance | **NON QUALIFIÉS**, aucune déduction depuis un build ou un état Running |
| Nouveau pilote NDIS | **NON PRIS EN CHARGE à l'installation**, refus avant PnP ; attribution/WDK/signature/native manquants |
| Mise à jour de main | **NON APPLIQUÉE**, snapshot et propositions prêts à revue |
| Suppression branches/worktrees | **DRY-RUN SEULEMENT**, approbation distincte requise |

La suite décisive est la revue du lot et le rapprochement maîtrisé de main, puis une chaîne de signature autorisée et une campagne native distinctement autorisée sur un banc approprié, avec politique de données légitime et validation de préservation/rollback. Aucun GO de déploiement n'est demandé ni déduit ici.

Limite d'outillage conservée : un premier amorçage SDK avait affiché une configuration de certificat HTTPS de développement ; son effet réel sur le magasin n'a pas été inspecté. Les exécutions suivantes et la chaîne de build définissent `DOTNET_GENERATE_ASPNET_CERTIFICATE=false`. Cela ne permet pas de certifier rétrospectivement l'absence totale d'effet de ce premier bootstrap. Aucun export, renouvellement, remplacement de clé de machine ou opération sur un journal réel n'a été volontairement appelé pour cette consolidation.
