# Kermaria VPN — consolidation commerciale neutre

## Périmètre et verdict

Mission active : installation générique vide, objets et réseau créés exclusivement par l'administrateur, configuration runtime, modules extensibles et refus de données par défaut. Intégration uniquement dans `integration/commercial-neutral-20261115`, worktree `commercial-neutral-integration-20261115`, base propre `fc89eb04`. Les anciens rapports de qualification et leurs paramètres restent des archives, pas des valeurs de distribution.

**État : socle neutre en intégration ; consolidation globale et neutralité exhaustive des livrables NON DÉMONTRÉES. Aucun GO production ni VPN natif déduit.** Aucune suppression de branche/worktree, mutation de production/hyperviseur ou opération sur clés/journaux réels.

## Inventaire exhaustif initial

L'audit local ignoré `.codex/audits/neutralization-20261115/` conserve les commandes/scripts, résultats détaillés et données vérifiables :

| Objet | Résultat à la base `fc89eb04` | Fichier d'audit |
| --- | --- | --- |
| Fichiers suivis | 6 734 ; classification et inspection textuelle ou métadonnées pour binaires/liens/fichiers sensibles | `tracked-files.json` |
| Valeurs ciblées | 1 584 fichiers trouvés dont 66 candidats distribuables initiaux, à distinguer des tests/archives inclus dans cette catégorie | `personal-values.json` |
| Branches locales | 246 : 27 intégrées, 219 non intégrées | `branches.json` |
| Contributions | 95 patches distincts sur 27 branches ; comparaison de lignes seulement diagnostique | `unique-contributions.json`, `contribution-line-coverage.json` |
| Worktrees | 52 enregistrements, dont chemins présents/occupés/sales et inscriptions périmées | `worktrees.json` |
| Main local | HEAD et 14 entrées de statut conservés ; manifeste de 17 fichiers individuels avec hashes | `main-preservation.json`, `main-preservation-recheck.json` |

Les sources sensibles sont inventoriées par métadonnées sans lecture de clés ou de journaux privés. Les caches/builds/Git sont exclus de Graphify. Le graphe couvre les 6 734 fichiers, demande l'AST de 3 052 sources et contient environ 25 213 nœuds/48 586 arêtes. **Limites : six fichiers partiellement parsés, AST vide pour Cargo.toml (nœud fichier conservé), références externes non résolues et arêtes regroupées visibles dans `graphify-out/diagnostics.json`. Aucune interprétation sémantique LLM exhaustive n'est revendiquée.** Les extractions brutes conservent les détails.

Un sous-agent a signalé une édition transitoire de quatre fichiers L3 dans `main`, puis son retrait. Recontrôle du manifeste initial : HEAD, 17 hashes et 14 entrées de statut identiques. Aucune réconciliation de main n'est autorisée à écraser ces modifications ; aucune mise à jour forcée, stash, reset ou clean n'est effectuée.

## Socle logiciel modifié

- `Kermaria.Configuration` : modèle vide, organisations/hubs/L2-L3/pools/routes/DNS-DHCP/ACL/transports/PKI/modules/ancrages fournis par l'administrateur ; validation de références, dépendances, cycles et listeners. Persistance protégée, révisions CAS, historique et rollback sous nouvelle révision sans recul des journaux. L'ajout explicite d'ancrages conserve ceux déjà établis ; leur remplacement/retrait exige une migration de confiance distincte.
- Entrée commerciale de l'API : aucun mode LAB sélectionné implicitement par environnement. Première configuration et authentification administrateur locales, API protégée, versionnement/audit, console initiale vide et admission de données refusée jusqu'au vérificateur réel. Aucun tenant/hub/IP/politique/certificat/module activé par défaut.
- SDK et modules : paquet administrateur complet, fichiers hachés/signatures de code épinglées par sa confiance, répertoire protégé et verrous, contexte .NET collectible, résolution de dépendances contrôlée ; activation/désactivation réelles, configuration persistée, restauration arrêtée et remplacement explicite/CAS. Les modules de données requièrent un fournisseur d'admission effectif. Un échec de nettoyage est signalé comme commit arrêté/quarantiné, pas masqué.
- Natif dans le SDK : imports PE directs vérifiés et recherche DLL limitée au paquet/System32, collisions recontrôlées au chargement. **Imports natifs différés refusés explicitement** jusqu'à un hôte isolé adapté ; aucune prise en charge sûre n'est prétendue pour ce cas.
- Rust : port/cible/version explicites et configurables, aucun port de banc forcé ; exclusions d'autorités et révocations requises fournies dans les octets approuvés par le propriétaire. Nouveau provisionnement v2 explicite ; ancrages v1 épinglés vérifiables sans réécriture, avancement legacy refusé sans migration. Genesis vide n'autorise aucun client/hub. Outils LAB derrière feature explicite.
- Client Windows : aucun profil connectable en configuration vide, port choisi dans le profil, révocation/trust configurés sans valeurs de développeur. Les garde-fous historiques personnels sont déplacés en fixture non compilée ; un parcours LAB sans vérificateur d'identité explicite reste refusé. Le fournisseur PKI interchangeable de toutes les voies existantes reste à examiner, pas déclaré qualifié.
- Distribution : identité partagée sans port, rôle serveur initial limité à la console, aucune donnée métier/PKI fournie. Signature par identité explicite du constructeur/opérateur. Installateur vide préserve les données et garde les octets d'archive/approbation ouverts jusqu'à extraction. Le port qualifié doit correspondre au port effectif du moteur et non à un nombre compilé.
- Web : entrée commerciale séparée de l'entrée de fixtures, cette dernière non incluse dans le bundle commercial. Le navigateur ne reçoit aucun jeu de hubs/tenants de démonstration par défaut.

## Vérifications du socle

Les journaux complets sont dans l'audit ignoré. Les fixtures sont indépendantes et ne constituent aucune autorité réelle.

| Vérification | Résultat observé |
| --- | --- |
| Config vide/CAS/rollback/modules/admission/ACL | 20 assertions ciblées ; aucune opération réseau réelle |
| API réelle HTTP loopback | 9 assertions : vide, authentification, origine, CAS, acteur d'audit et refus module |
| Module SDK | 28 assertions avec CLR collectible et fixtures DLL natives GCC indépendantes : update arrêté/restart/rollback explicite, nettoyage en échec, dépendance absente/collision d'activation/import différé refusés ; signature injectée uniquement dans les tests |
| Frontend | Playwright/Edge sur vraie API loopback : vide → administrateur → création explicite fixture → nouvelle révision ; desktop/mobile, aucune erreur de page ; build Web réussi |
| Guard | Contrôles antérieurs de reçus/phases conservés et tests de liaison au port effectif ; aucun SCM réel |
| MSI auteur | 9 tests, 1 ignoré ; aucun MSI commercial construit/signé/installé par cette étape |
| Rust | 24 tests d'autorité, 11 de bibliothèque, 3 d'intégration de genesis et 3 du binaire production ; builds release et recherche ciblée de valeurs historiques, pas un audit exhaustif de release |
| Rôles d'installation | Vide : zéro objet métier, aucune PKI/ancre/port imposé, aucun service de données démarré |

Revue indépendante via `review-agent` : tours8 puis6 puis3 constats, correctifs et régressions dans les sources ; dernière relecture ciblée du chargeur **No findings**, limites Authenticode réel/delay-load explicites. Cette clôture ciblée n'est pas une revue des futures fusions. Les textes corrompus par un décodage local implicite ont été réparés en UTF-8 ; la QA navigateur a détecté le défaut avant validation. [Synthèse versionnée du socle](evidence/commercial-neutral-20261115/foundation-summary.json).

## Contributions et rapprochement restant

`contribution-review.json` couvre 95 enregistrements : 47 contributions de code à examiner/adapter, 18 documentaires, 26 historiques à conserver, 3 expériences à risque et 1 doublon probable. Ces catégories sont une analyse, **pas une preuve d'intégration**. `merge-order.json` propose une reprise sélective des correctifs NDIS/L2/KVD2/PnP/Always On, sans copie de dossiers de build. Les dépendances, conflits et tests doivent être vérifiés par lot. Les outils historiques de réautorisation refusée restent des archives/fixtures ; aucun lancement ni promotion en politique active.

Les 219 branches ne sont pas automatiquement terminées. Aucune fusion de contribution restante n'est revendiquée par ce rapport initial. Les objets non distribués et les preuves ne sont pas supprimés pour améliorer artificiellement un scan.

## Nettoyage : dry-run uniquement

`cleanup-dry-run.json` contient les noms exacts, tips, occupation et recouvrabilité des branches/worktrees. Aucune commande de suppression n'a été exécutée. À la base initiale, les neuf branches intégrées et inoccupées suivantes sont **candidates à revue et à une approbation séparée**, jamais une autorisation de suppression :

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

Les worktrees sales/occupés et les branches non intégrées restent à préserver. Les inscriptions prunables ne prouvent ni absence d'artefacts ni autorisation de purge. Les sorties temporaires dont la suppression a été refusée automatiquement sont conservées sans nouvelle tentative ; aucun espace libéré n'est revendiqué.

## Limites et sortie attendue

Restent : intégration et tests des contributions pertinentes, réaudit complet post-fusions, inspection des artefacts commerciaux réellement construits, qualification de l'installeur et des fournisseurs/modules, contre-revue finale et rapprochement de main préservant tous ses fichiers locaux. Aucun test natif G1/G2, Hyper-V, signature/politique réelle, rotation de confiance ou production effectué. **Ne pas distribuer les anciens candidats personnalisés comme produit neutre.**
