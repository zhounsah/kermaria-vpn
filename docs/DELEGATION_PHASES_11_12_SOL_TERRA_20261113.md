# Kermaria VPN — délégation phases 11 et 12 à Codex

Date : 13 novembre 2026, Europe/Paris.
Orchestrateur : GPT-6.1 Sol, effort high.
Sous-agents : GPT-6.1 Terra, effort high, trois au maximum en parallèle.
Branche : orchestration/s11-s12-sol-terra-20261113.
Base Git : main 03056462a372.

## Objectif

Avancer réellement sur le code, les contrats et les tests des phases 11 et 12, sans annoncer un produit fonctionnel lorsque seules des maquettes ou des doubles sont qualifiés.

Sources à consulter en priorité : docs/PLAN_PHASES_11_12_20261113.md, docs/AVANCEMENT_PHASES_20261113.md, docs/SPRINT_11_2_ETAT.md, docs/SPRINT12_2_ETAT.md et le code utile des modules concernés.

## Frontières d'exécution

- Phase 10 SUSPENDUE : aucun chantier NDIS, KVD2, WDK, INF, signature Microsoft ou pilote Windows. Ne pas relancer sa recette.
- Aucune mutation sur la production HOME.BZH, SRV-24/25, AD, GPO, VLAN, réseau, SoftEther ou certificats de production.
- La véritable émission de politique Rust rev3 sur le journal signataire a été REFUSÉE par contrôle d'exécution. Ne pas la retenter par un autre compte, outil, VM, agent ou approche. Ne pas réécrire le journal, supprimer la révocation ni effacer l'anti-rejeu.
- Aucune fausse identité, politique, autorisation, donnée de trafic ou session Connected. Ne pas committer de secrets.
- Les VM KVP LAB peuvent être consultées en lecture seule, mais toute mutation native exige identification exacte et retour arrière vérifié. À défaut, tests de code uniquement.
- Ne pas modifier le dépôt principal ni les fichiers localement modifiés dans main (backlog/LOTS_CODEX.md, docs/ETAT_IMPLEMENTATION.md).
- Aucun mode de contournement des approbations Codex ; en cas de refus, constater le blocage et travailler sur les actions indépendantes autorisées.

## Sous-agents Terra obligatoires

Spawn trois sous-agents indépendants. Leur modèle effectif doit être gpt-6.1-terra et leur reasoning_effort high ; préciser explicitement dans la demande spawn si possible, sinon vérifier le défaut configuré. Périmètres de modification disjoints.

### Terra A — Phase 11.1, administration Web et approbation
Périmètre : server/web, contrats de Control API seulement si nécessaire. Examiner le chemin demande WPF non signée -> brouillon -> décision administrative. Implémenter un progrès sécurisé et mesurable : liaison à la machine enrôlée, contrôle des révisions concurrentes, refus des demandes périmées, RBAC, audit ou idempotence, sans publication implicite. Écrire des tests adversariaux ciblés. Aucune politique non signée ne doit donner des droits.

### Terra B — Phase 11.2, routes/DNS et multi-adaptateurs
Périmètre : shared/Kermaria.ManagedAdapters et windows/client/Kermaria.Agent hors NDIS. Vérifier l'ownership exact des routes IPv4 et règles DNS/NRPT, l'identité du miniport, le rapprochement des révisions et le rollback. Implémenter un seul correctif local vérifiable (fail closed en cas de propriété/incertitude, tests inclus), sans écrire de routes OS par défaut ni inventer de trafic.

### Terra C — Phase 12.2, Always On
Périmètre : modules AlwaysOn du client et tests associés. Étudier le superviseur, le journal de révisions, l'autorité de confiance, les changements de politique pendant challenge, l'arrêt et la quarantaine. Améliorer un contrat ou une protection réellement testable. Conserver UnavailableAlwaysOnPlatform quand l'autorité indépendante n'est pas présente. TLS 1.3, validation du certificat et révocation doivent rester actives. Aucun faux Always On fonctionnel.

## Travail réservé à Sol

Relire les correctifs de sécurité des Terra, intégrer les trois contributions dans cette branche d'orchestration et exécuter les tests. Pour la phase 12.1, contrôler le modèle global des protocoles avec UN choix de protocole par connexion. Pour HA 12.3 et IKEv2 12.4, ne produire que le test local ou contrat réellement justifié et documenter le reste comme PARTIAL ou BLOCKED ; pas de prétendue interopérabilité native.

## Déroulement

1. Confirmer Git, branche, worktree et état de la base ; lire seulement les sources pertinentes.
2. Lancer les trois Terra à tâches courtes, au maximum 3 simultanément.
3. Vérifier les résultats, compiler/tester les composants impactés et ne fusionner que les contributions sûres.
4. Commiter sur cette branche uniquement, sans modifier main ni déployer de VM.
5. Rédiger docs/RAPPORT_PHASES_11_12_SOL_TERRA_20261113.md avec commits, résultats PASS/PARTIAL/BLOCKED, preuves, points ouverts et prochaine validation native autorisée.
6. Rendre un bilan final et STOP. Ne pas promettre d'exécution en arrière-plan.

Résultat minimal : changements de code pertinents aux phases 11/12, tests positifs et preuves, phase 10 inchangée, sous-agents Terra réellement utilisés. Si le shell ou le multi-agent est refusé par la politique, arrêter l'action refusée sans tentative de contournement et rapporter précisément ce qui a pu être fait.