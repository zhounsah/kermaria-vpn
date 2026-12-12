# Coordination Frank / Robert — quota unicast L2

12 décembre 2026. Lot local isolé, sans intégration. Le besoin du propriétaire est l'identification et la correction des limitations de performance ; la forme directionnelle signée par paire est une orientation de l'orchestrateur. Aucune modification des droits de transit.

## Ordre de remise

1. Switch autonome et tests : commit `15b9f6e6`.
2. Sous réserve de coordination des recoupements : contrat signé et validation, puis raccordement fabric/admission/générations et tests signés locaux.
3. DTO `Policy` et parcours administrateur existant, avec revue/confirmation, lecture, refus et retrait des références au port révoqué ; tests associés. Aucun push ni merge par l'exécutant de ce lot.

## Contrat proposé

Choix révisé après examen de tous les consommateurs de règles : liste facultative séparée `peer_unicast_quotas: [{"hub_id":"...", "from_port":1, "to_port":2, "max_frames_per_second":1200, "authorization":"rule" | "segment"}]`. Chaque entrée est directionnelle ; deux entrées sont nécessaires pour les deux sens. Valeur entière de 1 à 65 536, 4 096 entrées au maximum, sans doublons. Les deux extrémités doivent être des clients L2 du même hub et VLAN. `rule` référence une ACL présente dans la politique de départ pour le parcours de réglage ; `segment` référence leur segment Ethernet signé. Aucune annotation ne crée d'ACL. Réservation des deux MAC signées et admission courante des deux ports nécessaires au compteur. Les quotas historiques de `Binding`, `SubjectBinding` et du pont restent inchangés.

Les anciens documents restent acceptés sans champ. Les anciens moteurs emploient `deny_unknown_fields` et refusent les documents contenant ce champ : installer d'abord le moteur compatible, puis appliquer une nouvelle révision signée, sans modifier la chaîne de confiance. La révocation doit retirer les paires référençant le port dans la même révision signée ; les trames en file restent soumises aux contrôles de génération et d'admission existants.

## Fonctions et risques de chevauchement

- `crates/kvp-policy/src/lib.rs` : `Policy`, `SignedPolicyDocument`, `validate_document`, `local_l2_withdrawal_of` et tests. Le retrait à chaud doit éliminer les annotations liées au port et conserver les autres. Ne pas modifier `RouterConfig.subject_networks`, `validate_subject_networks` ou `authorize_subject_network`.
- `crates/kvp-server/src/lib.rs` : `build_commercial_fabric`, préparation avant avancement du journal, `dispatch_frame` et tests. Réutiliser `FrameOrigin::is_current`, `QueuedFrame::source_send_decision`, `SessionEntry::is_admitted_now` et les contrôles d'epoch/génération du destinataire ; ne pas changer les barrières de révocation.
- `server/control-api/Kermaria.ControlApi/CommercialPolicyAuthoringApi.cs` : DTO racine `Policy`, sans toucher aux DTO `Router`, `SubjectNetwork` ou `ActiveProfile`. L'API JSON existante est une entrée administrateur recevable ; préserver lecture et observation de la politique appliquée.
- `server/control-api/Kermaria.ControlApi/CommercialLocalRightsPublication.cs` : `PlanLocalBindings`, `PlanLocalRevocation` et `prepare-current` pour le seul réglage d'annotations, en conservant la base et la revue signée. `CommercialManagedPolicy.cs` doit retirer les annotations des ports retirés ou privés de L2 et préserver les autres. Examiner aussi `CommercialDirectoryGroupRefresh.cs` pour comparer correctement le périmètre et les témoins.

La solution sur `Rule` exigeait 20 littéraux Rust et pouvait faire interpréter une annotation de segment comme ACL par `kvp-policy/src/openvpn.rs`. La liste séparée évite cette confusion et ne change aucun consommateur de règles, au prix d'un nettoyage explicite des annotations. Le comptage relève neuf littéraux Rust de `kvp_policy::Policy` dans des fixtures et constructions, à compléter avec une liste vide, dont un dans un test `router.rs` distinct des fonctions L3 de Frank. Les constructeurs C# gardent un paramètre final optionnel. Ajouter des témoins annotés dans le même hub et un autre hub, et vérifier la révision de retrait et l'état appliqué.

Cette liste est une proposition à confronter aux hunks de Frank avant intégration. Le périmètre de Frank concernant les réseaux de sujet L3 et les DTO associés demeure réservé.
