# Coordination Frank / Robert — quota unicast L2

12 décembre 2026. Lot local isolé, sans intégration. Le besoin du propriétaire est l'identification et la correction des limitations de performance ; la forme directionnelle signée par paire est une orientation de l'orchestrateur. Aucune modification des droits de transit.

## Ordre de remise

1. Switch autonome et tests : commit `15b9f6e6`.
2. Sous réserve de coordination des recoupements : contrat signé et validation, puis raccordement fabric/admission/générations et tests signés locaux.
3. DTO `Policy` et parcours administrateur existant, avec revue/confirmation, lecture, refus et retrait des références au port révoqué ; tests associés. Aucun push ni merge par l'exécutant de ce lot.

## Contrat proposé

Liste optionnelle signée `peer_unicast_quotas` de `{hub_id, from_port, to_port, max_frames_per_second}`. Chaque entrée est directionnelle et borne sa paire ; deux entrées sont nécessaires pour les deux sens. Valeur entière de 1 à 65 536, au plus 4 096 entrées, pas de doublon ni port identique. Les deux extrémités doivent être des clients L2 du même hub et du même VLAN et la paire doit déjà être autorisée par une règle existante ou par l'appartenance commune à un segment Ethernet signé. Une entrée ne confère pas d'autorisation. Réservation des deux MAC signées et admission courante des deux ports nécessaires au choix du compteur accéléré. Les quotas historiques de `Binding`, `SubjectBinding` et du pont restent inchangés.

Les anciens documents restent acceptés sans champ. Les anciens moteurs emploient `deny_unknown_fields` et refusent les documents contenant ce champ : installer d'abord le moteur compatible, puis appliquer une nouvelle révision signée, sans modifier la chaîne de confiance. La révocation doit retirer les paires référençant le port dans la même révision signée ; les trames en file restent soumises aux contrôles de génération et d'admission existants.

## Fonctions et risques de chevauchement

- `crates/kvp-policy/src/lib.rs` : `SignedPolicyDocument`, `validate_document`, `VerifiedPolicy` et sa préparation avant commit de révision, `local_l2_withdrawal_of` et tests. Ne pas modifier `RouterConfig.subject_networks`, `validate_subject_networks` ou `authorize_subject_network`.
- `crates/kvp-server/src/lib.rs` : `build_commercial_fabric`, préparation avant avancement du journal, `dispatch_frame` et tests. Réutiliser `FrameOrigin::is_current`, `QueuedFrame::source_send_decision`, `SessionEntry::is_admitted_now` et les contrôles d'epoch/génération du destinataire ; ne pas changer les barrières de révocation.
- `server/control-api/Kermaria.ControlApi/CommercialPolicyAuthoringApi.cs` : DTO racine `Policy` pour lecture et écriture sans perte. Aucun changement aux DTO `Router`, `SubjectNetwork` ou `ActiveProfile` de Frank.
- `server/control-api/Kermaria.ControlApi/CommercialLocalRightsPublication.cs` : sélections de `prepare-current`, construction de la révision, suppression des références au retrait du port, revue et confirmation ; conserver les protections de concurrence, de signature et d'observation moteur. Contrôles d'interface reliés à ce parcours à coordonner selon leur emplacement.

Cette liste est une proposition à confronter aux hunks de Frank avant intégration. Le périmètre de Frank concernant les réseaux de sujet L3 et les DTO associés demeure réservé.
