# Sprint 11.2 — L3, routes/DNS et adaptateurs

État au 4 novembre 2026 sur `lab/p10-realdata-trial-01`, après `6d4c598`. La phase 10E reste suspendue. Aucun changement en production HOME.BZH. Le Sprint 11.1 reste NO-GO pour son parcours natif Web → WPF → session administrée.

## Autorisation et application en code

- Rust `9b9b814`, `1989941` : `router.client_networks` appartient au document Ed25519 chargé et appliqué. Les autorisations par certificat/hub/port filtrent les routes IPv4 privées et DNS split tunnel, avec refus de l'absence de binding, d'ACL, de permis, d'une route publique ou d'une révision erronée. `effective-l3` relit les octets signés effectivement appliqués et exige une session mTLS active de même génération.
- API `682f924`, `e4a62e9`, `59c7107` : le contrôle administrateur expose la vue effective avec RBAC, et un endpoint machine HTTPS/mTLS facultatif la transporte sur une adresse privée explicite. Le certificat client détermine l'identité ; l'API fixe l'organisation et la révision à partir de l'état moteur. Les tests API utilisent un faux moteur et n'établissent pas une écoute mTLS en VM.
- Windows `6cb0a50`, `af9d447`, `a353c0a` : un profil machine `L3Required` exige l'autorisation effective liée à l'ACK et à la génération QUIC. Le service vérifie le document signé, le certificat machine, l'identité PnP et la passerelle avant de construire `NetworkChangeSet`. L'absence ou l'incohérence met la session en quarantaine ; `Connected` suit seulement l'application confirmée. Les profils L2 antérieurs restent L2. La route IPv4 s'appuie sur IP Helper. Le modèle NRPT conserve la preuve de propriété en mémoire après un échec de suppression et refuse un nouvel essai si l'effet OS est incertain ; son adaptateur natif reste désactivé et échoue fermé.
- Web `4c700d9` : l'administrateur peut exporter un profil machine marqué `L3Required`. Cette demande ne confère aucun droit réseau sans politique signée.
- Multi-adaptateurs `8083a8f` : l'inventaire et l'affectation vérifient PnP, GUID, LUID, index et MAC. Un deuxième miniport Windows n'a pas été installé ni qualifié.

## Vérifications effectuées

Le [relevé intégré](../lab/evidence/sprint11-2/integration-20261104.md) distingue les tests locaux, la lecture NRPT réelle et les relances Rust bloquées par le toolchain ou son cache.

- Rust : `cargo +1.88.0 test -p kvp-policy -p kvp-server --offline --locked`, 25 tests réussis ; build Release du serveur réussi. Ce sont des tests de modèle et de moteur local.
- .NET : tests d'intégration de Control API réussis sur faux moteur ; build Release de l'API et de `Kermaria.Agent` avec avertissements traités comme erreurs réussis ; tests Windows sur doubles et certificats synthétiques réussis. Aucun certificat nouveau n'a été utilisé pour une session native du Sprint 11.2.
- Web : 14 tests et build réussis.
- C2 privé, lecture seule `cbcd14e` : `PS_DnsClientNrptRule` expose Add/Get/Remove/Set, aucune règle NRPT locale/effective, miniport Kermaria présent. [Relevé JSON](../lab/evidence/sprint11-2/nrpt-c2-readonly-20261104.json). Ce relevé n'est pas une création, une résolution ou un rollback DNS.
- Étude du fournisseur NRPT : un appel WMI direct à `PS_DnsClientNrptPolicy.Get(Effective=true)` sur l'hôte sans règle effective a renvoyé une sortie nulle et aucun statut exploitable. Le code ne traite pas ce résultat comme une table vide ; un essai avec politique effective non vide et un instantané complet sont nécessaires avant activation native. Aucun lancement de shell auxiliaire n'est retenu.
- Diagnostic 11.1 privé `48d8462` : pas d'écouteur relais UDP 4433/TCP 18080 à l'heure du relevé ; anciens certificat et politique expirés ; services QUAL/C2 en cours d'exécution, miniports déconnectés. [Rapport](../lab/evidence/sprint11-1/gap11-2-diagnostic-20261104.md). L'opération de CA précédemment refusée n'a pas été retentée.

## Critère produit restant

**NO-GO 11.2 pour le premier livrable.** Il manque une exécution native du nouveau chemin mTLS/politique sur les VM privées, la création et la résolution de règles NRPT, le trafic Windows vers deux sous-réseaux via le VPN, et un retour arrière OS vérifié après déconnexion et interruption. Les tests sur doubles ne constituent pas ces preuves. L'absence de preuve de propriété après redémarrage ou concurrence doit laisser la configuration en quarantaine, sans suppression opportuniste. Aucun bridge physique ni VLAN de production.
