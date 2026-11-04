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

## Reprise Sprint 11.2 après `359a265` — code et qualification locale

Commits `177256d`, `cc5c79c`, `33f8f24` : le gestionnaire exige désormais le préfixe IPv4 exact figurant dans le droit signé ; un sous-préfixe distinct est refusé. Le backend IP Helper vérifie aussi les adresses privées, lie sa revendication au profil, à la session, à l'interface et à l'opération, puis conserve un état ambigu en cas de création, lecture ou suppression incertaine. Le parcours **route seule** peut fonctionner avec le fournisseur DNS indisponible ; la suppression d'une route après perte de preuve de propriété reste interdite.

Un fournisseur NRPT Windows en processus utilise `System.Management` pour appeler `PS_DnsClientNrptRule` et `PS_DnsClientNrptPolicy` : lecture locale et effective, vérification des codes et sorties, création locale avec identifiant exact et relecture. Le backend compare suffixe effectif, serveurs et paramètres comparables ; les résultats nuls, incomplets ou divergents échouent fermés. Le fournisseur est **non activé** dans `Program.cs` et `EffectiveL3ClientLab` refuse toujours un droit contenant du DNS. Sa suppression native est explicitement refusée avant appel OS : `Remove(Name)` ne garantit pas une comparaison atomique avec l'instantané, donc une règle modifiée ou recréée entre lecture et suppression pourrait appartenir à un tiers. Ce code ne constitue pas une fonctionnalité DNS exploitable.

Vérifications exécutées sur RDC-07 : `dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj --configuration Release -warnaserror` et le build identique de `Kermaria.Client.Tests.csproj` ont chacun réussi avec zéro avertissement et zéro erreur ; `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj --configuration Release -- --sprint11-2-network` et la suite complète `dotnet run --no-build --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj --configuration Release` ont réussi. Ces tests utilisent des doubles ; aucun service SCM, pilote, route ni règle DNS n'a été créé ou retiré pour cette reprise.

**GO limité routes : non acquis. GO limité NRPT : non acquis. Sprint 11.2 natif : NO-GO.** Il manque une VM privée distincte dont l'exécution est autorisée après le refus C2 rappelé dans la mission, des snapshots OS avant/après, la route réellement ajoutée après `Connected` puis absente après déconnexion, la résolution NRPT par serveur dédié avec retrait ciblé sûr, et le trafic vers deux sous-réseaux privés. La phase 10E reste suspendue ; aucune mutation HOME.BZH, SoftEther, CultureVap ou VLAN physique.
