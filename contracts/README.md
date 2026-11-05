# Contrats de configuration

Les contrats v1 sont conservés à des fins de compatibilité ; ils n’imposent pas de périmètre d’organisation et ne doivent pas servir à autoriser des accès multiorganisations. Les contrats v2 ajoutent une organisation générique et un `organization_id` obligatoire pour chaque hub, port, session, adaptateur et politique. Les versions sont incompatibles : elles disposent de schémas et types Rust distincts ; aucune migration automatique v1 vers v2 n’est effectuée.

Chaque objet utilise une enveloppe `version` / `data`. L’implémentation Rust dans `kvp-protocol` rejette les champs inconnus ; appeler `Validate::validate()` après désérialisation. Les limites de longueur Rust sont exprimées en octets UTF-8 ; celles de JSON Schema sont exprimées en caractères. La validation Rust fait autorité.

Le contrôle de périmètre fourni par `kvp-core` compare l’organisation issue d’une identité déjà authentifiée avec les objets chargés côté serveur, et vérifie les associations port/hub. L’appelant doit effectivement l’invoquer, authentifier l’identité, valider les objets et appliquer une autorisation ; la comparaison seule n’établit pas ces garanties. Le switch et le transport de laboratoire ne sont pas encore raccordés à cette autorisation. Aucune isolation complète entre organisations n’est revendiquée à ce stade. `DenyAll` refuse toute autorisation.

Les contrats sont descriptifs : signature, révocation, expiration et vérification d’identité restent à réaliser. Ils n’embarquent pas de valeur de secret ni de mécanisme de stockage de secrets. L’API administrative HTTP et l’audit persistant restent à développer.

## Extension Sprint 12.1

`contracts/v2/gateway.schema.json` décrit une passerelle QUIC ou IKEv2 liée à une organisation et un nœud. La session v2 existante reçoit un champ facultatif `access` : identifiant de passerelle, protocole, politique et liaison `PORT` ou `ROUTE`. Son absence maintient la lecture des anciens objets v2, mais `kvp-core::check_access_contract` la refuse pour toute nouvelle admission Sprint 12. Le protocole inconnu est rejeté ; IKEv2 n'accepte que `ROUTE`, jamais un port Ethernet L2. La route désignée exige encore une politique de routage appliquée et vérifiée côté serveur.

`access-observation.schema.json` porte une observation de supervision, avec `UNAVAILABLE` lorsque la source native manque. `AUTHENTICATED` ou `TRAFFIC_VERIFIED` ne doivent être émis que depuis des preuves d'exécution correspondantes. Un objet conforme, une passerelle activée et un contrôle de périmètre réussi ne valent ni politique signée, ni authentification IKEv2/QUIC, ni état Connected. Le contrôle `check_access_contract` vérifie seulement la cohérence structurelle et l'organisation issue d'une identité déjà authentifiée ; l'appelant doit encore valider la signature, la révision, l'expiration et l'autorisation de la politique, puis le datapath réel.
