# Contrats de configuration

Les contrats v1 sont conservés à des fins de compatibilité ; ils n’imposent pas de périmètre d’organisation et ne doivent pas servir à autoriser des accès multiorganisations. Les contrats v2 ajoutent une organisation générique et un `organization_id` obligatoire pour chaque hub, port, session, adaptateur et politique. Les versions sont incompatibles : elles disposent de schémas et types Rust distincts ; aucune migration automatique v1 vers v2 n’est effectuée.

Chaque objet utilise une enveloppe `version` / `data`. L’implémentation Rust dans `kvp-protocol` rejette les champs inconnus ; appeler `Validate::validate()` après désérialisation. Les limites de longueur Rust sont exprimées en octets UTF-8 ; celles de JSON Schema sont exprimées en caractères. La validation Rust fait autorité.

Le contrôle de périmètre fourni par `kvp-core` compare l’organisation issue d’une identité déjà authentifiée avec les objets chargés côté serveur, et vérifie les associations port/hub. L’appelant doit effectivement l’invoquer, authentifier l’identité, valider les objets et appliquer une autorisation ; la comparaison seule n’établit pas ces garanties. Le switch et le transport de laboratoire ne sont pas encore raccordés à cette autorisation. Aucune isolation complète entre organisations n’est revendiquée à ce stade. `DenyAll` refuse toute autorisation.

Les contrats sont descriptifs : signature, révocation, expiration et vérification d’identité restent à réaliser. Ils n’embarquent pas de valeur de secret ni de mécanisme de stockage de secrets. L’API administrative HTTP et l’audit persistant restent à développer.
