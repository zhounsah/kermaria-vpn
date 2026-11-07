# Ciblage des mises à jour par groupe — LAB_ONLY

L'API reste limitée à l'organisation configurée pour son instance. La politique de groupes est une enveloppe JSON `{ "payload": "…", "signature": "…" }`, signée par la même autorité P-256 que la politique machine. Le payload JSON UTF-8 signé contient `schema: "kermaria-update-groups-v1"`, `organization`, `revision`, `expiresAt` et `groups: [{ id, clients: [clientId] }]`. La révision est positive et strictement croissante ; la durée de validité maximale est de 15 minutes. Une liste de groupes vide retire tous les groupes.

Sur la machine Windows autorisée où réside la clé de signature non exportable, l'outil LAB produit cette enveloppe avec `KVPN_LAB_UPDATE_SIGNER=LAB_ONLY` et `Kermaria.UpdateSigner.exe groups <SHA256_CERTIFICAT_SIGNATAIRE> <ORGANISATION> <POLITIQUE_JSON_ABSOLUE> <SORTIE_ABSOLUE>`. Il valide le contenu et la signature avant d'écrire un nouveau fichier de sortie ; il refuse de remplacer un fichier existant. L'outil ne crée aucune clé ni approbation et ne dépose rien sur le serveur.

La session administrateur authentifiée utilise les contrôles CSRF habituels ; chaque mutation exige `X-Action-Reason` et `Idempotency-Key` UUID :

1. `POST /api/v1/updates/group-policy` enregistre l'enveloppe signée. `GET /api/v1/updates/groups` retourne la politique courante non expirée de l'organisation de la session.
2. `POST /api/v1/updates/group-rollouts` accepte `{ catalogRevision, version, groupId, groupRevision, notBefore, batchSize, intervalMinutes }`. Le serveur résout les membres depuis la politique signée et exige pour chacun un enrôlement updater approuvé et une autorisation dans la politique machine signée. Le client ne fournit pas la liste des membres.
3. L'état durable conserve l'identifiant du groupe, sa révision et la liste résolue. Le polling et le téléchargement vérifient à nouveau la politique actuelle, sa signature, sa validité, l'appartenance et les autorisations. Une nouvelle révision conserve un plan uniquement si chaque révision intermédiaire conserve exactement la même composition. Un retrait, même temporaire, suspend durablement le plan. L'expiration de la politique borne aussi celle de l'ordre signé.

La révocation est bloquante pour l'ensemble du groupe. Un plan suspendu reste dans l'historique ; les plans chevauchants pour une même révision de catalogue sont refusés à la livraison comme ambigus. La gestion de clôture ou d'annulation des plans et la reprise après modification d'un groupe nécessitent un travail complémentaire. Les plans individuels antérieurs conservent leur format et leurs contrôles.

Après écriture d'une politique de groupes, l'ancien binaire ne sait pas relire les nouvelles opérations du journal. Un retour arrière doit prévoir une migration compatible et conserver les décisions intervenues depuis la sauvegarde ; la restauration aveugle d'un ancien état ne constitue pas un retour arrière sûr.

Ces contrôles locaux ne prouvent pas une livraison réseau, une installation MSI ou une qualification de production. Le contrôle de la politique ne peut pas retirer un paquet déjà entièrement téléchargé par un poste avant une révocation.
