# Approbation Authenticode serveur LAB_ONLY

L'approbation est une **preuve historique locale** ; le paquet reste `quarantined` et aucune route de distribution ou d'installation n'est ouverte. Une preuve positive avec une chaîne de confiance Windows réelle et un MSI signé n'a pas été obtenue pour cette tranche.

## Configuration et validation

Le fichier protégé `%ProgramData%\KermariaVPN\DEV\Update\update-config.json` peut comporter `authenticodeSignerSha256`, empreinte SHA-256 hexadécimale minuscule du certificat public DER du signataire de code autorisé. Ce pin doit être provisionné par un canal de confiance indépendant, à partir d'une identité de signature de code LAB_ONLY distincte de la CA VPN. Il ne vient jamais de la requête ni du paquet reçu. Le code ne démontre pas à lui seul la séparation des CA : elle doit être vérifiée lors du provisionnement. Pin absent ou mal formé : approbation refusée. Une modification de configuration exige un redémarrage ; un ancien enregistrement avec un pin différent n'est plus présenté comme correspondant au pin courant.

Sur Windows, le serveur ouvre le paquet stocké en empêchant écriture et suppression concurrentes, vérifie taille, SHA-256 et signature ECDSA contre le catalogue signé courant, puis appelle `WinVerifyTrust` pour la signature primaire. Il extrait le certificat du signataire effectivement validé depuis l'état Windows et compare son DER au pin en temps constant. Il exige l'EKU de signature de code, reconstruit une chaîne Windows avec révocation en ligne et sans indicateur ignorant les erreurs, puis revérifie taille, empreinte et signature ECDSA avant d'enregistrer l'approbation. Une chaîne ou révocation indisponible entraîne un refus. Les ancrages Windows et les certificats intermédiaires restent à provisionner et vérifier dans la VM DEV ; aucune protection n'est désactivée.

L'approbation se rattache à l'organisation, la révision du catalogue, la version, le SHA-256 du paquet et l'empreinte du signataire. L'événement et l'état sont conservés dans le même instantané durable que les autres événements du stockage. Le répertoire et les ACL sont vérifiés par le bootstrap existant. Une restauration ou modification privilégiée du stockage n'est pas détectée par ancrage externe.

## API administrative

`POST /api/v1/updates/packages/{version}/approval` accepte `{"catalogRevision":1}`. La route reprend le principal du middleware, le rôle administrateur, le CSRF des sessions, `Idempotency-Key` UUID, `X-Action-Reason` et l'audit préexistant. Elle refuse un catalogue périmé, un paquet absent ou révoqué, un pin absent et un contrôle Authenticode non valide. Un succès initial retourne `201` et un rejeu identique `200`, avec `status: approval_recorded_historical` et `packageStatus: quarantined`. Changer le motif, la révision, la version ou le pin avec une même clé provoque un conflit. Un rejeu confirme l'événement historique sans revérifier la chaîne courante.

Le statut peut présenter `authenticodeApproval: recorded_historical` seulement si la révision et le pin courant correspondent à un événement enregistré ; cela n'atteste pas la validité actuelle de la chaîne ou de la révocation. `status` reste `quarantined`. Une nouvelle vérification est nécessaire au moment d'une éventuelle distribution, ainsi qu'une décision explicite de publication et la preuve de vérification directe du catalogue par le client.

L'audit HTTP d'intention précède la mutation ; l'audit HTTP de résultat suit le commit, comme pour les autres routes. Si le second échoue, la réponse est `503` malgré une approbation durable ; reprendre avec la même clé et le même motif. L'instantané peut contenir les nouveaux événements `approval` : un ancien binaire qui ne les connaît pas ne doit pas être redémarré sur cet état sans procédure de migration et de retour arrière. Ne pas effacer ou réinitialiser l'état pour forcer le démarrage.

## Tests et limites

Les tests locaux vérifient le refus Windows d'un fichier non signé, l'absence de pin, le refus RBAC et CSRF, la quarantaine, l'idempotence, le changement de pin et la reprise. Les tests de succès d'enregistrement et d'API utilisent un **double** du vérificateur Authenticode, avec des octets fictifs ; ils ne prouvent pas une signature ou une chaîne réelle. Il reste à qualifier un MSI signé et une chaîne LAB_ONLY authentique, y compris la reconnaissance Windows du fichier stocké avec l'extension `.bin`, un pin incorrect, la révocation et la disponibilité du chemin de chaîne, dans la VM DEV autorisée. Aucun déploiement n'est effectué.

Un diagnostic local explicite utilise le même vérificateur natif : avec `KVPN_LAB_SIGNATURE_CHECK=LAB_ONLY`, lancer `Kermaria.ControlApi.exe --inspect-lab-signature <chemin-absolu> <sha256-certificat-public>`. Il ne publie ni n’installe le paquet et ne modifie pas la confiance Windows. Un résultat positif reste conditionné à la chaîne et à la révocation disponibles.

Qualification native partielle du 7 novembre : sur `KVP-P10-SERVER`, après ajout ciblé du certificat public LAB_ONLY aux magasins de cette VM, le vérificateur du commit `15e8989` a accepté le MSI intégré stocké en `.bin` avec le bon pin et refusé un autre pin. Le service installé utilise une version antérieure ; aucune approbation administrative réelle ni révocation d’autorité n’a été testée. Voir `DEV_SERVER_DEPLOYMENT_20261107.md`.
