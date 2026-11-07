# RC2 — transition de maintenance de l'agent, 7 novembre 2026

## Correction en source

En mode `kermaria-update-pipeline-v2` explicitement activé, le helper vérifie d'abord l'ordre, le paquet, le catalogue, l'absence de session et le miniport déconnecté. Il écrit ensuite un marqueur durable contenant l'identifiant de déploiement et le mode de démarrage SCM initial (`Manual` ou `Disabled`), puis exige `Disabled` avant de lancer Windows Installer. La sortie normale de l'installation, y compris un code MSI non nul, restaure le mode initial et retire le marqueur après vérification. L'updater est relancé séparément par le helper.

Le correctif de cette tranche couvre l'échec **pendant** la transition : si l'appel SCM change le mode puis signale une erreur, ou si la lecture de confirmation échoue, `Begin` tente désormais la même restauration contrôlée avant de rendre l'erreur. La restauration exige le marqueur protégé, son contenu exact, un service arrêté dans un état lisible et une lecture de confirmation. Si l'une de ces preuves manque, le marqueur reste en place et une nouvelle mise à jour est refusée. Il n'y a aucune supposition sur l'état SCM ni suppression forcée du marqueur.

## Qualification et portée

`dotnet run --project windows/client/Kermaria.Update.Tests/Kermaria.Update.Tests.csproj -c Release --no-restore` a réussi après correction. Les scénarios ciblés couvrent la restauration après sortie normale, après exception simulant un échec MSI, après refus SCM sans mutation, après mutation SCM suivie d'une erreur, et le maintien du marqueur avec refus d'une nouvelle transaction lorsque la lecture SCM devient indisponible. Ce sont des doubles du SCM et de Windows Installer, **pas** une preuve Windows native.

La VM clone reste sur le MSI 0.1.5, sans configuration update, identité mTLS ou réseau vers le serveur DEV. Le nouveau code n'y est pas installé. La reprise automatique d'un produit MSI antérieur après échec d'installation n'est pas implémentée ; seul le mode de démarrage de l'agent est restauré quand il est observable. Aucune mise à jour distribuée, aucun résultat serveur, aucun rollback produit ni GO RC2 n'est acquis par ce test.
