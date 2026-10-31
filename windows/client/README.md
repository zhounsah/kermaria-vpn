# Client Windows — prototype LAB_ONLY

## État réel

Application WPF .NET 10 compilée sous Windows ; vue inspirée de la maquette, français/anglais, inventaire des interfaces de l'OS en lecture seule et IPC de laboratoire. Aucun moteur VPN, pilote, profil Kermaria réel, service SCM, tray, notification, contrôle de routes ou DNS n'est disponible. La liste des profils est vide : elle ne consulte ni ne modifie SoftEther. Un agent inaccessible produit un état distinct ; aucun état connecté n'est simulé. L'aspect visuel et l'accessibilité n'ont pas été qualifiés. WPF est une première interface, pas une implémentation WinUI 3.

`dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj`
`dotnet run --project windows/client/Kermaria.Client.Tests`

Pour l'exploration locale : lancer l'exécutable avec `--agent-lab`, puis une deuxième instance sans argument avec le même compte Windows. Fermer le processus agent après utilisation. Aucun service n'est installé. Le mode agent est un processus utilisateur : le cycle SCM, les profils machine/utilisateur et l'arrêt fiable via SCM restent à implémenter et tester en VM. La durée de vie est annulable dans les tests.

## IPC et limites

Le pipe local Windows utilise `CurrentUserOnly` ; seul le même compte peut ouvrir le canal. Une connexion ne traite qu'une requête « inventory » v1, liée à un défi aléatoire de 256 bits unique par connexion ; rejeu d'un défi antérieur, commande inconnue et JSON invalide sont refusés. Lecture bornée à 16 Kio et délai de trois secondes. Aucun secret n'est journalisé ; un événement JSON sans nom d'adaptateur est écrit sur stderr. Ce journal n'est ni durable ni protégé et peut être indisponible avec un exécutable graphique. L'inventaire comprend les noms et états des interfaces et n'est pas une liste d'adaptateurs VPN attestés.

Cette restriction au même compte n'identifie pas une application de confiance et ne protège pas contre un processus malveillant du même compte qui usurperait le serveur ou monopoliserait le pipe. Aucun rôle administrateur, identité machine, ACL multi-utilisateur, audit durable, contrôle d'intégrité ou défense complète contre le déni de service n'est prouvé. Toute commande sensible reste interdite ; ne pas utiliser ce canal comme API administrative ou service privilégié.

`ReconnectPlan` est un modèle pur testé : alternance d'une liste fournie, délais bornés, attente hors réseau et remise à zéro. Il ne détecte pas le réseau, ne découvre pas d'endpoint, ne vérifie aucune signature et ne reconnecte rien. Aucune adresse n'est configurée par défaut ; les noms `.invalid` ne servent qu'aux tests. La découverte signée, un backoff avec jitter, une authentification du serveur et la confirmation d'une session par le moteur restent à réaliser.

