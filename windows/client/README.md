# Client Windows — prototype LAB_ONLY

## État réel

Application WPF .NET 10 compilée sous Windows ; vue inspirée de la maquette, français/anglais, inventaire des interfaces de l'OS en lecture seule et IPC de laboratoire. Aucun moteur VPN, pilote, profil Kermaria réel, service SCM, tray, notification ou contrôle de routes et DNS n'est disponible. La liste des profils est vide : elle ne consulte ni ne modifie SoftEther. Un agent inaccessible produit un état distinct ; aucun état connecté n'est simulé. WPF est une première interface, pas une implémentation WinUI 3.

Contrôle visuel local du 31 octobre 2026 : [français](preuves/client-fr-agent-indisponible.png) et [anglais](preuves/client-en-agent-indisponible.png), agent arrêté. La bascule de langue a été actionnée et son arbre d'accessibilité relu. Avec agent lancé, l'inventaire local a été vu et l'absence de VPN confirmée ; ses noms réels n'ont pas été archivés. Les captures correspondent à l'état dégradé avant une refactorisation sans changement de rendu du traducteur d'état d'adaptateur. Les états de l'inventaire sont localisés et testés. Comparaison : bandeau bleu, navigation latérale et trois cartes reprennent la structure de la maquette ; icônes, tableaux, actions, indicateurs, tray et l'ensemble des autres écrans ne sont pas reproduits. La navigation latérale est informative et non interactive. Ni accessibilité complète, ni redimensionnement, ni fidélité graphique ne sont qualifiés.

`dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj`
`dotnet run --project windows/client/Kermaria.Client.Tests`

Pour l'exploration locale : lancer l'exécutable avec `--agent-lab`, puis une deuxième instance sans argument avec le même compte Windows. Fermer le processus agent après utilisation. Aucun service n'est installé. Le mode agent est un processus utilisateur : le cycle SCM, les profils machine/utilisateur et l'arrêt fiable via SCM restent à implémenter et tester en VM. La durée de vie est annulable dans les tests.

## IPC et limites

Le pipe local Windows utilise `CurrentUserOnly` ; seul le même compte peut ouvrir le canal. Une connexion ne traite qu'une requête « inventory » v1, liée à un défi aléatoire de 256 bits unique par connexion ; rejeu d'un défi antérieur, commande inconnue et JSON invalide sont refusés. Lecture bornée à 16 Kio et délai de trois secondes. Aucun secret n'est journalisé ; un événement JSON sans nom d'adaptateur est écrit sur stderr. Ce journal n'est ni durable ni protégé et peut être indisponible avec un exécutable graphique. L'inventaire comprend les noms et états des interfaces et n'est pas une liste d'adaptateurs VPN attestés.

Cette restriction au même compte n'identifie pas une application de confiance et ne protège pas contre un processus malveillant du même compte qui usurperait le serveur ou monopoliserait le pipe. Aucun rôle administrateur, identité machine, ACL multi-utilisateur, audit durable, contrôle d'intégrité ou défense complète contre le déni de service n'est prouvé. Toute commande sensible reste interdite ; ne pas utiliser ce canal comme API administrative ou service privilégié.

`ReconnectPlan` est un modèle pur testé : alternance d'une liste fournie, délais bornés, attente hors réseau et remise à zéro ; il n'est pas relié à un moteur. `ConnectivityMonitor` s'abonne aux notifications Windows de disponibilité réseau, déduplique les transitions et se désabonne à l'arrêt. Les transitions ont été injectées dans les tests, sans couper une interface : la remontée d'un véritable événement Windows lors d'un changement physique reste à vérifier. Une disponibilité réseau n'établit ni accès Internet, ni joignabilité du serveur, ni VPN.

`EndpointResolver` résout un nom fourni explicitement, sans valeur par défaut, et borne les résultats ; seul `localhost` et un nom invalide ont été testés. Un appel ultérieur avec un nom externe peut émettre une requête DNS. Ce résultat n'est ni une découverte automatique du cluster, ni une identité de confiance : signature de la liste, anti-rejeu, validation de certificat, backoff avec jitter et reconnexion restent à réaliser. Aucun composant réseau ici ne modifie les interfaces, routes ou DNS.

