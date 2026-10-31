# Client Windows — prototype LAB_ONLY

## État réel

Application WPF .NET 10 compilée sous Windows. Navigation entre vue d’ensemble, profils, inventaire et administration locale ; français/anglais ; état explicite d’agent indisponible ou de VPN non connecté. Les profils utilisateur peuvent être créés, modifiés et supprimés dans `%LOCALAPPDATA%\Kermaria VPN\LAB_ONLY\profiles.json` : nom unique, noms DNS principal et secondaire optionnel, préférence de connexion automatique inactive. Aucun secret ne doit être saisi dans ces champs. Validation bornée, écriture par remplacement après fichier temporaire, et désactivation des modifications si la lecture initiale échoue. Ce stockage ne fournit ni chiffrement, ni politique machine, ni garantie de durabilité après panne, ni protection contre un utilisateur local hostile. Il ne lit ni ne modifie SoftEther.

Une icône de notification est affichée pendant la vie de la fenêtre ; double-clic pour restaurer et notification si un agent précédemment disponible devient indisponible lors d’une actualisation. Fermer la fenêtre termine l’application et retire l’icône ; il n’y a pas de service d’arrière-plan. Les notifications système restent soumises aux paramètres Windows. Contrôle visuel Windows du 31 octobre 2026 : accueil rapproché de la maquette avec cartes et tableaux vides honnêtes, vérifié en français et en anglais en fenêtre large et réduite (défilement vertical nécessaire en petite hauteur). Les colonnes sont de largeur fixe et les valeurs longues peuvent être tronquées. Contrôle précédent : navigation entre les quatre écrans, état agent indisponible, refus affiché d’un profil vide, création d’un profil LAB_ONLY valide et fichier invalide avec enregistrement et suppression désactivés. Le fichier de test a ensuite été retiré. Le tray et les notifications n’ont pas été vérifiés visuellement ; aucune campagne complète d’accessibilité n’a été réalisée. Les captures `preuves/phase7-*.jpg` montrent le prototype actuel ; les PNG du même dossier datent de la phase 6.

Aucun moteur VPN, pilote, service SCM, connexion ou contrôle de routes et DNS n’est disponible. Le réglage automatique et le serveur secondaire sont préparatoires : aucune connexion ni bascule n’est lancée. L’administration locale affiche les limites ; elle ne donne pas de privilège ni d’action administrative. Voir [ADR client](../../docs/ADR-012-CLIENT-WINDOWS.md) pour WPF/WinUI 3 et les conditions du futur service.

```powershell
dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj
dotnet run --project windows/client/Kermaria.Client.Tests
```

Pour l’exploration locale : lancer l’exécutable avec `--agent-lab`, puis une deuxième instance sans argument avec le même compte Windows. Fermer le processus agent après utilisation. Aucun service n’est installé.

## IPC et limites

Le pipe local Windows utilise `CurrentUserOnly` ; seul le même compte peut ouvrir le canal. Une connexion ne traite qu’une requête « inventory » v1, liée à un défi aléatoire de 256 bits unique par connexion ; rejeu d’un défi antérieur, commande inconnue et JSON invalide sont refusés. Lecture bornée à 16 Kio et délai de trois secondes. Aucun secret n’est journalisé ; un événement JSON sans nom d’adaptateur est écrit sur stderr. Ce journal n’est ni durable ni protégé et peut être indisponible avec un exécutable graphique. L’inventaire comprend les noms et états des interfaces et n’est pas une liste d’adaptateurs VPN attestés.

Cette restriction au même compte n’identifie pas une application de confiance et ne protège pas contre un processus malveillant du même compte qui usurperait le serveur ou monopoliserait le pipe. Aucun rôle administrateur, identité machine, ACL multi-utilisateur, audit durable, contrôle d’intégrité ou défense complète contre le déni de service n’est prouvé. Toute commande sensible reste interdite ; ne pas utiliser ce canal comme API administrative ou service privilégié.

`ReconnectPlan` est un modèle pur testé : alternance d’une liste fournie, délais bornés, attente hors réseau et remise à zéro ; il n’est pas relié aux profils ou à un moteur. `ConnectivityMonitor` s’abonne aux notifications Windows de disponibilité réseau, déduplique les transitions et se désabonne à l’arrêt. Les transitions ont été injectées dans les tests, sans couper une interface : la remontée d’un véritable événement Windows lors d’un changement physique reste à vérifier. Une disponibilité réseau n’établit ni accès Internet, ni joignabilité du serveur, ni VPN.

`EndpointResolver` résout un nom fourni explicitement, sans valeur par défaut, et borne les résultats ; seul `localhost` et un nom invalide ont été testés. Un appel ultérieur avec un nom externe peut émettre une requête DNS. Ce résultat n’est ni une découverte automatique du cluster, ni une identité de confiance : signature de la liste, anti-rejeu, validation de certificat, backoff avec jitter et reconnexion restent à réaliser. Aucun composant réseau ici ne modifie les interfaces, routes ou DNS.
