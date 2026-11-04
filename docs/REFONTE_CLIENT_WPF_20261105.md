# Refonte du client Windows WPF — 5 novembre 2026

## Périmètre et exécution

La branche `codex/wpf-refonte-20261105` part de `b50fe17` dans un worktree dédié. Elle modifie le client WPF .NET 10 existant, sans changement du service SCM, du protocole IPC, du pilote NDIS, de QUIC ou de HOME.BZH. Le mode de cette application demeure `LAB_ONLY`.

Depuis la racine du worktree, compiler et lancer :

```powershell
dotnet build windows/client/Kermaria.Client/Kermaria.Client.csproj -c Release
& .\windows\client\Kermaria.Client\bin\Release\net10.0-windows\Kermaria.Client.exe
```

Le poste doit disposer du runtime .NET 10 Desktop. L'interface s'ouvre même si le service pilotable est absent et affiche alors « Service indisponible » ; aucune connexion n'est simulée. `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release` exécute les tests client.

## Fonctionnement

| Partie | État de cette livraison |
| --- | --- |
| Navigation, thème clair/sombre, français/anglais, zone de notification, fermeture | Implantés et contrôlés localement dans la fenêtre Windows. |
| Profils autorisés, état de session, Connecter/Déconnecter | Raccordés au `PilotControlClient` existant. `list` fournit les profils ; `status` vérifié fournit l'état. `accepted` seul ne produit jamais `Connected`. Tests de ViewModel et IPC sur doubles passés ; **nouveau binaire non essayé contre un service SCM actif**. |
| Préférences locales | Langue, thème, fermeture et notifications enregistrés dans le profil utilisateur. Elles ne créent aucune autorisation machine. |
| Inventaire d'adaptateurs | Lecture seule, filtre sur le service et l'identifiant matériel Kermaria, recoupement avec l'interface Windows. La lecture de ce poste est partielle faute d'accès à certaines clés ; aucun miniport positif n'a été validé ici. Aucune carte physique n'est modifiée. |
| Notifications | Changements d'état observés par l'interface, historique en mémoire et notification Windows via l'icône lorsque la préférence le permet. Affichage système effectif non qualifié. |
| Télémétrie, IP de session, certificats/chaîne, protocole négocié, politique signée, versions service/pilote | Affichés « Non disponible » : le contrat IPC MVP ne fournit pas ces champs. Un modèle de télémétrie en lecture seule réserve les champs sans produire de valeurs fictives. |
| Ajouter/modifier/supprimer un profil machine, serveur secondaire, reconnexion automatique, Always On, gestion multi-adaptateurs | Désactivés ou annoncés indisponibles : aucune commande administrative autorisée correspondante n'existe dans l'IPC pilotable. |

## Vérifications et limites

Le build Release du client s'achève avec **0 erreur et 0 avertissement**. La suite client Release réussit sur ce poste, de même que `git diff --check`. Les sept pages ont été ouvertes dans l'application Windows locale, en état de service indisponible ; les [captures](../windows/client/preuves/refonte-wpf-20261105/) montrent le thème clair. Le thème sombre et la bascule anglaise ont aussi été observés. Ce contrôle visuel n'est pas un essai de connexion VPN, de notification Windows affichée, de pilote chargé ou d'inventaire positif.

La référence visuelle est une maquette avec des données fictives. La nouvelle interface en reprend la structure, les couleurs et les cartes, mais n'affiche aucun profil, IP, débit ou latence inventé. Les captures d'un état indisponible ne prouvent pas le rendu de lignes de profil réel ou de `Connected` avec le nouveau binaire ; cette qualification reste à faire sur une machine Windows de laboratoire avec service et profil préprovisionnés. La phase 10E reste suspendue.
