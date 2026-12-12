# Commandes locales du client

Ces commandes s'exécutent sous le compte de l'opérateur et passent par le superviseur local existant. Les mêmes contrôles d'identité du service, d'accès IPC et de politique s'appliquent. Elles ne démarrent ni n'installent de service. `--inspect-client` conserve son interface et sa réponse historiques.

```text
Kermaria.ServiceHost.exe --client status
Kermaria.ServiceHost.exe --client profiles
Kermaria.ServiceHost.exe --client adapters
Kermaria.ServiceHost.exe --client on <identifiant-profil> --layer 3
Kermaria.ServiceHost.exe --client on <identifiant-profil> --layer 2 --adapter <GUID-carte>
Kermaria.ServiceHost.exe --client off
Kermaria.ServiceHost.exe --client diagnostics
```

`profiles` donne les identifiants et protocoles disponibles. `adapters` donne les GUID et indices des cartes proposés par le moteur pour le L2. Pour un profil commercial Kermaria, choisir explicitement L2 ou L3 ; en L2, fournir le GUID d'une carte. Un profil Ethernet/DHCP exige L2. Pour les profils historiques ou les connexions administrées par le poste, omettre `--layer` et `--adapter` : le mode est déterminé par leur configuration existante. Les connexions administrées utilisent le contrat local existant, sans demander d'identifiants ni transmettre une empreinte de profil incompatible avec ce chemin.

Pour un profil `DirectoryPassword` non administré, le compte et le mot de passe sont demandés dans une console interactive ; la saisie du mot de passe est masquée et l'entrée redirigée est refusée. Pour un compte de hub local ou RADIUS, saisir le compte avec le préfixe `local\`. Les identifiants ne sont pas acceptés en arguments et ne figurent pas dans les réponses JSON. Le mot de passe est protégé par le mécanisme Windows déjà utilisé par le client graphique, transmis au service par l'IPC existant, puis les buffers temporaires sont effacés.

Les réponses sont en JSON sur la sortie standard. `diagnostics` interroge successivement les informations du client puis l'état de session : leurs états peuvent donc correspondre à deux instants différents. Les compteurs et le transport ne sont affichés que s'ils sont fournis par une observation de session ; `NotMeasured` ne prouve aucun trafic. `accepted` confirme l'acceptation de la commande, pas l'établissement d'un tunnel ; consulter ensuite `status` et les diagnostics pour observer son état.

Codes de retour : `0` réponse acceptée ; `2` syntaxe ou options incompatibles ; `3` refus du service ou profil absent ; `4` commande non confirmée (réponse invalide, accès, service ou console indisponible). Les messages d'erreur ne recopient pas les arguments ni les exceptions brutes. Les champs privés et données sans rapport sont exclus des nouvelles sorties ; le format historique de `--inspect-client` est inchangé.

Les essais de ce lot sont des fixtures locales et n'attestent ni les droits IPC Windows en situation réelle, ni une connexion, ni la saisie interactive sur un poste utilisateur.
