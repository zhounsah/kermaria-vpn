# Réservations TX/RX du service — 3 novembre 2026, LAB_ONLY

Branche `lab/p10-realdata-trial-01`, base `1a6fd2f`, dernière source WDK `fc97886`.

Le service transmet KPR1 depuis chacune des tâches propriétaires TX/RX, sur le `DriverControlLab` partagé avec l'endpoint de données. La préparation n'est signalée qu'après réponse KPR1 et revérification du bail. KPC1 est lancé au signal d'arrêt, avec le nonce de cette réservation retenu jusqu'au drainage, en parallèle de KVX1. Un IOCTL synchrone bloqué reste dans le drainage ; aucune référence n'est libérée par le chemin normal avant sa fin. L'absence de réponse KPR1 interdit KVL1. Aucune donnée ne circule avant un ACK versionné accepté.

Vérifications locales effectuées :

- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ack-target` : code 0. Tests de KPR1 refusé, réservation bloquée pendant arrêt, KPC1 unique, KVL1 après les deux réservations et aucun TX/RX avant ACK, avec doubles IOCTL.
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03` : code 0. Régression service et orchestration locale ; aucune VM cliente ni miniport NDIS réel.
- `git diff --check` : code 0.

Limite fonctionnelle : le KPR1 noyau reste une réservation synchrone. Il ne détient pas le worker ni un IRP pendant qui prouverait sa survie ; `pumps_ready` n'a pas de producteur et reste à zéro. KVC1 n'annonce pas KVL0 et `RunAsync` SCM utilise les gardes indisponibles. Donc KVL1 positif, Connected et datapath NDIS restent fermés. Le prochain changement indispensable est un protocole de disponibilité noyau/service annulable, lié au même claim et à la génération, avec validation atomique lors du commit KVL1 et retrait immédiat sur arrêt ou révocation. Ce protocole devra être revu et qualifié sous Windows avant tout ACK positif. Aucune campagne WDK ou installation n'a été lancée.

## Jalon KPH1 sur source pilote `f1089ec5044bc4be522f8af6c038ffe384751c7a`

KPH1 (`0x80E`, 56 octets) est une observation synchrone par direction, émise périodiquement par la tâche TX ou RX après KPR1. Le noyau exige le même FILE_OBJECT, claim publié, LUID, génération, epoch et nonce de bail. Il contrôle encore la résolution des ressources avant de noter le temps monotone de chaque direction. `pumps_ready` signifie maintenant que les deux échantillons datent de moins d'une seconde ; il est remis à zéro à l'expiration constatée, sur KPC1, KVX1 et CLEANUP. Pause ou perte du bail invalide le prochain KPH1 correspondant. Aucun IRP de données n'est créé par ce contrat ; RX_PUSH reste un push.

Le service vérifie directement que les deux tâches, le transport et leur token sont vivants avant et après KVL1. Une panne KPH1 ou un renouvellement intercalé pendant l'IOCTL fait échouer l'admission et déclenche KPC1/KVX1. `KVPN_LAB_SESSION_PRESENCE_PROBE=LAB_ONLY`, en plus de l'option de session existante, sélectionne une sonde SCM utilisant les vrais fournisseurs KVB2 et QUIC. Un garde distinct y refuse tout ACK, même si une doublure renvoie un KVL0. Le chemin SCM normal reste fermé. Aucun essai SCM Windows de cette option n'a été effectué.

Tests ciblés après `f1089ec` :

- `security_trial_data_closed_test.sh` sous WSL/ASan/UBSan : code 0. Nonce et génération erronés refusés ; une seule direction ne suffit pas ; deux échantillons frais sont visibles ; expiration et Pause retirent la présence ; KPC1 annule ; KVL1 ne rend aucun ACK sur huit tailles de sortie, y compris avec présence fraîche.
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ack-target` : code 0. Échec KPH1, renouvellement concurrent KPH1, perte QUIC, refus de l'ACK de sonde, drainage avant fermeture et aucune donnée avant ACK, avec doubles IOCTL.
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03` : code 0. Configuration LAB_ONLY explicite et régressions locales ; aucune preuve SCM/NDIS Windows.

La présence KPH1 est un échantillon temporel produit par le service, **pas** une IRP pendante, une livraison QUIC distante ou une preuve de TX_PULL/RX_PUSH utilisables. TX_PULL est aujourd'hui un appel synchrone avec attente courte côté service et le pilote n'en conserve pas d'IRP pendante ; RX_PUSH reste un push. Si TX_PULL devient pendant, il faudra une file à annulation sûre, un propriétaire de référence et un drainage explicite avant l'ouverture de ce nouveau modèle. Le KVL1 noyau lit l'état sous `file_lock`, puis relâche ce verrou avant le commit du propriétaire : KPC1/CLEANUP peuvent s'intercaler. Ce commit doit être sérialisé avec l'annulation et la fermeture sans bloquer leur drainage avant toute ouverture positive. Le pilote conserve donc un refus explicite `data_paths_ready=0`, et les IOCTL de données restent refusés. KVC1 n'annonce toujours pas KVL0 ; le parseur client normal ne reconnaît aucun ACK du pilote courant. Connected et Ethernet Windows ne sont pas prouvés.

Préparation de l'unique campagne WDK, **non lancée** : source exacte `f1089ec5044bc4be522f8af6c038ffe384751c7a`, RunId libre vérifié `p10-presence-f1089ec-01`, `Invoke-CurrentDataTrialBuild-LAB.ps1 -RunId p10-presence-f1089ec-01 -GuestCredential <identifiant administrateur fourni interactivement>`. Le script archive la source pilote commitée et bâtit Debug/Release `KvpLabDataCandidate=true`, `KvpLabRealDataTrial=true`, `SignMode=Off` dans `KVP-WDK-BUILD-LAB`. Attendre la fermeture du commit atomique et des portes de données avant de l'exécuter comme campagne finale. Aucun SYS/PDB actuel ne correspond à `f1089ec`.
