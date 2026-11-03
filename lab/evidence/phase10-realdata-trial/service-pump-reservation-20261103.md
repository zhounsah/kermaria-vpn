# Réservations TX/RX du service — 3 novembre 2026, LAB_ONLY

Branche `lab/p10-realdata-trial-01`, base `1a6fd2f`, dernière source WDK `fc97886`.

Le service transmet KPR1 depuis chacune des tâches propriétaires TX/RX, sur le `DriverControlLab` partagé avec l'endpoint de données. La préparation n'est signalée qu'après réponse KPR1 et revérification du bail. KPC1 est lancé au signal d'arrêt, avec le nonce de cette réservation retenu jusqu'au drainage, en parallèle de KVX1. Un IOCTL synchrone bloqué reste dans le drainage ; aucune référence n'est libérée par le chemin normal avant sa fin. L'absence de réponse KPR1 interdit KVL1. Aucune donnée ne circule avant un ACK versionné accepté.

Vérifications locales effectuées :

- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-ack-target` : code 0. Tests de KPR1 refusé, réservation bloquée pendant arrêt, KPC1 unique, KVL1 après les deux réservations et aucun TX/RX avant ACK, avec doubles IOCTL.
- `dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj -c Release -- --phase10-service-03` : code 0. Régression service et orchestration locale ; aucune VM cliente ni miniport NDIS réel.
- `git diff --check` : code 0.

Limite fonctionnelle : le KPR1 noyau reste une réservation synchrone. Il ne détient pas le worker ni un IRP pendant qui prouverait sa survie ; `pumps_ready` n'a pas de producteur et reste à zéro. KVC1 n'annonce pas KVL0 et `RunAsync` SCM utilise les gardes indisponibles. Donc KVL1 positif, Connected et datapath NDIS restent fermés. Le prochain changement indispensable est un protocole de disponibilité noyau/service annulable, lié au même claim et à la génération, avec validation atomique lors du commit KVL1 et retrait immédiat sur arrêt ou révocation. Ce protocole devra être revu et qualifié sous Windows avant tout ACK positif. Aucune campagne WDK ou installation n'a été lancée.
