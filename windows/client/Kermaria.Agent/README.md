# Agent Windows — LAB_ONLY

L'agent expose uniquement l'inventaire local via le protocole IPC de lecture v1 décrit dans [l'ADR-012](../../../docs/ADR-012-CLIENT-WINDOWS.md). Il ne fournit ni connexion VPN ni commande de pilote, route ou DNS. `IAdapterProvider` refuse toute ouverture : il ne constitue pas un contrat IOCTL.

`DriverProtocolLab` encode le candidat borné [IPC noyau de phase 10A](../../driver/IPC-LAB.md) ; c'est une fonction pure, non reliée au fournisseur ni à un périphérique. Les identités et la génération sont des données de liaison à contrôler par un contexte noyau autorisé, jamais une preuve d'autorisation en elles-mêmes. Aucun état connecté ne découle de cet encodeur.

`DriverControlLab` prépare l'ouverture Win32 du contrôle NDIS, la vérification des capacités, la lecture KVI2/KVO2 de l'identité PnP opaque et de la MAC, puis la réservation locale LUID/génération par KVB1. KVI1 reste disponible. Il n'est pas appelé par le cycle SCM, et ses tests utilisent un faux IOCTL ; aucun contrôle pilote n'a été ouvert. La réservation n'autorise ni organisation, ni session QUIC, ni trame. Les codes TX/RX restent fermés côté pilote.

`SessionOrchestratorLab` prépare une séquence explicite : comparaison du LUID, de l'identifiant PnP et de la MAC à un profil fourni par une source déjà autorisée, nouvelle lecture au moment de la réservation et refus si la génération ou l'identité change, puis admission QUIC complète. Il libère la poignée avant d'attendre la fermeture QUIC et renvoie uniquement « données pilote indisponibles » ; il n'annonce aucune connexion VPN et n'est pas lancé par SCM. Les IOCTL sont synchrones : une annulation est prise en compte entre appels, sans garantir l'interruption d'un appel noyau bloqué. Les tests d'orchestration utilisent des doublures ; ils ne démontrent pas une réservation pilote réelle. `OrganizationTagLab` définit une étiquette SHA-256 tronquée à 16 octets pour le futur champ organisation KVK1 ; elle n'est pas activée et ne prouve aucune autorisation. Son contrat doit encore être adopté avec le serveur et le noyau, après validation des garanties de sécurité.

`DriverFrameEndpointLab` prépare le polling TX immédiat (`SUCCESS/0` signifie file vide) avec attente annulable de 10 ms, puis la copie d'une trame brute, et l'encodage RX KVK1. Il vérifie 60–1518 octets et n'est créé par aucun parcours SCM ou orchestrateur. Les essais sont faits avec faux IOCTL ; les vrais codes TX/RX restent refusés côté pilote. Un appel `DeviceIoControl` synchrone déjà engagé ne peut pas être interrompu par le jeton d'annulation de la pompe.

Le point d'entrée SCM signale l'échec initial ou l'arrêt inattendu avec un code non nul. Après demande d'arrêt, il attend au plus cinq secondes la fin de l'agent avant de signaler l'échec ; le processus est alors terminé par le cycle de vie du service, et aucune reprise de ressources externe n'est démontrée. Le mode processus détecte également un échec initial du pipe et un arrêt inattendu après l'annonce de disponibilité. Les transitions, la limite d'attente et l'annulation normale sont testées en processus, sans SCM.

Le [script de gestion](../service-lab.ps1) refuse RDC-07 et les noms connus de l'hôte SRV-01, exige le mode LAB_ONLY, un UUID non nul correspondant à la machine et les droits d'administrateur. Il refuse un service de même nom dont le chemin ou le compte diffère et refuse de réutiliser le répertoire d'installation. Ces contrôles sont des garde-fous : l'UUID et la détection d'hyperviseur ne prouvent pas à eux seuls l'identité ni l'autorisation du laboratoire. La suppression du service conserve les fichiers publiés ; leur retrait doit être fait séparément après vérification sur la VM.

Le script prépare les actions de redémarrage et `failureflag 1` pour inclure les arrêts signalés avec un code d'erreur. Selon la [documentation Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag), ce drapeau prend effet au prochain démarrage du système. Un arrêt normal ne constitue pas une panne. La configuration et son effet réel restent à vérifier sur la VM ; un échec de configuration laisse le service créé et exige son retrait explicite pour revenir en arrière.

Compilation et tests locaux :

```powershell
dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj
./windows/client/Kermaria.Client.Tests/test-service-config.ps1
./windows/client/test-process-lab.ps1
```

Le test IPC lit la DACL du pipe réellement créé en processus : héritage désactivé, règles SYSTEM, refus réseau et droits interactifs sans création d'instance. Il contrôle les règles déclarées, pas les accès effectifs de plusieurs comptes distincts. Le test PowerShell inspecte statiquement le script sans appeler SCM.

**Limites :** aucun service n'a été installé ou démarré sous SCM pour ces changements ; reprise SCM, arrêt réel et événement Windows ne sont pas validés en VM. L'accès au pipe entre utilisateur standard et LocalSystem, les ACL effectives et l'identité applicative restent à vérifier. Le défi et le SID du serveur ne prouvent ni l'identité d'une application ni une protection complète contre le déni de service. Une VM isolée explicitement autorisée et identifiée ainsi qu'un retour arrière sont requis avant essai SCM ; aucune installation de pilote n'est autorisée par ce script.
