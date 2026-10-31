# Agent Windows — LAB_ONLY

L'agent expose uniquement l'inventaire local via le protocole IPC de lecture v1 décrit dans [l'ADR-012](../../../docs/ADR-012-CLIENT-WINDOWS.md). Il ne fournit ni connexion VPN ni commande de pilote, route ou DNS. `IAdapterProvider` refuse toute ouverture : il ne constitue pas un contrat IOCTL.

Le point d'entrée SCM signale l'échec initial ou l'arrêt inattendu avec un code non nul. Après demande d'arrêt, il attend au plus cinq secondes la fin de l'agent avant de signaler l'échec ; le processus est alors terminé par le cycle de vie du service, et aucune reprise de ressources externe n'est démontrée. Le mode processus détecte également un échec initial du pipe et un arrêt inattendu après l'annonce de disponibilité. Les transitions, la limite d'attente et l'annulation normale sont testées en processus, sans SCM.

Le [script de gestion](../service-lab.ps1) refuse RDC-07 et les noms connus de l'hôte SRV-01, exige le mode LAB_ONLY, un UUID non nul correspondant à la machine et les droits d'administrateur. Il refuse un service de même nom dont le chemin ou le compte diffère et refuse de réutiliser le répertoire d'installation. Ces contrôles sont des garde-fous : l'UUID et la détection d'hyperviseur ne prouvent pas à eux seuls l'identité ni l'autorisation du laboratoire. La suppression du service conserve les fichiers publiés ; leur retrait doit être fait séparément après vérification sur la VM.

Compilation et tests locaux :

```powershell
dotnet build windows/client/Kermaria.Agent/Kermaria.Agent.csproj
dotnet run --project windows/client/Kermaria.Client.Tests/Kermaria.Client.Tests.csproj
./windows/client/test-process-lab.ps1
```

**Limites :** aucun service n'a été installé ou démarré sous SCM pour ces changements ; reprise SCM, arrêt réel et événement Windows ne sont pas validés en VM. L'accès au pipe entre utilisateur standard et LocalSystem, les ACL effectives et l'identité applicative restent à vérifier. Le défi et le SID du serveur ne prouvent ni l'identité d'une application ni une protection complète contre le déni de service. Une VM isolée explicitement autorisée et identifiée ainsi qu'un retour arrière sont requis avant essai SCM ; aucune installation de pilote n'est autorisée par ce script.
