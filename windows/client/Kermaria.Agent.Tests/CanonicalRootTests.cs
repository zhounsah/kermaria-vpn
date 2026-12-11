using Kermaria.Agent;
using Kermaria.Client;

internal static class CanonicalRootTests
{
    internal static void Run()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        string common = Path.Combine(Path.GetTempPath(), "kvp-root-fixture-" + Guid.NewGuid().ToString("N"));
        string legacy = L3ActiveProfiles.RootFor(common, false);
        string canonical = L3ActiveProfiles.RootFor(common, true);
        Check(canonical == Path.Combine(common, "KermariaVPN", "Client"), "Racine canonique incorrecte");
        Check(legacy == Path.Combine(common, "KermariaVpnL3Active"), "Racine LAB modifiée");
        Check(!Directory.Exists(common), "Le calcul des chemins ne doit rien créer");
        Check(L3ActiveScmPolicy.ValidStartType(true, 2, true) && L3ActiveScmPolicy.ValidStartType(true, 3, true),
            "SCM canonique automatique ou manuel explicite attendu");
        Check(!L3ActiveScmPolicy.ValidStartType(true, 4, true) && !L3ActiveScmPolicy.ValidStartType(true, 1, true),
            "Un mode SCM canonique désactivé ou système est accepté");
        Check(L3ActiveScmPolicy.ValidStartType(true, 2) && !L3ActiveScmPolicy.ValidStartType(true, 3), "SCM LAB modifié");
        Check(ActiveProtocolSelection.Decide(null, null) != "accepted", "Profil inconnu accepté");
        var controller = new L3ControllerLab((_, _) => throw new Exception("Connexion non demandée"), _ => { });
        Check(controller.Status == L3ControlState.Idle, "Une session a démarré sans demande");
        bool prior = L3ActiveProfiles.CanonicalService;
        try
        {
            L3ActiveProfiles.CanonicalService = true;
            Check(L3ActiveControlPipe.PipeName == Kermaria.ServiceProtocol.ServiceNames.TunnelPipe, "Pipe canonique incorrect");
            Check(L3ActiveProfiles.DirectoryPath == L3ActiveProfiles.RootFor(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), true), "Racine active incorrecte");
            Check(L3ActiveProfiles.UpdateTrustPath == Path.Combine(L3ActiveProfiles.DirectoryPath, "update-config.json"), "Confiance hors racine canonique");
            if (!Directory.Exists(L3ActiveProfiles.DirectoryPath) && !File.Exists(L3ActiveProfiles.DirectoryPath))
            {
                Check(ClientConnectionProfiles.Load().Length == 0, "Profils présents dans une installation vide");
                Check(ClientControlAccess.Load().Length == 0, "Accès utilisateurs présent dans une installation vide");
                Check(ActiveConnectionPolicy.Load().StartupProfileId is null, "Connexion automatique configurée par défaut");
                Check(!L3ActiveMaintenance.IsBlocked(), "Maintenance inattendue sur une installation vide");
                Check(!Directory.Exists(L3ActiveProfiles.DirectoryPath), "Une lecture a créé la racine client");
                Console.WriteLine("PASS lectures réelles sur racine canonique absente : profils et accès vides, aucun démarrage configuré, aucune création.");
            }
            else Console.WriteLine("SKIP lectures sur racine absente : la racine existe déjà.");
            L3ActiveProfiles.CanonicalService = false;
            Check(L3ActiveControlPipe.PipeName == L3ActiveControlPipe.Name, "Pipe LAB modifié");
            Check(L3ActiveProfiles.UpdateTrustPath == Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "ActiveUpdate", "update-config.json"), "Confiance LAB modifiée");
        }
        finally { L3ActiveProfiles.CanonicalService = prior; }
        CheckServiceLifecycle();
        Console.WriteLine("PASS racines canonique/LAB, confiance, SCM, profil inconnu et état initial (sans installation ni IPC natif).");
    }

    private static void CheckServiceLifecycle()
    {
        using var stopping = new CancellationTokenSource();
        var ending = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var service = new ServiceLifecycle();
        uint clean = service.Run(ending.Task, () => service.Stop(() => { }, () =>
        {
            stopping.Cancel();
            ending.SetCanceled(stopping.Token);
        }), stopping.Token);
        if (clean != 0 || service.Start(Task.Delay(Timeout.Infinite, stopping.Token), () => throw new Exception("RUNNING après arrêt")))
            throw new Exception("L'arrêt SCM demandé doit rester propre et empêcher un état RUNNING tardif");

        var processFailure = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        uint failure = new ServiceLifecycle().Run(processFailure.Task,
            () => processFailure.SetException(new IOException("listener fixture failure")), CancellationToken.None);
        if (failure != 1064) throw new Exception("La sortie inattendue du worker doit signaler l'échec SCM");
    }
}
