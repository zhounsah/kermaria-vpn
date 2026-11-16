using Kermaria.Agent;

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
        Check(!L3ActiveScmPolicy.ValidStartType(true, 2, true) && L3ActiveScmPolicy.ValidStartType(true, 3, true), "SCM canonique manuel requis");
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
        Console.WriteLine("PASS racines canonique/LAB, confiance, SCM, profil inconnu et état initial (sans installation ni IPC natif).");
    }
}
