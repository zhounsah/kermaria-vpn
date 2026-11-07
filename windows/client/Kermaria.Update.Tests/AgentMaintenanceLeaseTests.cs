using Kermaria.Update;

internal static class AgentMaintenanceLeaseTests
{
    internal static void Run()
    {
        string root = Path.Combine(Path.GetTempPath(), "kvp-agent-maintenance-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string id = Guid.NewGuid().ToString("D");
            string marker = Path.Combine(root, AgentMaintenanceLease.MarkerName);
            uint mode = 3;
            using (AgentMaintenanceLease.Begin(root, id, () => mode, value => mode = value, _ => { }, _ => { }))
            {
                if (mode != 4 || !File.Exists(marker)) throw new Exception("Agent manuel non protégé avant MSI");
                mode = 3; // MajorUpgrade recreated the service with its MSI default.
            }
            if (mode != 3 || File.Exists(marker)) throw new Exception("Mode manuel initial non restauré");

            mode = 4;
            using (AgentMaintenanceLease.Begin(root, id, () => mode, value => mode = value, _ => { }, _ => { }))
            {
                mode = 3; // MSI must not silently turn an originally disabled agent back on.
            }
            if (mode != 4 || File.Exists(marker)) throw new Exception("Agent initialement désactivé non restauré");

            mode = 3;
            try {
                _ = AgentMaintenanceLease.Begin(root, id, () => mode, _ => throw new InvalidDataException("SCM indisponible"),
                    _ => { }, _ => { });
                throw new Exception("Échec SCM accepté");
            } catch (InvalidDataException) { }
            if (!File.Exists(marker)) throw new Exception("Échec SCM sans trace durable");
            try {
                _ = AgentMaintenanceLease.Begin(root, Guid.NewGuid().ToString("D"), () => mode, value => mode = value,
                    _ => { }, _ => { });
                throw new Exception("Nouvelle maintenance sur état ambigu acceptée");
            } catch (InvalidDataException) { }
        }
        finally { Directory.Delete(root, true); }
    }
}
