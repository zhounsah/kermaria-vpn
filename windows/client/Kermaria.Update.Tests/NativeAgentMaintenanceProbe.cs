using Kermaria.Update;

// Explicit native diagnostic for the isolated RC2 clone. It never invokes MSI.
internal static class NativeAgentMaintenanceProbe
{
    private sealed class ControlledFailure : Exception;

    internal static void Run()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("KVPN_NATIVE_MAINTENANCE_PROBE") != "LAB_ONLY" ||
            !string.Equals(Environment.MachineName, "KVP-P10-NDISQ1", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Sonde native réservée au clone RC2 LAB_ONLY");

        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Update");
        string staging = Path.Combine(root, "ApplyLab");
        string marker = Path.Combine(staging, AgentMaintenanceLease.MarkerName);
        ProtectedDirectory.Check(root); ProtectedDirectory.Check(staging);
        if (File.Exists(Path.Combine(root, "update-config.json")) || File.Exists(marker) ||
            UpdateHandoff.Pending(staging) || new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null ||
            WindowsInstallerInventory.Installed().Version != new Version(0, 1, 5) || LabMaintenance.ReadAgentStartType() != 3)
            throw new InvalidDataException("Prévol de la sonde SCM non satisfait");
        LabMaintenance.RequireDisconnectedMiniport();

        ApplyMutex.Run(() =>
        {
            string id = Guid.NewGuid().ToString("D");
            using (AgentMaintenanceLease.Begin(staging, id, LabMaintenance.ReadAgentStartType,
                LabMaintenance.ChangeAgentStartType, ProtectedDirectory.Check, ProtectedDirectory.CheckFile))
                RequireMaintenance(marker);
            RequireRestored(marker);
            Console.WriteLine("PASS_NATIVE_SCM_MAINTENANCE_SUCCESS");

            try
            {
                using (AgentMaintenanceLease.Begin(staging, Guid.NewGuid().ToString("D"), LabMaintenance.ReadAgentStartType,
                    LabMaintenance.ChangeAgentStartType, ProtectedDirectory.Check, ProtectedDirectory.CheckFile))
                {
                    RequireMaintenance(marker);
                    throw new ControlledFailure();
                }
            }
            catch (ControlledFailure) { }
            RequireRestored(marker);
            Console.WriteLine("PASS_NATIVE_SCM_MAINTENANCE_FAILURE");

            try
            {
                _ = AgentMaintenanceLease.Begin(staging, Guid.NewGuid().ToString("D"), LabMaintenance.ReadAgentStartType,
                    mode => { LabMaintenance.ChangeAgentStartType(mode); if (mode == 4) throw new ControlledFailure(); },
                    ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
                throw new InvalidDataException("Transition partielle acceptée");
            }
            catch (ControlledFailure) { }
            RequireRestored(marker);
            Console.WriteLine("PASS_NATIVE_SCM_MAINTENANCE_PARTIAL_FAILURE");
            return Task.FromResult(true);
        });
    }

    private static void RequireMaintenance(string marker)
    {
        if (LabMaintenance.ReadAgentStartType() != 4 || !File.Exists(marker))
            throw new InvalidDataException("Maintenance SCM non confirmée");
        ProtectedDirectory.CheckFile(marker);
        LabMaintenance.RequireDisconnectedMiniport();
    }

    private static void RequireRestored(string marker)
    {
        if (LabMaintenance.ReadAgentStartType() != 3 || File.Exists(marker))
            throw new InvalidDataException("Mode SCM initial non restauré");
        LabMaintenance.RequireDisconnectedMiniport();
    }
}
