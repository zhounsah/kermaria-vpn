using Kermaria.Update;
using System.Security.Principal;
using System.Text;

// Explicit native SCM diagnostic for the isolated RC2 clone. It never invokes MSI.
// The production miniport gate is separate and requires the updater's LocalSystem context.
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

    internal static void RunSystem()
    {
        const string receiptDirectory = @"C:\LAB_ONLY\RC2-SYSTEM-MAINTENANCE-20261107";
        if (!OperatingSystem.IsWindows() ||
            !string.Equals(Environment.MachineName, "KVP-P10-NDISQ1", StringComparison.OrdinalIgnoreCase) ||
            WindowsIdentity.GetCurrent().User?.Value != "S-1-5-18" ||
            WindowsInstallerInventory.Installed().Version != new Version(0, 1, 7))
            throw new InvalidDataException("Sonde SYSTEM réservée au clone 0.1.7");

        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Update");
        string staging = Path.Combine(root, "ApplyLab");
        string marker = Path.Combine(staging, AgentMaintenanceLease.MarkerName);
        string receipt = Path.Combine(receiptDirectory, "result.txt");
        if (!Directory.Exists(receiptDirectory) || File.Exists(receipt) || File.Exists(Path.Combine(root, "update-config.json")) ||
            File.Exists(marker) || UpdateHandoff.Pending(staging) ||
            new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null ||
            LabMaintenance.ReadAgentStartType() != 3)
            throw new InvalidDataException("Prévol SYSTEM non satisfait");
        ProtectedDirectory.Check(root); ProtectedDirectory.Check(staging);
        LabMaintenance.RequireDisconnectedMiniport();

        string source = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Kermaria VPN LAB_ONLY", "updater", "ApplyLabHelper");
        string helperRoot = Path.Combine(staging, "Helper");
        string snapshot = HelperSnapshot.Materialize(source, helperRoot,
            ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        HelperSnapshot.Probe(snapshot); // Child process inherits the verified LocalSystem token.

        ApplyMutex.Run(() =>
        {
            using (AgentMaintenanceLease.Begin(staging, Guid.NewGuid().ToString("D"), LabMaintenance.ReadAgentStartType,
                LabMaintenance.ChangeAgentStartType, ProtectedDirectory.Check, ProtectedDirectory.CheckFile))
            {
                RequireMaintenance(marker);
                LabMaintenance.RequireDisconnectedMiniport();
            }
            RequireRestored(marker);
            return Task.FromResult(true);
        });
        using var output = new FileStream(receipt, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        byte[] bytes = Encoding.ASCII.GetBytes("PASS_NATIVE_SYSTEM_HELPER_AND_MAINTENANCE " +
            Path.GetFileName(snapshot) + " SYSTEM=S-1-5-18 AGENT=MANUAL MINI=DOWN\n");
        output.Write(bytes); output.Flush(true);
    }

    private static void RequireMaintenance(string marker)
    {
        if (LabMaintenance.ReadAgentStartType() != 4 || !File.Exists(marker))
            throw new InvalidDataException("Maintenance SCM non confirmée");
        ProtectedDirectory.CheckFile(marker);
    }

    private static void RequireRestored(string marker)
    {
        if (LabMaintenance.ReadAgentStartType() != 3 || File.Exists(marker))
            throw new InvalidDataException("Mode SCM initial non restauré");
    }
}
