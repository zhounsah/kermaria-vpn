using System.Diagnostics;
using System.Text.Json;

namespace Kermaria.Update;

internal sealed record HandoffRecord(string DeploymentId, long Sequence, string Version, string Sha256);
internal static class UpdateHandoff
{
    internal static bool Pending(string staging)
    {
        ProtectedDirectory.Check(staging);
        string marker = Path.Combine(staging, "handoff.v1.json");
        if (!File.Exists(marker)) return false;
        ProtectedDirectory.CheckFile(marker);
        return true;
    }
    internal static void Start(PreparedUpdate update, string staging, bool managedMaintenance) => Start(update, staging, managedMaintenance, UpdateProductProfile.Lab, null);
    internal static void Start(PreparedUpdate update, string staging, bool managedMaintenance, UpdateProductProfile profile, ReplayState? replay)
    {
        ApplyMutex.Run(() =>
        {
            // Recheck before creating any durable handoff files; the helper checks again after SCM stops.
            if (profile == UpdateProductProfile.Active)
                ActiveMaintenanceControl.DrainAsync(CancellationToken.None).GetAwaiter().GetResult();
            else { LabMaintenance.RequireStoppedForMaintenance(managedMaintenance); LabMaintenance.RequireDisconnectedMiniport(); }
            ProtectedDirectory.Check(staging);
            if (Pending(staging) || new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null)
                throw new InvalidDataException("Transaction précédente non résolue");
            string helperRoot = Path.Combine(staging, "Helper");
            string source = Path.Combine(AppContext.BaseDirectory, "ApplyLabHelper");
            string helperDir = HelperSnapshot.Materialize(source, helperRoot, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
            string helper = Path.Combine(helperDir, HelperSnapshot.Executable);
            ProtectedDirectory.CheckFile(helper);
            HelperSnapshot.Probe(helperDir);
            update.StageCore(staging, profile);
            string marker = Path.Combine(staging, "handoff.v1.json");
            using (var output = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                JsonSerializer.Serialize(output, new HandoffRecord(update.Deployment.DeploymentId, update.Deployment.Sequence,
                    update.Deployment.Version, update.Deployment.Package.Sha256)); output.Flush(true);
            }
            ProtectedDirectory.CheckFile(marker);
            if (replay is not null)
                HandoffRecovery.Bind(staging, update.Deployment, WindowsInstallerInventory.Installed(profile), Path.GetFileName(helperDir), replay);
            var start = new ProcessStartInfo(helper) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = helperDir };
            start.ArgumentList.Add("--auto"); start.Environment["KVPN_UPDATE_APPLY"] = profile.Mode;
            using var child = Process.Start(start) ?? throw new IOException("Helper indisponible");
            return Task.FromResult(true);
        });
    }
}
