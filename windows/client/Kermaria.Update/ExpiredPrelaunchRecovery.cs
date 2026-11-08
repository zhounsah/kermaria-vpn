using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
namespace Kermaria.Update;
internal static class ExpiredPrelaunchRecovery
{
    internal static string? ReportQuarantinedFailure(string staging, ReplayState replay, UpdateServiceConfiguration config,
        ECDsa metadata, ECDsa packageKey, UpdateProductProfile profile, HttpClient http, CancellationToken token)
    {
        if (profile != UpdateProductProfile.Active || replay.Sequence <= 0 || !Guid.TryParseExact(replay.DeploymentId, "D", out var id) || id == Guid.Empty) return null;
        string root = Path.Combine(staging, "Quarantine"), archive = Path.Combine(root, id.ToString("D"));
        if (!Directory.Exists(archive)) return null;
        return ApplyMutex.Run(async () => {
            ProtectedDirectory.Check(staging); ProtectedDirectory.Check(root); ProtectedDirectory.Check(archive);
            if (File.Exists(Path.Combine(staging,"handoff.v1.json")) ||
                new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null ||
                new ApplyJournal(archive, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null)
                throw new InvalidDataException("Lancement MSI non exclu");
            string orderPath = Path.Combine(archive,"order.json"), markerPath = Path.Combine(archive,"handoff.v1.json"), packagePath = Path.Combine(archive,"package.msi");
            foreach (string path in new[] {orderPath,markerPath,packagePath}) ProtectedDirectory.CheckFile(path);
            byte[] envelope;
            using (var input = new FileStream(orderPath, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                if (input.Length is <= 0 or > UpdateMetadata.MaxEnvelopeBytes) throw new InvalidDataException("Ordre archivé invalide");
                envelope = new byte[(int)input.Length]; input.ReadExactly(envelope);
            }
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(envelope),Convert.FromHexString(replay.EnvelopeSha256))) throw new InvalidDataException("Ordre archivé modifié");
            var order = UpdateMetadata.VerifyHistorical(envelope,metadata,config.ClientId,replay.Sequence,new Uri(config.Origin));
            if (!Expired(order,DateTimeOffset.UtcNow) || order.DeploymentId != replay.DeploymentId) throw new InvalidDataException("Échec expiré non confirmé");
            using (var input = new FileStream(markerPath,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Relais archivé invalide");
                using var json = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(json.RootElement);
                var handoff = json.Deserialize<HandoffRecord>() ?? throw new InvalidDataException("Relais absent");
                if (handoff.DeploymentId != order.DeploymentId || handoff.Sequence != order.Sequence || handoff.Version != order.Version || !string.Equals(handoff.Sha256,order.Package.Sha256,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Relais archivé non lié");
            }
            var installed = WindowsInstallerInventory.Installed(profile);
            if (installed.Version != new Version(0,2,0) || !WindowsInstallerInventory.OwnsServiceExecutables(installed.ProductCode,profile)) throw new InvalidDataException("Produit initial non confirmé");
            WindowsInstallerInventory.RequireUpgrade(order.Version,installed,WindowsInstallerInventory.Package(packagePath,profile));
            using var package = new FileStream(packagePath,FileMode.Open,FileAccess.Read,FileShare.Read);
            await PackageDigest.VerifyAsync(package,order.Package,packageKey,token); Authenticode.Verify(packagePath,package,config.CodeSignerCertificateSha256);
            foreach (string name in new[] {"msiexec","Kermaria.Update.ApplyLab"}) {
                var processes = Process.GetProcessesByName(name);
                try { if (processes.Length != 0) throw new InvalidDataException("Installation concurrente"); }
                finally { foreach (var process in processes) process.Dispose(); }
            }
            var status = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus",token,true);
            if (status.State != "Idle" || status.Result != "accepted") throw new InvalidDataException("Fin de maintenance non confirmée");
            return await PrelaunchResultReporter.ReportAsync(archive,order,new Uri(config.Origin),http,ProtectedDirectory.CheckFile,token);
        });
    }
    internal static bool Expired(Deployment order, DateTimeOffset now) => now >= order.ExpiresAt;
    internal static string SelectOne(string source, string destination)
    {
        bool a = File.Exists(source), b = File.Exists(destination);
        if (a == b) throw new InvalidDataException("Quarantaine absente ou ambiguë");
        return a ? source : destination;
    }
    internal static void MoveOnce(string source, string destination, Action<string> checkFile)
    {
        string selected = SelectOne(source, destination); checkFile(selected);
        if (selected == source) { File.Move(source, destination, false); checkFile(destination); }
    }
    internal static async Task FinishAsync(Func<Task<ActiveMaintenanceReply>> status, Func<Task<ActiveMaintenanceReply>> exit, Action moveMarker)
    {
        var state = await status().ConfigureAwait(false);
        if (state.State != "Idle" || state.Result is not ("maintenance" or "accepted")) throw new InvalidDataException("Maintenance non drainée");
        if (state.Result == "maintenance")
        {
            var released = await exit().ConfigureAwait(false);
            if (released.State != "Idle" || released.Result != "accepted") throw new InvalidDataException("Fin de maintenance incertaine");
        }
        moveMarker();
    }
    internal static bool TryQuarantine(string staging, ReplayState replay, UpdateServiceConfiguration config, ECDsa metadata, ECDsa packageKey, UpdateProductProfile profile)
    {
        if (profile != UpdateProductProfile.Active || replay.Sequence <= 0 || !Guid.TryParseExact(replay.DeploymentId, "D", out var id) || id == Guid.Empty) return false;
        return ApplyMutex.Run(async () => {
            ProtectedDirectory.Check(staging);
            if (new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null) return false;
            string marker = Path.Combine(staging, "handoff.v1.json");
            if (!File.Exists(marker)) return false;
            ProtectedDirectory.CheckFile(marker);
            HandoffRecord handoff;
            using (var file = new FileStream(marker, FileMode.Open, FileAccess.Read, FileShare.Read))
            { if (file.Length is <= 0 or > 4096) throw new InvalidDataException("Relais invalide"); using var json = JsonDocument.Parse(file); UpdateMetadata.NoDuplicates(json.RootElement); handoff = json.Deserialize<HandoffRecord>() ?? throw new InvalidDataException("Relais absent"); }
            if (handoff.Sequence != replay.Sequence || handoff.DeploymentId != replay.DeploymentId) throw new InvalidDataException("Relais et anti-rejeu différents");
            string quarantineRoot = Path.Combine(staging, "Quarantine");
            if (Directory.Exists(quarantineRoot)) ProtectedDirectory.Check(quarantineRoot);
            string target = Path.Combine(quarantineRoot, id.ToString("D"));
            if (Directory.Exists(target)) ProtectedDirectory.Check(target);
            string orderFile = SelectOne(Path.Combine(staging, "order.json"), Path.Combine(target, "order.json"));
            ProtectedDirectory.CheckFile(orderFile);
            byte[] envelope;
            using (var input = new FileStream(orderFile, FileMode.Open, FileAccess.Read, FileShare.Read)) { if (input.Length is <= 0 or > UpdateMetadata.MaxEnvelopeBytes) throw new InvalidDataException("Ordre invalide"); envelope = new byte[(int)input.Length]; input.ReadExactly(envelope); }
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(envelope), Convert.FromHexString(replay.EnvelopeSha256))) throw new InvalidDataException("Ordre modifié");
            var order = UpdateMetadata.VerifyHistorical(envelope, metadata, config.ClientId, replay.Sequence, new Uri(config.Origin));
            if (!Expired(order, DateTimeOffset.UtcNow)) return false;
            if (order.DeploymentId != handoff.DeploymentId || order.Sequence != handoff.Sequence || order.Version != handoff.Version || !string.Equals(order.Package.Sha256, handoff.Sha256, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Relais non lié à l'ordre");
            string package = SelectOne(Path.Combine(staging, "package.msi"), Path.Combine(target, "package.msi")); ProtectedDirectory.CheckFile(package);
            var installed = WindowsInstallerInventory.Installed(profile);
            if (installed.Version != new Version(0, 2, 0) || !WindowsInstallerInventory.OwnsServiceExecutables(installed.ProductCode, profile)) throw new InvalidDataException("Produit initial non confirmé");
            var candidate = WindowsInstallerInventory.Package(package, profile); WindowsInstallerInventory.RequireUpgrade(order.Version, installed, candidate);
            using (var file = new FileStream(package, FileMode.Open, FileAccess.Read, FileShare.Read)) { await PackageDigest.VerifyAsync(file, order.Package, packageKey, CancellationToken.None); Authenticode.Verify(package, file, config.CodeSignerCertificateSha256); }
            foreach (string name in new[] { "msiexec", "Kermaria.Update.ApplyLab" }) { var processes = Process.GetProcessesByName(name); try { if (processes.Length != 0) return false; } finally { foreach (var process in processes) process.Dispose(); } }
            var state = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus", CancellationToken.None, true);
            if (state.State != "Idle") throw new InvalidDataException("Maintenance non drainée");
            if (new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null) return false;
            if (!Directory.Exists(quarantineRoot)) Directory.CreateDirectory(quarantineRoot); ProtectedDirectory.Check(quarantineRoot);
            if (!Directory.Exists(target)) Directory.CreateDirectory(target); ProtectedDirectory.Check(target);
            foreach (string name in new[] { "order.json", "package.msi" }) MoveOnce(Path.Combine(staging,name), Path.Combine(target,name), ProtectedDirectory.CheckFile);
            foreach (string name in new[] { "handoff-binding.v1.json", "handoff-retry.v1.json", "helper-last-failure.v1.json" })
            { string from = Path.Combine(staging,name), to = Path.Combine(target,name); if (File.Exists(from) || File.Exists(to)) MoveOnce(from,to,ProtectedDirectory.CheckFile); }
            string helper = Path.Combine(staging,"Helper"), savedHelper = Path.Combine(target,"Helper");
            if (!Directory.Exists(savedHelper)) { ProtectedDirectory.Check(helper); Directory.Move(helper,savedHelper); ProtectedDirectory.Check(savedHelper); }
            else { ProtectedDirectory.Check(savedHelper); if (Directory.Exists(helper) && Directory.EnumerateFileSystemEntries(helper).Any()) throw new InvalidDataException("Snapshots en quarantaine ambigus"); }
            if (!Directory.Exists(helper)) Directory.CreateDirectory(helper); ProtectedDirectory.Check(helper);
            await FinishAsync(
                () => ActiveMaintenanceControl.SendAsync("MaintenanceStatus", CancellationToken.None, true),
                () => ActiveMaintenanceControl.SendAsync("MaintenanceExit", CancellationToken.None),
                () => MoveOnce(marker, Path.Combine(target,"handoff.v1.json"), ProtectedDirectory.CheckFile));
            return true;
        });
    }
}
