using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
namespace Kermaria.Update;
internal sealed record HandoffBinding(string DeploymentId, string SourceProductCode, string SourceVersion, string SnapshotId, string EnvelopeSha256, string PackageSha256);
internal static class HandoffRecovery
{
    const string BindingFile = "handoff-binding.v1.json", AttemptFile = "handoff-retry.v1.json";
    internal static void Bind(string staging, Deployment order, (string ProductCode, Version Version) installed, string snapshot, ReplayState replay)
    {
        if (!Guid.TryParseExact(installed.ProductCode,"B",out _) || snapshot.Length != 64 || !snapshot.All(Uri.IsHexDigit) || replay.Sequence != order.Sequence || replay.DeploymentId != order.DeploymentId) throw new InvalidDataException("Liaison de relais invalide");
        var record = new HandoffBinding(order.DeploymentId, installed.ProductCode, installed.Version.ToString(), snapshot, replay.EnvelopeSha256, order.Package.Sha256);
        string path = Path.Combine(staging, BindingFile);
        using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { JsonSerializer.Serialize(stream, record); stream.Flush(true); }
        ProtectedDirectory.CheckFile(path);
    }
    internal static bool Eligible(bool bound, bool attempted, bool applyJournalPresent, bool processPresent) =>
        bound && !attempted && !applyJournalPresent && !processPresent;
    internal static bool TryStart(string staging, ReplayState replay, UpdateServiceConfiguration config, ECDsa metadata, ECDsa packageKey, UpdateProductProfile profile)
    {
        return ApplyMutex.Run(async () => {
            ProtectedDirectory.Check(staging);
            string bindingPath = Path.Combine(staging, BindingFile);
            bool legacy = !File.Exists(bindingPath);
            if (!Eligible(true, File.Exists(Path.Combine(staging, AttemptFile)),
                new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null, false)) return false;
            HandoffBinding binding;
            if (legacy)
            {
                // Only the explicitly identified 0.2.0 active transaction is eligible.
                // A unique hash-named snapshot must be present; ambiguity blocks recovery.
                if (profile != UpdateProductProfile.Active) return false;
                string root = Path.Combine(staging, "Helper"); ProtectedDirectory.Check(root);
                // The legacy handoff has no recorded snapshot. Pin the corrected,
                // locally provisioned helper only after the order and package checks.
                string id = "";
                var initial = WindowsInstallerInventory.Installed(profile);
                if (initial.Version != new Version(0, 2, 0)) return false;
                string marker = Path.Combine(staging, "handoff.v1.json"); ProtectedDirectory.CheckFile(marker);
                using var input = new FileStream(marker, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Relais invalide");
                using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
                var handoff = doc.Deserialize<HandoffRecord>() ?? throw new InvalidDataException("Relais absent");
                binding = new HandoffBinding(handoff.DeploymentId, initial.ProductCode, initial.Version.ToString(), id, replay.EnvelopeSha256, handoff.Sha256);
            }
            else
            {
                ProtectedDirectory.CheckFile(bindingPath);
                using var input = new FileStream(bindingPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Liaison relais invalide");
                using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
                binding = doc.Deserialize<HandoffBinding>(new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true }) ?? throw new InvalidDataException("Liaison absente");
            }
            if ((!legacy && (binding.SnapshotId is not { Length: 64 } || !binding.SnapshotId.All(Uri.IsHexDigit))) || binding.DeploymentId != replay.DeploymentId || binding.EnvelopeSha256 != replay.EnvelopeSha256) throw new InvalidDataException("Liaison relais différente");
            string orderPath = Path.Combine(staging, "order.json"), packagePath = Path.Combine(staging, "package.msi"), markerPath = Path.Combine(staging, "handoff.v1.json");
            ProtectedDirectory.CheckFile(orderPath); ProtectedDirectory.CheckFile(packagePath); ProtectedDirectory.CheckFile(markerPath);
            byte[] envelope = File.ReadAllBytes(orderPath);
            if (envelope.Length is 0 or > UpdateMetadata.MaxEnvelopeBytes || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(envelope), Convert.FromHexString(replay.EnvelopeSha256))) throw new InvalidDataException("Ordre modifié");
            var order = UpdateMetadata.Verify(envelope, metadata, config.ClientId, replay.Sequence - 1, DateTimeOffset.UtcNow, new Uri(config.Origin));
            if (order.DeploymentId != binding.DeploymentId || order.Sequence != replay.Sequence || !string.Equals(order.Package.Sha256, binding.PackageSha256, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Ordre non lié");
            using (var doc = JsonDocument.Parse(File.ReadAllBytes(markerPath))) { UpdateMetadata.NoDuplicates(doc.RootElement); var marker = doc.Deserialize<HandoffRecord>() ?? throw new InvalidDataException("Relais absent"); if (marker.DeploymentId != order.DeploymentId || marker.Sequence != order.Sequence || marker.Version != order.Version || !string.Equals(marker.Sha256, order.Package.Sha256, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Relais non lié"); }
            var installed = WindowsInstallerInventory.Installed(profile);
            var candidate = WindowsInstallerInventory.Package(packagePath, profile);
            if (!string.Equals(installed.ProductCode, binding.SourceProductCode, StringComparison.OrdinalIgnoreCase) || installed.Version.ToString() != binding.SourceVersion || !WindowsInstallerInventory.OwnsServiceExecutables(installed.ProductCode, profile)) throw new InvalidDataException("Produit initial modifié ou composants non possédés");
            WindowsInstallerInventory.RequireUpgrade(order.Version, installed, candidate);
            using (var package = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read)) { await PackageDigest.VerifyAsync(package, order.Package, packageKey, CancellationToken.None); Authenticode.Verify(packagePath, package, config.CodeSignerCertificateSha256); }
            if (profile == UpdateProductProfile.Active) { var status = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus", CancellationToken.None); if (status.State != "Idle") throw new InvalidDataException("Maintenance non drainée"); }
            else { LabMaintenance.RequireStoppedForMaintenance(true); LabMaintenance.RequireDisconnectedMiniport(); }
            foreach (string name in new[] { "msiexec", "Kermaria.Update.ApplyLab" }) { var processes = Process.GetProcessesByName(name); try { if (!Eligible(true, false, false, processes.Length != 0)) return false; } finally { foreach (var process in processes) process.Dispose(); } }
            if (new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Read() is not null) return false;
            string helperDir;
            if (legacy)
            {
                string source = Path.Combine(AppContext.BaseDirectory, "ApplyLabHelper"); ProtectedDirectory.Check(source);
                foreach (string name in new[] { HelperSnapshot.Executable, "Kermaria.Update.ApplyLab.dll", "Kermaria.Update.dll" })
                {
                    string sourceFile = Path.Combine(source, name); ProtectedDirectory.CheckFile(sourceFile);
                    using var signed = new FileStream(sourceFile, FileMode.Open, FileAccess.Read, FileShare.Read);
                    Authenticode.Verify(sourceFile, signed, config.CodeSignerCertificateSha256);
                }
                helperDir = HelperSnapshot.Materialize(source, Path.Combine(staging, "Helper"), ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
                binding = binding with { SnapshotId = Path.GetFileName(helperDir) };
            }
            else helperDir = Path.Combine(staging, "Helper", binding.SnapshotId);
            HelperSnapshot.Verify(helperDir, binding.SnapshotId, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
            string helper = Path.Combine(helperDir, HelperSnapshot.Executable); ProtectedDirectory.CheckFile(helper);
            foreach (string name in new[] { HelperSnapshot.Executable, "Kermaria.Update.ApplyLab.dll", "Kermaria.Update.dll" })
            {
                string component = Path.Combine(helperDir, name); ProtectedDirectory.CheckFile(component);
                using var signed = new FileStream(component, FileMode.Open, FileAccess.Read, FileShare.Read);
                Authenticode.Verify(component, signed, config.CodeSignerCertificateSha256);
            }
            if (legacy) Bind(staging, order, installed, binding.SnapshotId, replay);
            string attempt = Path.Combine(staging, AttemptFile);
            using (var output = new FileStream(attempt, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { JsonSerializer.Serialize(output, new { binding.DeploymentId, binding.SnapshotId, attemptedAt = DateTimeOffset.UtcNow }); output.Flush(true); }
            ProtectedDirectory.CheckFile(attempt);
            var start = new ProcessStartInfo(helper) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = helperDir };
            start.ArgumentList.Add("--auto"); start.Environment["KVPN_UPDATE_APPLY"] = profile.Mode;
            using var child = Process.Start(start) ?? throw new IOException("Relance helper impossible");
            return true;
        });
    }
}
