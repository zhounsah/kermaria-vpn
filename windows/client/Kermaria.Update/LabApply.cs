using System.Security.Cryptography;

namespace Kermaria.Update;

// Standalone LAB_ONLY entry point; invoked by the separate helper, never by the polling service.
public static class LabApply
{
    public static string Protocol => HelperSnapshot.Protocol;
    public static void RecordFailure(Exception error)
    {
        try
        {
            string? mode = Environment.GetEnvironmentVariable("KVPN_UPDATE_APPLY");
            if (!OperatingSystem.IsWindows() || mode is not ("LAB_ONLY" or "ACTIVE_CANDIDATE")) return;
            string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", mode == "ACTIVE_CANDIDATE" ? "ActiveUpdate" : "Update", "ApplyLab");
            ProtectedDirectory.Check(staging);
            string path = Path.Combine(staging, "helper-last-failure.v1.json");
            string temporary = Path.Combine(staging, ".helper-error-" + Guid.NewGuid().ToString("N"));
            try
            {
                string type = error.GetType().FullName ?? "Exception";
                if (type.Length > 200) type = type[..200];
                using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                { System.Text.Json.JsonSerializer.Serialize(output, new { utc = DateTimeOffset.UtcNow, type, hresult = $"0x{error.HResult:X8}" }); output.Flush(true); }
                ProtectedDirectory.CheckFile(temporary);
                if (File.Exists(path)) ProtectedDirectory.CheckFile(path);
                File.Move(temporary, path, true); ProtectedDirectory.CheckFile(path);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
        catch { /* Preserve the original error; stderr remains available to the caller. */ }
    }
    public static string Run(string command)
    {
        string? mode = Environment.GetEnvironmentVariable("KVPN_UPDATE_APPLY");
        if (!OperatingSystem.IsWindows() || mode is not ("LAB_ONLY" or "ACTIVE_CANDIDATE")) throw new InvalidDataException("Mode update invalide");
        var profile = UpdateProductProfile.ForMode(mode);
        if (profile == UpdateProductProfile.Active && command != "--auto") throw new InvalidDataException("Commande active refusée");
        string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", profile == UpdateProductProfile.Active ? "ActiveUpdate" : "Update", "ApplyLab");
        string helperRoot = Path.Combine(staging, "Helper");
        string helper = Path.TrimEndingDirectorySeparator(Path.GetFullPath(AppContext.BaseDirectory));
        if (string.Equals(helper, helperRoot, StringComparison.OrdinalIgnoreCase) && command != "--auto")
        {
            ProtectedDirectory.Check(helper);
            foreach (string entry in Directory.EnumerateFiles(helper)) ProtectedDirectory.CheckFile(entry);
        }
        else
        {
            if (!string.Equals(Path.GetDirectoryName(helper), helperRoot, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Helper hors du répertoire protégé de maintenance");
            HelperSnapshot.Verify(helper, Path.GetFileName(helper), ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        }
        if (command == "--auto")
        {
            string sourceUpdater = profile == UpdateProductProfile.Active ? UpdateProductProfile.ActiveForVersion(WindowsInstallerInventory.Installed(profile).Version).UpdaterService : profile.UpdaterService;
            LabMaintenance.WaitForUpdaterStop(sourceUpdater);
            return ActivePostInstall.RunAndRestart(
                () => ApplyMutex.Run(() => RunLockedAsync(true, profile)),
                () => LabMaintenance.StartUpdater(profile == UpdateProductProfile.Active ? UpdateProductProfile.ActiveForVersion(WindowsInstallerInventory.Installed(profile).Version).UpdaterService : profile.UpdaterService));
        }
        return ApplyMutex.Run(async () => command switch
        {
            "--apply" => await RunLockedAsync(false, profile),
            "--reconcile" => Reconcile(staging),
            "--prepare" => await Prepare(staging),
            _ => throw new InvalidDataException("Commande LAB inconnue")
        });
    }
    private static async Task<string> Prepare(string staging)
    {
        var journal = new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        if (journal.Read() is not null) throw new InvalidDataException("Transaction existante");
        await UpdateCoordinator.StageOfflineLabAsync(Path.GetDirectoryName(staging)!, staging);
        return "prepared";
    }
    private static string Reconcile(string staging)
    {
        var journal = new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        var record = journal.Read() ?? throw new InvalidDataException("Transaction absente");
        if (record.Phase == "launching") return "launching_ambiguous_manual_review";
        if (record.Phase == "reboot_required" || record.ExitCode is 3010 or 1641)
        {
            if (!File.Exists(Path.Combine(staging, RebootEvidence.FileName))) return "reboot_witness_unavailable_manual_review";
            var witness = RebootEvidence.Read(staging, record, UpdateProductProfile.Lab.Mode);
            return RebootEvidence.Classify(record, witness.BootId, RebootEvidence.CurrentBootId());
        }
        if (record.Phase == "installer_failed" || record.ExitCode != 0) return "installer_failed_manual_review";
        if (record.Phase == "healthy") return "health_requires_independent_review";
        if (!WindowsInstallerInventory.TryMsiVersion(record.Version, out var expected) || WindowsInstallerInventory.Installed().Version != expected)
            return "installed_version_unconfirmed";
        journal.Write(record with { Phase = "version_observed" });
        return "version_observed_health_unverified";
    }
    private static async Task<string> RunLockedAsync(bool onlineCatalog, UpdateProductProfile profile)
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", profile == UpdateProductProfile.Active ? "ActiveUpdate" : "Update");
        string staging = Path.Combine(root, "ApplyLab");
        ProtectedDirectory.Check(root); ProtectedDirectory.Check(staging);
        var config = UpdateServiceConfiguration.Load(root);
        using var metadataKey = UpdateServiceConfiguration.ImportKey(config.MetadataPublicKey);
        using var packageKey = UpdateServiceConfiguration.ImportKey(config.PackagePublicKey);
        var origin = new Uri(config.Origin);
        using var replay = new ReplayJournal(root, ReplayJournal.Binding(config.ClientId, origin, metadataKey.ExportSubjectPublicKeyInfo()));
        var reserved = replay.Read();
        if (reserved.Sequence <= 0) throw new InvalidDataException("Ordre non réservé par UpdateCoordinator");
        string orderPath = Path.Combine(staging, "order.json"), packagePath = Path.Combine(staging, "package.msi");
        ProtectedDirectory.CheckFile(orderPath); ProtectedDirectory.CheckFile(packagePath);
        using var order = new FileStream(orderPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (order.Length is <= 0 or > UpdateMetadata.MaxEnvelopeBytes) throw new InvalidDataException("Ordre invalide");
        var envelope = new byte[(int)order.Length]; order.ReadExactly(envelope);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(envelope), Convert.FromHexString(reserved.EnvelopeSha256)))
            throw new InvalidDataException("Ordre différent de la réservation");
        var deployment = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, reserved.Sequence - 1, DateTimeOffset.UtcNow, origin);
        if (deployment.Sequence != reserved.Sequence || deployment.DeploymentId != reserved.DeploymentId)
            throw new InvalidDataException("Réservation incohérente");
        // The MSI Authenticode SIP cannot verify FILE_FLAG_OVERLAPPED handles.
        using var package = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.None);
        byte[]? profileDigest = profile == UpdateProductProfile.Active ? ProfileDigest() : null;
        var evidence = new Evidence(root, staging, packagePath, package, envelope, deployment, config, origin, metadataKey, packageKey, onlineCatalog, profile, profileDigest);
        var request = new ApplyRecord(deployment.DeploymentId, deployment.Version, deployment.Package.Sha256, "prepared", null);
        var journal = new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        var pipeline = onlineCatalog ? PipelineConfiguration.Load(root, profile.Mode) : null;
        if (pipeline?.ManagedMaintenance == true && profile == UpdateProductProfile.Lab)
        {
            // Validate the signed order, MSI and current catalog before changing SCM configuration.
            await evidence.PreflightManagedAsync(request, CancellationToken.None);
            LabMaintenance.RequireDisconnectedMiniport();
        }
        using var maintenance = pipeline?.ManagedMaintenance == true && profile == UpdateProductProfile.Lab
            ? AgentMaintenanceLease.Begin(staging, deployment.DeploymentId, LabMaintenance.ReadAgentStartType,
                LabMaintenance.ChangeAgentStartType, ProtectedDirectory.Check, ProtectedDirectory.CheckFile)
            : null;
        if (journal.Read() is not null) throw new InvalidDataException("Transaction existante ou résultat non acquitté");
        if (profile == UpdateProductProfile.Lab) RollbackVerification.Capture(staging, request);
        var installer = new WindowsMsiInstaller(profile == UpdateProductProfile.Active ? staging : null,
            profile == UpdateProductProfile.Active && onlineCatalog ? async token => {
                if (!RebootQualification.Configured(staging)) return false;
                await evidence.RevalidateAsync(request, token);
                return RebootQualification.TryAuthorize(staging, deployment, metadataKey, DateTimeOffset.UtcNow);
            } : null);
        var result = await ApplyTransaction.ExecuteAsync(request, packagePath, journal, evidence, installer, CancellationToken.None,
            launched => {
                if (profile == UpdateProductProfile.Active && (profileDigest is null || !CryptographicOperations.FixedTimeEquals(profileDigest, ProfileDigest())))
                    throw new InvalidDataException("Profil modifié avant le lancement MSI");
                RebootEvidence.Capture(staging, launched, profile.Mode, profileDigest);
            });
        return result.Phase;
    }
    private static byte[] ProfileDigest()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVpnL3Active");
        ProtectedDirectory.Check(dir); string path = Path.Combine(dir, "profiles.json"); ProtectedDirectory.CheckFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 65536) throw new InvalidDataException("Profils absents ou invalides");
        return SHA256.HashData(file);
    }
    private sealed class Evidence(string root, string staging, string path, FileStream file, byte[] envelope, Deployment deployment,
        UpdateServiceConfiguration config, Uri origin, ECDsa metadataKey, ECDsa packageKey, bool onlineCatalog, UpdateProductProfile profile, byte[]? profileDigest) : IApplyEvidence
    {
        public Task RevalidateAsync(ApplyRecord record, CancellationToken token) => ValidateAsync(record, token, false);
        internal Task PreflightManagedAsync(ApplyRecord record, CancellationToken token) => ValidateAsync(record, token, true);
        private async Task ValidateAsync(ApplyRecord record, CancellationToken token, bool allowManual)
        {
            ProtectedDirectory.Check(root); ProtectedDirectory.Check(staging); ProtectedDirectory.CheckFile(path);
            var current = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
            if (current != deployment) throw new InvalidDataException("Ordre modifié");
            await RequireMaintenanceAsync(allowManual, token);
            var installed = WindowsInstallerInventory.Installed(profile); var candidate = WindowsInstallerInventory.Package(path, profile);
            // LAB contract: signed version denotes MSI ProductVersion, not the human RC label.
            WindowsInstallerInventory.RequireUpgrade(deployment.Version, installed, candidate);
            file.Position = 0;
            await PackageDigest.VerifyAsync(file, deployment.Package, packageKey, token);
            Authenticode.Verify(path, file, config.CodeSignerCertificateSha256);
            // Recheck after costly signature and hash checks, immediately before process creation.
            await RequireMaintenanceAsync(allowManual, token);
            _ = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
            if (onlineCatalog)
            {
                var pipeline = PipelineConfiguration.Load(root, profile.Mode);
                using var key = UpdateServiceConfiguration.ImportKey(pipeline.CatalogPublicKey);
                using var cert = UpdateWorker.OpenCertificate(config.ClientCertificateSha256);
                using var http = UpdateTransport.Create(cert);
                var bytes = await UpdateTransport.GetLimitedAsync(http, new Uri(origin, "/machine/v1/updates/catalog"), UpdateCatalog.MaxBytes, token);
                var catalog = UpdateCatalog.Verify(bytes, key, pipeline.Organization, DateTimeOffset.UtcNow);
                new CatalogJournal(root, pipeline.Binding(), ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Reserve(catalog.Revision, bytes);
                UpdateCatalog.RequirePackage(catalog, deployment, DateTimeOffset.UtcNow);
                await RequireMaintenanceAsync(allowManual, token);
                _ = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
            }
        }
        private async Task RequireMaintenanceAsync(bool allowManual, CancellationToken token)
        {
            if (profile == UpdateProductProfile.Lab) { LabMaintenance.RequireStoppedForMaintenance(allowManual); LabMaintenance.RequireDisconnectedMiniport(); return; }
            var state = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus", token);
            if (state.State != "Idle") throw new InvalidDataException("Session active non drainée");
        }
        public async Task<bool> HealthyAsync(ApplyRecord record, CancellationToken token)
        {
            if (profile != UpdateProductProfile.Active) return false;
            return await ActivePostInstall.VerifyAndReleaseAsync(async () =>
            {
            LabMaintenance.StartUpdater(UpdateProductProfile.ActiveForVersion(WindowsInstallerInventory.Installed(profile).Version).AgentService);
            var state = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus", token);
            if (state.State != "Idle" || !UpdateHealth.ObserveActiveAgent()) return false;
            var expected = WindowsInstallerInventory.Package(path, profile);
            var installed = WindowsInstallerInventory.Installed(profile);
            if (!WindowsInstallerInventory.TryMsiVersion(record.Version, out var version) || installed.Version != version || expected.Version != version || !string.Equals(expected.ProductCode, installed.ProductCode, StringComparison.OrdinalIgnoreCase) || !WindowsInstallerInventory.OwnsServiceExecutables(installed.ProductCode, profile)) return false;
            if (profileDigest is null || !CryptographicOperations.FixedTimeEquals(profileDigest, ProfileDigest())) return false;
            string ui = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), profile.InstallDirectory, "Kermaria.L3Active.Client.exe");
            ProtectedDirectory.CheckFile(ui);
            using var executable = new FileStream(ui, FileMode.Open, FileAccess.Read, FileShare.Read);
            Authenticode.Verify(ui, executable, config.CodeSignerCertificateSha256);
            return true;
            }, async () => { _ = await ActiveMaintenanceControl.SendAsync("MaintenanceExit", token); });
        }
    }
}
