using System.Security.Cryptography;

namespace Kermaria.Update;

// Standalone LAB_ONLY entry point; invoked by the separate helper, never by the polling service.
public static class LabApply
{
    public static string Protocol => HelperSnapshot.Protocol;
    public static string Run(string command)
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("KVPN_UPDATE_APPLY") != "LAB_ONLY")
            throw new InvalidDataException("Mode LAB_ONLY requis");
        string staging = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Update", "ApplyLab");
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
            LabMaintenance.WaitForUpdaterStop();
            try { return ApplyMutex.Run(() => RunLockedAsync(true)); }
            finally { LabMaintenance.StartUpdater(); }
        }
        return ApplyMutex.Run(async () => command switch
        {
            "--apply" => await RunLockedAsync(false),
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
        if (record.Phase == "reboot_required" || record.ExitCode is 3010 or 1641) return "reboot_required_manual_review";
        if (record.Phase == "installer_failed" || record.ExitCode != 0) return "installer_failed_manual_review";
        if (record.Phase == "healthy") return "health_requires_independent_review";
        if (!WindowsInstallerInventory.TryMsiVersion(record.Version, out var expected) || WindowsInstallerInventory.Installed().Version != expected)
            return "installed_version_unconfirmed";
        journal.Write(record with { Phase = "version_observed" });
        return "version_observed_health_unverified";
    }
    private static async Task<string> RunLockedAsync(bool onlineCatalog)
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Update");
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
        using var package = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous);
        var evidence = new Evidence(root, staging, packagePath, package, envelope, deployment, config, origin, metadataKey, packageKey, onlineCatalog);
        var request = new ApplyRecord(deployment.DeploymentId, deployment.Version, deployment.Package.Sha256, "prepared", null);
        var journal = new ApplyJournal(staging, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);
        var pipeline = onlineCatalog ? PipelineConfiguration.Load(root) : null;
        if (pipeline?.ManagedMaintenance == true)
        {
            // Validate the signed order, MSI and current catalog before changing SCM configuration.
            await evidence.PreflightManagedAsync(request, CancellationToken.None);
            LabMaintenance.RequireDisconnectedMiniport();
        }
        using var maintenance = pipeline?.ManagedMaintenance == true
            ? AgentMaintenanceLease.Begin(staging, deployment.DeploymentId, LabMaintenance.ReadAgentStartType,
                LabMaintenance.ChangeAgentStartType, ProtectedDirectory.Check, ProtectedDirectory.CheckFile)
            : null;
        if (journal.Read() is not null) throw new InvalidDataException("Transaction existante ou résultat non acquitté");
        RollbackVerification.Capture(staging, request);
        var result = await ApplyTransaction.ExecuteAsync(request, packagePath, journal, evidence, new WindowsMsiInstaller(), CancellationToken.None);
        return result.Phase;
    }
    private sealed class Evidence(string root, string staging, string path, FileStream file, byte[] envelope, Deployment deployment,
        UpdateServiceConfiguration config, Uri origin, ECDsa metadataKey, ECDsa packageKey, bool onlineCatalog) : IApplyEvidence
    {
        public Task RevalidateAsync(ApplyRecord record, CancellationToken token) => ValidateAsync(record, token, false);
        internal Task PreflightManagedAsync(ApplyRecord record, CancellationToken token) => ValidateAsync(record, token, true);
        private async Task ValidateAsync(ApplyRecord record, CancellationToken token, bool allowManual)
        {
            ProtectedDirectory.Check(root); ProtectedDirectory.Check(staging); ProtectedDirectory.CheckFile(path);
            var current = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
            if (current != deployment) throw new InvalidDataException("Ordre modifié");
            LabMaintenance.RequireStoppedForMaintenance(allowManual); LabMaintenance.RequireDisconnectedMiniport();
            var installed = WindowsInstallerInventory.Installed(); var candidate = WindowsInstallerInventory.Package(path);
            // LAB contract: signed version denotes MSI ProductVersion, not the human RC label.
            WindowsInstallerInventory.RequireUpgrade(deployment.Version, installed, candidate);
            file.Position = 0;
            await PackageDigest.VerifyAsync(file, deployment.Package, packageKey, token);
            Authenticode.Verify(path, file, config.CodeSignerCertificateSha256);
            // Recheck after costly signature and hash checks, immediately before process creation.
            LabMaintenance.RequireStoppedForMaintenance(allowManual); LabMaintenance.RequireDisconnectedMiniport();
            _ = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
            if (onlineCatalog)
            {
                var pipeline = PipelineConfiguration.Load(root);
                using var key = UpdateServiceConfiguration.ImportKey(pipeline.CatalogPublicKey);
                using var cert = UpdateWorker.OpenCertificate(config.ClientCertificateSha256);
                using var http = UpdateTransport.Create(cert);
                var bytes = await UpdateTransport.GetLimitedAsync(http, new Uri(origin, "/machine/v1/updates/catalog"), UpdateCatalog.MaxBytes, token);
                var catalog = UpdateCatalog.Verify(bytes, key, pipeline.Organization, DateTimeOffset.UtcNow);
                new CatalogJournal(root, pipeline.Binding(), ProtectedDirectory.Check, ProtectedDirectory.CheckFile).Reserve(catalog.Revision, bytes);
                UpdateCatalog.RequirePackage(catalog, deployment, DateTimeOffset.UtcNow);
                LabMaintenance.RequireStoppedForMaintenance(allowManual); LabMaintenance.RequireDisconnectedMiniport();
                _ = UpdateMetadata.Verify(envelope, metadataKey, config.ClientId, deployment.Sequence - 1, DateTimeOffset.UtcNow, origin);
            }
        }
        public Task<bool> HealthyAsync(ApplyRecord record, CancellationToken token)
        {
            // Version alone does not establish service health or preserved identity.
            return Task.FromResult(false);
        }
    }
}
