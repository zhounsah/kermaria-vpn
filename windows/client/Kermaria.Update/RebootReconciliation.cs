using System.Security.Cryptography;
using System.Diagnostics;

namespace Kermaria.Update;

// Called only after the result path has authenticated and bound the historical order,
// handoff, replay journal and apply record. Never used to authorize a new installation.
internal static class RebootReconciliation
{
    internal static async Task<string> VerifyAsync(string staging, ApplyRecord record, Deployment order, CancellationToken token)
    {
        if (record.Phase == "launching" || record.ExitCode is not (3010 or 1641)) return "handoff_pending_reconciliation";
        if (!File.Exists(Path.Combine(staging, RebootEvidence.FileName))) return "reboot_witness_unavailable";
        var witness = RebootEvidence.Read(staging, record, UpdateProductProfile.Active.Mode);
        var boot = RebootEvidence.CurrentBootId();
        string phase = RebootEvidence.Classify(record, witness.BootId, boot);
        // A previous verified result is rechecked after every service restart.
        if (record.Phase == "healthy") phase = witness.BootId == boot ? "reboot_required_same_boot" : "reboot_observed_verification_required";
        if (phase is not ("reboot_required_same_boot" or "reboot_observed_verification_required")) return phase;
        string root = Path.GetDirectoryName(staging) ?? throw new InvalidDataException("Staging invalide");
        var config = UpdateServiceConfiguration.Load(root);
        string packagePath = Path.Combine(staging, "package.msi");
        ProtectedDirectory.CheckFile(packagePath);
        using (var file = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var key = UpdateServiceConfiguration.ImportKey(config.PackagePublicKey))
        {
            await PackageDigest.VerifyAsync(file, order.Package, key, token);
            Authenticode.Verify(packagePath, file, config.CodeSignerCertificateSha256);
        }
        if (!ProfileMatches(witness)) return "reboot_profile_unverified";
        if (phase == "reboot_required_same_boot")
        {
            if (record.ExitCode == 3010 && RebootControl.TryStartRequested(staging, record, witness, boot)) return "reboot_requested";
            return "reboot_required_same_boot";
        }
        if (UpdateResults.InspectHealth(staging, order, UpdateProductProfile.Active) != InstallationHealth.Verified)
            return "reboot_installation_health_unverified";
        string product = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), UpdateProductProfile.Active.InstallDirectory);
        foreach (string relative in new[] { "Kermaria.L3Active.Client.exe", @"service\Kermaria.Agent.exe", @"updater\Kermaria.Update.Service.exe" })
        {
            string path = Path.Combine(product, relative); ProtectedDirectory.CheckFile(path);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            Authenticode.Verify(path, file, config.CodeSignerCertificateSha256);
            var info = FileVersionInfo.GetVersionInfo(path);
            if (!WindowsInstallerInventory.TryMsiVersion(order.Version, out var version) ||
                !ExecutableVersionMatches(version, info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart))
                return "reboot_code_version_unverified";
        }
        var maintenance = await ActiveMaintenanceControl.SendAsync("MaintenanceStatus", token, true);
        if (maintenance.State != "Idle") return "reboot_maintenance_unverified";
        if (maintenance.Result == "maintenance") _ = await ActiveMaintenanceControl.SendAsync("MaintenanceExit", token);
        if (!ProfileMatches(witness) || UpdateResults.InspectHealth(staging, order, UpdateProductProfile.Active) != InstallationHealth.Verified)
            return "reboot_installation_health_unverified";
        return "reboot_verified";
    }

    // Build-SignedClient sets FileVersion to 1.<MSI ProductVersion>.
    internal static bool ExecutableVersionMatches(Version version, int major, int minor, int build, int revision) =>
        major == 1 && minor == version.Major && build == version.Minor && revision == version.Build;

    private static bool ProfileMatches(RebootWitness witness)
    {
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVpnL3Active");
        string path = Path.Combine(directory, "profiles.json");
        ProtectedDirectory.Check(directory); ProtectedDirectory.CheckFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 65536 || witness.ProfileSha256 is null) return false;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(witness.ProfileSha256));
    }
}
