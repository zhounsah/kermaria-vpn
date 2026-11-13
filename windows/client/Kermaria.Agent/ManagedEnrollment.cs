using System.Management;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

internal static partial class ManagedAdapterService
{
    private static readonly SemaphoreSlim EnrollmentGate = new(1, 1);

    internal static async Task<string> EnrollAsync(ManagedEnrollmentBundle bundle, Action<string> audit, CancellationToken stop)
    {
        await EnrollmentGate.WaitAsync(stop);
        try
        {
            bundle.Validate(DateTimeOffset.UtcNow);
            if (!string.Equals(bundle.Scope.MachineId, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("Le fichier d’enrôlement désigne un autre poste.");
            if (IsConfigured)
            {
                var current = Load();
                return current.Scope == bundle.Scope && current.Endpoint == bundle.Endpoint &&
                    string.Equals(current.ServerCertificateSha256, bundle.ServerCertificateSha256, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(current.ClientCertificateSha256, bundle.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase)
                    ? "already_configured" : "conflict";
            }
            using var certificate = LabServiceCertificates.Find(StoreName.My, Hash(bundle.ClientCertificateSha256), requirePrivateKey: true);
            if (certificate.NotAfter.ToUniversalTime() < bundle.ExpiresAt.UtcDateTime)
                throw new InvalidDataException("Le certificat expire avant l’enrôlement.");
            using var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
            using var rows = query.Get();
            var uuid = Guid.Parse((string)rows.Cast<ManagementObject>().Single()["UUID"]);
            L3ServiceLab.ValidateCurrentGuest(uuid);
            ProtectNewDirectory(L3ActiveProfiles.DirectoryPath);
            ProtectNewDirectory(DirectoryPath);
            // This probes the real server's mTLS and enrollment authorization. It never
            // executes a central operation before the local registration is durable.
            await ManagedChannelClient.ProbeAsync(new Uri(bundle.Endpoint), certificate,
                Hash(bundle.ServerCertificateSha256), bundle.Scope, stop);
            using (var journal = new ManagedMachineJournal(DirectoryPath, bundle.Scope, CheckDirectory, CheckFile, initialize: true)) { }
            var settings = new Settings("kermaria-managed-adapters-v1", bundle.Scope, bundle.Endpoint,
                bundle.ServerCertificateSha256, bundle.ClientCertificateSha256, uuid);
            string temporary = Path.Combine(DirectoryPath, ".enroll-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                { file.Write(JsonSerializer.SerializeToUtf8Bytes(settings, Json)); file.Flush(true); }
                CheckFile(temporary);
                File.Move(temporary, SettingsPath, overwrite: false);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
            audit("managed_enrollment_authenticated_and_saved");
            return "accepted";
        }
        catch (Exception error) when (ChannelError(error))
        {
            audit("managed_enrollment_refused:" + error.GetType().Name);
            return "conflict";
        }
        finally { EnrollmentGate.Release(); }
    }

    private static void ProtectNewDirectory(string path)
    {
        if (Directory.Exists(path)) { CheckDirectory(path); return; }
        var directory = Directory.CreateDirectory(path);
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Répertoire d’enrôlement redirigé.");
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        directory.SetAccessControl(security);
        CheckDirectory(path);
    }
}
