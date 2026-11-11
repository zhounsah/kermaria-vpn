using System.Globalization;
using System.Management;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Kermaria.Agent;

internal static partial class MachineEnrollmentLab
{
    private static void RequireStoppedTunnel()
    {
        using var query = new ManagementObjectSearcher("SELECT State FROM Win32_Service WHERE Name='KermariaVpnTunnel'");
        using var rows = query.Get();
        foreach (ManagementObject row in rows)
            using (row)
                if (!string.Equals(row["State"] as string, "Stopped", StringComparison.Ordinal))
                    throw new InvalidOperationException("Arrêter le service Tunnel avant le réenrôlement.");
    }

    internal static string RequestReenrollment(string profileId, string organization)
    {
        string sid = Sid();
        RequireStoppedTunnel();
        using (var gate = Lock())
        {
            var old = ReadState(profileId);
            if (old.Request.Organization != organization)
                throw new InvalidDataException("Organisation différente.");
            var (document, profiles) = PilotProfilesLab.LoadVersioned(MachineManifestLab.ProfilePath);
            var profile = profiles.Single(item => item.Id == profileId);
            if (document.Organization != organization || profile.L3Required ||
                Convert.ToHexString(profile.Settings.RootSha256) != old.Request.RootSha256 ||
                Convert.ToHexString(profile.Settings.Profile.InstanceId) != old.Request.InstanceHex ||
                Convert.ToHexString(profile.Settings.Profile.Mac) != old.Request.MacHex)
                throw new InvalidDataException("Identité source du réenrôlement différente.");
            var miniport = PilotMiniports.Discover().Single(item =>
                item.InstanceHex.Equals(old.Request.InstanceHex, StringComparison.OrdinalIgnoreCase) &&
                item.MacHex.Equals(old.Request.MacHex, StringComparison.OrdinalIgnoreCase));
            var next = old.Request with { Luid = miniport.Luid };
            ValidateRequest(next);
            VerifyMiniport(next);
            if (old.InstalledCertificateSha256 is null)
            {
                if (old.Request != next) throw new InvalidOperationException("Un autre réenrôlement est en attente.");
            }
            else
            {
                // Retain the old state/key for audit and recovery; never mutate an old certificate's authority.
                var archive = Path.Combine(MachineManifestLab.DirectoryPath, "enrollment-history-" + Guid.NewGuid().ToString("N") + ".json");
                WriteProtected(archive, JsonSerializer.SerializeToUtf8Bytes(old, JsonOptions));
                MachineManifestLab.Audit("reenrollment", sid, organization, "requested", profileId: profileId);
                Save(new(next, Prefix + Guid.NewGuid().ToString("N"), null, null));
            }
        }
        var state = ReadState(profileId);
        string requestPath = Path.Combine(MachineManifestLab.DirectoryPath, "reenrollment-request-" + profileId + ".json");
        WriteProtected(requestPath, JsonSerializer.SerializeToUtf8Bytes(state.Request, JsonOptions));
        return RequestCsr(requestPath);
    }

    internal static void CompleteReenrollment(string profileId, string certificatePath, string organization)
    {
        _ = Sid();
        RequireStoppedTunnel();
        Install(profileId, certificatePath, organization);
        var state = ReadState(profileId);
        VerifyMiniport(state.Request);
        var (document, _) = PilotProfilesLab.LoadVersioned(MachineManifestLab.ProfilePath);
        if (document.Organization != organization) throw new InvalidDataException("Organisation différente.");
        using var certificate = LabServiceCertificates.Find(StoreName.My,
            Convert.FromHexString(state.InstalledCertificateSha256!), true);
        var found = document.Profiles.Single(item => item.Id == profileId);
        if (found.L3Required || found.Settings["INSTANCE_ID"] != state.Request.InstanceHex ||
            found.Settings["MAC"] != state.Request.MacHex || found.Settings["ROOT_SHA256"] != state.Request.RootSha256)
            throw new InvalidDataException("Le manifeste a changé d’identité.");
        var settings = new Dictionary<string, string>(found.Settings)
        {
            ["LUID"] = state.Request.Luid.ToString(CultureInfo.InvariantCulture),
            ["CLIENT_SHA256"] = state.InstalledCertificateSha256!
        };
        var replacement = found with { Settings = settings, CertificateDerBase64 = Convert.ToBase64String(certificate.RawData) };
        var updated = document with { Revision = checked(document.Revision + 1),
            Profiles = document.Profiles.Select(item => item.Id == profileId ? replacement : item).ToArray() };
        string path = Path.Combine(MachineManifestLab.DirectoryPath, "reenrollment-manifest-" + profileId + ".json");
        WriteProtected(path, JsonSerializer.SerializeToUtf8Bytes(updated, JsonOptions));
        MachineManifestLab.Import(path, organization);
        var port = PilotMiniports.Discover().Single(item => item.Luid == state.Request.Luid &&
            item.InstanceHex.Equals(state.Request.InstanceHex, StringComparison.OrdinalIgnoreCase) &&
            item.MacHex.Equals(state.Request.MacHex, StringComparison.OrdinalIgnoreCase));
        ManagedAdapterService.RefreshEthernetBinding(port, organization);
        var installed = PilotProfilesLab.LoadVersioned(MachineManifestLab.ProfilePath).Profiles.Single(item => item.Id == profileId);
        ValidateProfile(installed);
        MachineManifestLab.Audit("reenrollment", Sid(), organization, "completed", updated.Revision, profileId);
    }
}
