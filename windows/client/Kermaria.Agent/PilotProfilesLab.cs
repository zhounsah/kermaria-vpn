using System.IO;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

// The only input to this loader is administrator-provisioned machine data.
internal sealed record PilotProfileFile(int Version, PilotProfileEntry[] Profiles, long Revision = 0, string? Organization = null);
internal sealed record PilotProfileEntry(string Id, string DisplayName, string[] AuthorizedSids, Dictionary<string, string> Settings, string? CertificateDerBase64 = null, string? CaDerBase64 = null, bool L3Required = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] ActiveTlsEndpoint[]? TlsEndpoints = null);
internal sealed record PilotProfile(string Id, string DisplayName, HashSet<string> AuthorizedSids, LabServiceSettings Settings, bool L3Required = false);

internal static class PilotProfilesLab
{
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier InstallerSid = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private const FileSystemRights Writes = FileSystemRights.WriteData | FileSystemRights.AppendData |
        FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    private static bool Trusted(SecurityIdentifier? sid) => sid == SystemSid || sid == AdminSid;
    private static bool TrustedAncestor(SecurityIdentifier? sid) => Trusted(sid) || sid == InstallerSid;
    internal static void CheckAcl(FileSystemSecurity acl)
    {
        if (!Trusted(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier))
            throw new InvalidDataException("Propriétaire de profil non fiable");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & Writes) != 0 &&
                !Trusted((SecurityIdentifier)rule.IdentityReference))
                throw new InvalidDataException("ACL de profil non fiable");
    }
    private static void CheckAncestor(FileSystemSecurity acl)
    {
        if (!TrustedAncestor(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)) throw new InvalidDataException("Ancêtre de profil non fiable");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if ((rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 && rule.AccessControlType == AccessControlType.Allow &&
                (rule.FileSystemRights & (FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                    FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0 && !TrustedAncestor((SecurityIdentifier)rule.IdentityReference))
                throw new InvalidDataException("ACL d'ancêtre non fiable");
    }
    internal static void CheckDirectory(DirectoryInfo directory)
    {
        for (DirectoryInfo? item = directory; item is not null; item = item.Parent)
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Chemin de profil redirigé ou absent");
        CheckAcl(directory.GetAccessControl());
        for (var ancestor = directory.Parent; ancestor is not null; ancestor = ancestor.Parent) CheckAncestor(ancestor.GetAccessControl());
    }
    internal static IReadOnlyList<PilotProfile> Load(string path)
        => LoadVersioned(path).Profiles;
    internal static (PilotProfileFile Document, IReadOnlyList<PilotProfile> Profiles) LoadVersioned(string path)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) ||
            path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith(@"\\?\", StringComparison.Ordinal))
            throw new InvalidDataException("Chemin de profil non local");
        path = Path.GetFullPath(path);
        if (new DriveInfo(Path.GetPathRoot(path)!).DriveType is not DriveType.Fixed)
            throw new InvalidDataException("Volume de profil non local");
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier de profil invalide");
        CheckDirectory(file.Directory!);
        CheckAcl(file.GetAccessControl());
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > 65536) throw new InvalidDataException("Taille de profil invalide");
        return Parse(stream);
    }
    internal static (PilotProfileFile Document, IReadOnlyList<PilotProfile> Profiles) Parse(Stream stream)
    {
        using var json = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 8 });
        ValidateUnique(json.RootElement);
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8 };
        var document = json.Deserialize<PilotProfileFile>(options) ?? throw new InvalidDataException("Profil absent");
        if (document.Version is not (1 or 2) || document.Profiles is null || document.Profiles.Length is < 1 or > 8 ||
            (document.Version == 2 && (document.Revision <= 0 || string.IsNullOrWhiteSpace(document.Organization))))
            throw new InvalidDataException("Liste de profils invalide");
        var result = new List<PilotProfile>();
        foreach (var entry in document.Profiles)
        {
            if (entry is null || entry.Id is null || entry.Id.Length is < 1 or > 64 ||
                !entry.Id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.') ||
                string.IsNullOrWhiteSpace(entry.DisplayName) || entry.DisplayName.Length > 80 ||
                entry.AuthorizedSids is null || entry.AuthorizedSids.Length is < 1 or > 32 || entry.Settings is null ||
                result.Any(p => p.Id == entry.Id)) throw new InvalidDataException("Profil invalide");
            var allowed = new HashSet<string>(StringComparer.Ordinal);
            foreach (string raw in entry.AuthorizedSids)
            {
                var sid = new SecurityIdentifier(raw);
                if (sid.IsWellKnown(WellKnownSidType.WorldSid) || sid.IsWellKnown(WellKnownSidType.InteractiveSid) ||
                    sid.IsWellKnown(WellKnownSidType.AuthenticatedUserSid) || !allowed.Add(sid.Value))
                    throw new InvalidDataException("SID de profil invalide");
            }
            string[] keys = ["LOCAL_IP", "REMOTE_IP", "REMOTE_PORT", "LUID", "INSTANCE_ID", "MAC", "ORGANIZATION", "HUB", "PORT", "VLAN", "SERVER_NAME", "ROOT_SHA256", "CLIENT_SHA256"];
            // Deux cles optionnelles : DEPLOYMENT_SCOPE (politique de transport)
            // et DRIVER_IDENTITY (paquet pilote installe). Absentes, le profil
            // reste LAB_ONLY avec son identite historique ; hors LAB, identite explicite.
            string[] optional = ["DEPLOYMENT_SCOPE", "DRIVER_IDENTITY"];
            if (keys.Any(k => !entry.Settings.ContainsKey(k)) ||
                entry.Settings.Keys.Any(k => !keys.Contains(k) && !optional.Contains(k)))
                throw new InvalidDataException("Paramètres de profil invalides");
            var settings = LabServiceSettings.Read(key => key switch {
                "KVPN_LAB_SESSION_ENABLED" or "KVPN_LAB_SESSION_ACTIVE_TRIAL" => "LAB_ONLY",
                _ when key.StartsWith("KVPN_LAB_SESSION_", StringComparison.Ordinal) => entry.Settings.GetValueOrDefault(key[17..]),
                _ => null
            }) ?? throw new InvalidDataException("Profil inactif");
            if (entry.TlsEndpoints is { } endpoints)
            {
                if (endpoints.Length > 8) throw new InvalidDataException("Trop d'endpoints TLS LAB_ONLY");
                var parsed = new List<IPEndPoint>();
                foreach (var endpoint in endpoints)
                {
                    if (endpoint is null || endpoint.AdditionalServerCertificateSha256 is not null ||
                        endpoint.Port == 0 || !IPAddress.TryParse(endpoint.Address, out var address))
                        throw new InvalidDataException("Endpoint TLS LAB_ONLY invalide");
                    var remote = new IPEndPoint(address, endpoint.Port);
                    if (!QuicTransportLab.IsAllowedPair(settings.Local, remote, settings.Scope) || parsed.Contains(remote))
                        throw new InvalidDataException("Endpoint TLS LAB_ONLY hors périmètre ou dupliqué");
                    parsed.Add(remote);
                }
                settings = settings with { TlsEndpoints = parsed.ToArray() };
            }
            if (entry.L3Required && document.Version != 2) throw new InvalidDataException("L3 exige un profil machine versionné");
            if (document.Version == 2 && (settings.Profile.Organization != document.Organization ||
                entry.CertificateDerBase64 is null || entry.CaDerBase64 is null))
                throw new InvalidDataException("Organisation ou certificat de manifeste invalide");
            if (entry.CertificateDerBase64 is not null)
                ValidatePublicCertificate(entry.CertificateDerBase64, settings.ClientSha256);
            if (entry.CaDerBase64 is not null)
            {
                ValidatePublicCertificate(entry.CaDerBase64, settings.RootSha256);
                using var ca = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(entry.CaDerBase64));
                if (!ca.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority))
                    throw new InvalidDataException("CA publique invalide");
            }
            result.Add(new PilotProfile(entry.Id, entry.DisplayName, allowed, settings, entry.L3Required));
        }
        PilotMiniports.ValidateAssignments(result.Select(p => new MiniportAssignment(p.Id, p.Settings.Profile.Luid,
            Convert.ToHexString(p.Settings.Profile.InstanceId), Convert.ToHexString(p.Settings.Profile.Mac))).ToArray());
        return (document, result);
    }
    internal static void ValidatePublicCertificate(string encoded, byte[] expectedSha256)
    {
        if (encoded.Length is < 4 or > 16384 || encoded.Any(char.IsWhiteSpace) || expectedSha256.Length != 32)
            throw new InvalidDataException("Certificat public invalide");
        try
        {
            byte[] der = Convert.FromBase64String(encoded);
            if (der.Length is < 1 or > 12288 || Convert.ToBase64String(der) != encoded ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(der), expectedSha256))
                throw new InvalidDataException("Empreinte de certificat public incorrecte");
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (!certificate.RawData.AsSpan().SequenceEqual(der) || certificate.HasPrivateKey)
                throw new InvalidDataException("Certificat public invalide");
        }
        catch (Exception error) when (error is FormatException or CryptographicException)
        { throw new InvalidDataException("Certificat public invalide", error); }
    }
    internal static void ValidateUnique(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new InvalidDataException("Champ JSON dupliqué");
                ValidateUnique(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var item in value.EnumerateArray()) ValidateUnique(item);
    }
    internal static string Readiness(PilotProfile profile)
    {
        try
        {
            _ = PilotMiniports.Assign(new MiniportAssignment(profile.Id, profile.Settings.Profile.Luid,
                Convert.ToHexString(profile.Settings.Profile.InstanceId), Convert.ToHexString(profile.Settings.Profile.Mac)), PilotMiniports.Discover());
            using var certificates = LabServiceCertificates.Open(profile.Settings);
            var now = DateTime.UtcNow;
            if (now < certificates.Root.NotBefore.ToUniversalTime() || now > certificates.Root.NotAfter.ToUniversalTime() ||
                now < certificates.Client.NotBefore.ToUniversalTime() || now > certificates.Client.NotAfter.ToUniversalTime()) return "expired";
            return "ready";
        }
        catch { return "unavailable"; }
    }

    // PnP state is only a trigger to drain/retry; it is never an admission.
    internal static bool PnpHealthy(PilotProfile profile)
    {
        try
        {
            _ = PilotMiniports.Assign(new MiniportAssignment(profile.Id, profile.Settings.Profile.Luid,
                Convert.ToHexString(profile.Settings.Profile.InstanceId), Convert.ToHexString(profile.Settings.Profile.Mac)), PilotMiniports.Discover());
            return true;
        }
        catch { return false; }
    }

    // The diagnostic CLI and SCM use the same machine-enrollment precondition.
    // A certificate in LocalMachine\My alone cannot make a profile ready.
    internal static string MachineReadiness(PilotProfile profile)
    {
        try { MachineEnrollmentLab.ValidateProfile(profile); return Readiness(profile); }
        catch { return "unavailable"; }
    }
}
