using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NativeVpn;

namespace Kermaria.Agent;

internal sealed record NativeRasProfile(string PhonebookPath, string PhonebookSha256, string EntryName, Guid EntryId, Guid CampaignId,
    string Authentication = "MachineCertificate", string? UserName = null, string? Domain = null, string? PasswordFile = null, string? ServerCertificateThumbprint = null);
internal sealed record NativeWireGuardProfile(string LibraryPath, string LibrarySha256, string PrivateKeyFile,
    string PeerPublicKey, ushort KeepaliveSeconds = 25);
internal sealed record NativeClientProfile(string Id, string DisplayName, string Protocol, string Organization, string Hub,
    string Endpoint, ushort EndpointPort, string ServerName, string LocalIp, string PeerIp, string[] AllowedPrefixes,
    NativeRasProfile? Ras = null, NativeWireGuardProfile? WireGuard = null);
internal sealed record NativeProfileDocument(string Schema, string Mode, Guid MachineId, NativeClientProfile[] Profiles);
internal sealed record NativeTrustDocument(string Schema, string Mode, Guid MachineId, string SignerSpki);

internal static class NativeClientProfiles
{
    internal static string PathFor(string name) => Path.Combine(L3ActiveProfiles.DirectoryPath, name);
    internal static Guid MachineId()
    {
        using var search = new System.Management.ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var rows = search.Get();
        var ids = rows.Cast<System.Management.ManagementObject>().Select(x => Guid.Parse((string)x["UUID"])).ToArray();
        return ids.Length == 1 && ids[0] != Guid.Empty ? ids[0] : throw new InvalidDataException("Identité machine inconnue");
    }

    internal static byte[] ReadProtected(string path, int maximum = 65536)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Fichier natif non local");
        var file = new FileInfo(path);
        PilotProfilesLab.CheckDirectory(file.Directory!);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier natif absent ou redirigé");
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        PilotProfilesLab.CheckAcl(stream.GetAccessControl());
        L3ServiceLab.RequireDacl(stream.GetAccessControl());
        if (stream.Length is <= 0 || stream.Length > maximum) throw new InvalidDataException("Taille de fichier natif invalide");
        var bytes = new byte[checked((int)stream.Length)]; stream.ReadExactly(bytes); return bytes;
    }

    internal static T ReadJson<T>(string path)
    {
        using var json = JsonDocument.Parse(ReadProtected(path), new JsonDocumentOptions { MaxDepth = 8 });
        NativeGrantVerifier.NoDuplicates(json.RootElement);
        return json.Deserialize<T>(NativeGrantVerifier.Json) ?? throw new InvalidDataException("Document natif absent");
    }

    internal static IReadOnlyList<NativeClientProfile> Load()
    {
        string path = PathFor("native-profiles.json");
        if (!File.Exists(path)) return [];
        var doc = ReadJson<NativeProfileDocument>(path);
        if (doc.Schema != "kermaria-native-profiles-v1" || doc.Mode != "LAB_ONLY" || doc.MachineId != MachineId() ||
            doc.Profiles is not { Length: > 0 and <= 32 } || doc.Profiles.Any(p => p is null) ||
            doc.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != doc.Profiles.Length)
            throw new InvalidDataException("Profils natifs hors laboratoire ou machine");
        foreach (var profile in doc.Profiles) Validate(profile);
        if (File.Exists(PathFor("profiles.json")) && L3ActiveProfiles.Load().Any(p => doc.Profiles.Any(n => n.Id == p.Id)))
            throw new InvalidDataException("Identifiant ambigu entre fournisseurs VPN");
        return doc.Profiles;
    }

    internal static void Validate(NativeClientProfile p)
    {
        if (!L3ActiveProfiles.ValidId(p.Id) || !L3ActiveProfiles.ValidId(p.Organization) || !L3ActiveProfiles.ValidId(p.Hub) ||
            p.DisplayName is not { Length: > 0 and <= 100 } || p.DisplayName.Any(char.IsControl) ||
            p.Protocol is not ("ikev2" or "l2tp_ipsec" or "wireguard") ||
            !System.Net.IPAddress.TryParse(p.Endpoint, out var endpoint) || endpoint.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            endpoint.ToString() != p.Endpoint || endpoint.GetAddressBytes()[0] != 198 || endpoint.GetAddressBytes()[1] is not (18 or 19) ||
            p.EndpointPort == 0 || p.ServerName is not { Length: > 0 and <= 253 } ||
            Uri.CheckHostName(p.ServerName) != UriHostNameType.Dns || p.AllowedPrefixes is not { Length: > 0 and <= 32 })
            throw new InvalidDataException("Profil natif LAB_ONLY invalide (endpoint de banc 198.18/15 requis)");
        if (p.Protocol == "ikev2" && p.EndpointPort != 500 || p.Protocol == "l2tp_ipsec" && p.EndpointPort != 1701)
            throw new InvalidDataException("Port natif RAS incompatible avec le protocole");
        NativeGrantVerifier.ValidatePrefix(p.LocalIp + "/32");
        NativeGrantVerifier.ValidatePrefix(p.PeerIp + "/32");
        foreach (string prefix in p.AllowedPrefixes) NativeGrantVerifier.ValidatePrefix(prefix);
        if (p.LocalIp == p.PeerIp || !p.AllowedPrefixes.Any(prefix => System.Net.IPNetwork.Parse(prefix).Contains(System.Net.IPAddress.Parse(p.PeerIp))) ||
            p.AllowedPrefixes.Any(prefix => System.Net.IPNetwork.Parse(prefix).Contains(System.Net.IPAddress.Parse(p.LocalIp))))
            throw new InvalidDataException("Sélecteurs natifs incohérents");
        if (p.Protocol == "wireguard" ? p.WireGuard is null || p.Ras is not null : p.Ras is null || p.WireGuard is not null)
            throw new InvalidDataException("Configuration du fournisseur ambiguë");
        if (p.Protocol == "ikev2" && p.Ras?.Authentication != "MachineCertificate")
            throw new InvalidDataException("IKEv2 exige une identité machine par certificat");
        if (p.Protocol == "l2tp_ipsec" && p.Ras?.Authentication != "LabMschapV2")
            throw new InvalidDataException("Méthode PPP de laboratoire explicite requise");
    }

    internal static string Hash(NativeClientProfile profile) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(profile, NativeGrantVerifier.Json)));
}

// One lease per exact profile. The service owns the lock and persists high-water marks
// before the backend can mutate an interface. A changed/revoked grant ends this session.
internal sealed class NativeClientLease : INativeAuthorization, IDisposable
{
    private readonly NativeClientProfile profile;
    private readonly string directory;
    private string PathFor(string name) => Path.Combine(directory, name);
    private readonly NativeGrant grant;
    private readonly string documentHash, profileHash, trustHash, profilesDocumentHash;
    private readonly FileStream resourceLock;
    private readonly long started = Stopwatch.GetTimestamp();
    private readonly TimeSpan lifetime;
    private bool disposed;
    internal NativeGrant Grant => grant;

    internal NativeClientLease(NativeClientProfile profile, string sid, string? stateDirectory = null)
    {
        directory = stateDirectory ?? L3ActiveProfiles.DirectoryPath;
        NativeClientProfiles.Validate(profile);
        this.profile = profile; profileHash = NativeClientProfiles.Hash(profile);
        if (File.Exists(PathFor("native-" + profile.Id + ".quarantine")))
            throw new InvalidDataException("Fournisseur natif en quarantaine après un nettoyage non confirmé");
        byte[] profilesBytes = NativeClientProfiles.ReadProtected(PathFor("native-profiles.json"));
        profilesDocumentHash = Convert.ToHexString(SHA256.HashData(profilesBytes));
        using (var profileJson = JsonDocument.Parse(profilesBytes))
        {
            NativeGrantVerifier.NoDuplicates(profileJson.RootElement);
            var document = profileJson.Deserialize<NativeProfileDocument>(NativeGrantVerifier.Json);
            if(document is null || document.Schema!="kermaria-native-profiles-v1" || document.Mode!="LAB_ONLY" || document.MachineId!=NativeClientProfiles.MachineId())
                throw new UnauthorizedAccessException("Magasin natif non lié à cette machine de laboratoire");
            var current = document.Profiles.SingleOrDefault(p => p.Id == profile.Id);
            if (current is null || NativeClientProfiles.Hash(current) != profileHash)
                throw new UnauthorizedAccessException("Profil natif modifié avant l’autorisation");
        }
        var trust = NativeClientProfiles.ReadJson<NativeTrustDocument>(PathFor("native-trust.json"));
        Guid machine = NativeClientProfiles.MachineId();
        if (trust.Schema != "kermaria-native-trust-v1" || trust.Mode != "LAB_ONLY" || trust.MachineId != machine)
            throw new UnauthorizedAccessException("Autorité native non liée à cette machine de laboratoire");
        trustHash = Convert.ToHexString(SHA256.HashData(NativeClientProfiles.ReadProtected(PathFor("native-trust.json"))));
        byte[] envelope = NativeClientProfiles.ReadProtected(GrantPath);
        documentHash = Convert.ToHexString(SHA256.HashData(envelope));
        using var json = JsonDocument.Parse(envelope); NativeGrantVerifier.NoDuplicates(json.RootElement);
        var signed = json.Deserialize<SignedNativeGrant>(NativeGrantVerifier.Json) ?? throw new InvalidDataException("Droit natif absent");
        grant = NativeGrantVerifier.Verify(signed, trust.SignerSpki, machine, sid, profile.Id, profile.Protocol, profileHash, DateTimeOffset.UtcNow);
        if (grant.Organization != profile.Organization || grant.Hub != profile.Hub ||
            !grant.AllowedPrefixes.SequenceEqual(profile.AllowedPrefixes, StringComparer.Ordinal))
            throw new UnauthorizedAccessException("Droits natifs hors organisation ou réseaux du profil");
        lifetime = grant.ExpiresAt - DateTimeOffset.UtcNow;
        string lockPath = PathFor("native-" + profile.Id + ".lock");
        if (File.Exists(lockPath)) _ = NativeClientProfiles.ReadProtected(lockPath, 256);
        resourceLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            PilotProfilesLab.CheckAcl(resourceLock.GetAccessControl()); L3ServiceLab.RequireDacl(resourceLock.GetAccessControl());
            if (resourceLock.Length == 0) { resourceLock.WriteByte(1); resourceLock.Flush(true); }
            RecordHighWatermark(); Check();
        }
        catch { resourceLock.Dispose(); throw; }
    }

    private string GrantPath => PathFor("native-grant-" + profile.Id + ".json");
    private sealed record HighWatermark(Guid MachineId, string ProfileId, long Revision, long Sequence, string DocumentHash);
    private void RecordHighWatermark()
    {
        string path = PathFor("native-state-" + profile.Id + ".json");
        if (File.Exists(path))
        {
            var previous = NativeClientProfiles.ReadJson<HighWatermark>(path);
            if (previous.MachineId != grant.MachineId || previous.ProfileId != profile.Id || previous.Revision > grant.Revision ||
                previous.Sequence > grant.Sequence || previous.Sequence == grant.Sequence && previous.DocumentHash != documentHash)
                throw new UnauthorizedAccessException("Rejeu ou réaffectation du droit natif");
        }
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                JsonSerializer.Serialize(output, new HighWatermark(grant.MachineId, profile.Id, grant.Revision, grant.Sequence, documentHash), NativeGrantVerifier.Json);
                output.Flush(true);
            }
            _ = NativeClientProfiles.ReadProtected(temporary);
            File.Move(temporary, path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    public void Check()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (DateTimeOffset.UtcNow < grant.NotBefore || DateTimeOffset.UtcNow >= grant.ExpiresAt || Stopwatch.GetElapsedTime(started) >= lifetime ||
            Convert.ToHexString(SHA256.HashData(NativeClientProfiles.ReadProtected(GrantPath))) != documentHash ||
            Convert.ToHexString(SHA256.HashData(NativeClientProfiles.ReadProtected(PathFor("native-trust.json")))) != trustHash ||
            Convert.ToHexString(SHA256.HashData(NativeClientProfiles.ReadProtected(PathFor("native-profiles.json")))) != profilesDocumentHash)
            throw new UnauthorizedAccessException("Droit natif expiré, révoqué ou configuration modifiée");
    }

    public void Dispose() { if (!disposed) { disposed = true; resourceLock.Dispose(); } }
}
