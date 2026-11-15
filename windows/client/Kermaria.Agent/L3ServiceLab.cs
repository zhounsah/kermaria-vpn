using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

// Provisioned by a trusted local administrator, never from the service environment.
internal sealed record L3ServiceDocumentLab(string Mode, string LocalMac, string PeerMac, string LocalIp, string PeerIp,
    uint Port, ushort Vlan, ulong Revision, string DllPath, string AdapterName,
    string TransportLocalIp, string TransportRemoteIp, ushort TransportRemotePort, string ServerName,
    string Organization, string Hub, string RootSha256, string ClientSha256,
    bool? CreateAdapter = null, string? TunnelType = null, string? ExpectedGuestSmbiosUuid = null,
    bool? ConfigureAddress = null, string[]? DnsServers = null);

internal sealed record L3ServiceConfigLab(L3WintunPolicyLab Policy, IPEndPoint Local, IPEndPoint Remote,
    string ServerName, string Organization, string Hub, byte[] RootHash, byte[] ClientHash, Guid? ExpectedGuestSmbiosUuid,
    bool ConfigureAddress = false, IPAddress[]? DnsServers = null);

internal static class L3ServiceLab
{
    internal static string DirectoryPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVpnL3Lab");
    internal static string ConfigPath => Path.Combine(DirectoryPath, "client.json");

    internal static L3ServiceConfigLab Load()
    {
        string path = ConfigPath;
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Configuration L3 non locale");
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Configuration L3 absente ou redirigée");
        for (DirectoryInfo? directory = file.Directory; directory is not null; directory = directory.Parent)
            RequireDacl(directory.GetAccessControl());
        PilotProfilesLab.CheckDirectory(file.Directory!);
        var acl = file.GetAccessControl();
        RequireDacl(acl);
        PilotProfilesLab.CheckAcl(acl);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > 65536) throw new InvalidDataException("Taille de configuration L3 invalide");
        return Parse(stream);
    }

    internal static void RequireDacl(FileSystemSecurity acl)
    {
        var descriptor = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
        if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || descriptor.DiscretionaryAcl is null)
            throw new InvalidDataException("DACL absente");
    }

    internal static L3ServiceConfigLab Parse(Stream stream)
    {
        using var json = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 4 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        var doc = json.Deserialize<L3ServiceDocumentLab>(new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 4 })
            ?? throw new InvalidDataException("Configuration L3 absente");
        static byte[] Hex(string? value, int length)
        {
            if (value is null || value.Length != length * 2 || !value.All(Uri.IsHexDigit)) throw new InvalidDataException("Identité hexadécimale invalide");
            return Convert.FromHexString(value);
        }
        static IPAddress Ip(string? value) => IPAddress.TryParse(value, out var ip) ? ip : throw new InvalidDataException("Adresse invalide");
        static bool Name(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 127 && value == value.Trim() && !value.Any(char.IsControl);
        static bool Id(string? value) => value is { Length: > 0 and <= 64 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
        byte[] localMac = Hex(doc.LocalMac, 6), peerMac = Hex(doc.PeerMac, 6);
        var localIp = Ip(doc.LocalIp); var peerIp = Ip(doc.PeerIp);
        _ = new IpOverEthernetAdapter(localMac, peerMac, localIp, peerIp);
        var local = new IPEndPoint(Ip(doc.TransportLocalIp), 0);
        var remote = new IPEndPoint(Ip(doc.TransportRemoteIp), doc.TransportRemotePort);
        if (doc.Mode != "LAB_ONLY" || doc.Port == 0 || doc.Vlan is < 1 or > 4094 || doc.Revision == 0 ||
            !QuicTransportLab.IsLabPair(local, remote) || !Id(doc.Organization) || !Id(doc.Hub) ||
            string.IsNullOrWhiteSpace(doc.ServerName) || doc.ServerName.Length > 253 ||
            !Name(doc.AdapterName) ||
            string.IsNullOrWhiteSpace(doc.DllPath) || !Path.IsPathFullyQualified(doc.DllPath) || doc.DllPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFileName(doc.DllPath), "wintun.dll", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Politique L3 LAB_ONLY invalide");
        Guid? expectedUuid = null;
        if (doc.CreateAdapter == true)
        {
            if (!Name(doc.TunnelType) || !Guid.TryParseExact(doc.ExpectedGuestSmbiosUuid, "D", out var uuid) ||
                uuid == Guid.Empty || uuid == Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff"))
                throw new InvalidDataException("Création LAB_ONLY : type et UUID SMBIOS exact requis");
            expectedUuid = uuid;
        }
        else if (doc.TunnelType is not null || doc.ExpectedGuestSmbiosUuid is not null)
            throw new InvalidDataException("Options de création sans activation explicite");
        // Bail d'adresse optionnel : il appartient à la session et n'est pris que
        // si le provisionnement le demande explicitement. La paire doit rester une
        // /30 privée distincte, et le DNS reste limité à cette interface.
        IPAddress[] dnsServers = [];
        if (doc.ConfigureAddress == true)
        {
            WintunIpConfigActive.ValidatePair(localIp, peerIp);
            dnsServers = (doc.DnsServers ?? []).Select(Ip).ToArray();
            if (dnsServers.Length > 8 || dnsServers.Distinct().Count() != dnsServers.Length)
                throw new InvalidDataException("Serveurs DNS LAB_ONLY invalides ou dupliqués");
        }
        else if (doc.DnsServers is not null)
            throw new InvalidDataException("DNS sans bail d'adresse explicite");
        var policy = new L3WintunPolicyLab(doc.Mode, localMac, peerMac, localIp, peerIp, doc.Port, doc.Vlan, doc.Revision,
            doc.DllPath, WintunDevice.OfficialAmd64Sha256, doc.AdapterName, doc.CreateAdapter == true, doc.TunnelType);
        return new(policy, local, remote, doc.ServerName, doc.Organization, doc.Hub, Hex(doc.RootSha256, 32),
            Hex(doc.ClientSha256, 32), expectedUuid, doc.ConfigureAddress == true, dnsServers);
    }

    // Commercial builds do not ship the historical machine-specific LAB guard.
    // Deny every dependent operation until an owner-provisioned signed guest
    // identity verifier is available; a UUID or hypervisor flag alone is not proof.
    internal static void ValidateGuest(Guid expected, string? machineName, string? manufacturer, string? model,
        bool? hypervisorPresent, string? smbiosUuid) =>
        throw new InvalidDataException("Vérification d'identité LAB signée non configurée");

    internal static void ValidateCurrentGuest(Guid expected) =>
        throw new InvalidDataException("Vérification d'identité LAB signée non configurée");

    internal static async Task RunAsync(L3ServiceConfigLab config, CancellationToken stop, Action<bool>? readiness = null)
    {
        using X509Certificate2 root = LabServiceCertificates.Find(StoreName.Root, config.RootHash, false);
        using X509Certificate2 client = LabServiceCertificates.Find(StoreName.My, config.ClientHash, true);
        LabServiceCertificates.ValidateIdentities(root, client, DateTime.UtcNow);
        var binding = new FrameBridgeBinding("l3-lab", config.Organization, config.Hub, "pending", 1);
        var options = new QuicTransportOptionsLab(config.Local, config.Remote, config.ServerName, root, client, binding);
        // Adresse et DNS de la session : posés après l'ouverture du périphérique,
        // retirés à sa fermeture, et limités à cette seule interface Wintun.
        IPAddress[] dnsServers = config.DnsServers ?? [];
        Func<WintunDevice, CancellationToken, Task<IAsyncDisposable>>? lease = config.ConfigureAddress
            ? async (device, ct) => await WintunIpConfigActive.ConfigureAsync(
                device, config.Policy.LocalIp, config.Policy.PeerIp, ct, dnsServers).ConfigureAwait(false)
            : null;
        await L3WintunBridgeLab.RunAsync(config.Policy, options, stop,
            config.Policy.CreateAdapter ? () => ValidateCurrentGuest(config.ExpectedGuestSmbiosUuid ?? throw new InvalidDataException("UUID SMBIOS absent")) : null,
            readiness,
            (eventName, count) => Kermaria.Client.Agent.AuditSink?.Invoke(JsonSerializer.Serialize(new
            {
                timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", event_name = "l3_data", direction = eventName, count
            })), lease).ConfigureAwait(false);
    }
}
