using System.Net;
using System.Management;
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
    bool? CreateAdapter = null, string? TunnelType = null, string? ExpectedGuestSmbiosUuid = null);

internal sealed record L3ServiceConfigLab(L3WintunPolicyLab Policy, IPEndPoint Local, IPEndPoint Remote,
    string ServerName, string Organization, string Hub, byte[] RootHash, byte[] ClientHash, Guid? ExpectedGuestSmbiosUuid);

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
        var policy = new L3WintunPolicyLab(doc.Mode, localMac, peerMac, localIp, peerIp, doc.Port, doc.Vlan, doc.Revision,
            doc.DllPath, WintunDevice.OfficialAmd64Sha256, doc.AdapterName, doc.CreateAdapter == true, doc.TunnelType);
        return new(policy, local, remote, doc.ServerName, doc.Organization, doc.Hub, Hex(doc.RootSha256, 32), Hex(doc.ClientSha256, 32), expectedUuid);
    }

    // HypervisorPresent alone also holds on real Hyper-V hosts. Require the Hyper-V guest
    // manufacturer/model as well as the exact provisioned guest SMBIOS identity.
    internal static void ValidateGuest(Guid expected, string? machineName, string? manufacturer, string? model,
        bool? hypervisorPresent, string? smbiosUuid)
    {
        string host = (machineName ?? "").Split('.')[0];
        if (string.IsNullOrWhiteSpace(host) || host.Equals("RDC-07", StringComparison.OrdinalIgnoreCase) ||
            host.Equals("SRV-01", StringComparison.OrdinalIgnoreCase) || host.StartsWith("KERMARIA", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(manufacturer?.Trim(), "Microsoft Corporation", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(model?.Trim(), "Virtual Machine", StringComparison.OrdinalIgnoreCase) || hypervisorPresent != true ||
            expected == Guid.Empty || expected == Guid.Parse("ffffffff-ffff-ffff-ffff-ffffffffffff") ||
            !Guid.TryParse(smbiosUuid, out var actual) || actual != expected)
            throw new InvalidDataException("VM Hyper-V LAB_ONLY et UUID SMBIOS attendus non confirmés");
    }

    internal static void ValidateCurrentGuest(Guid expected)
    {
        using var systems = new ManagementObjectSearcher("SELECT Manufacturer, Model, HypervisorPresent FROM Win32_ComputerSystem");
        using var products = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var systemResults = systems.Get();
        using var productResults = products.Get();
        var system = systemResults.Cast<ManagementBaseObject>().ToArray();
        var product = productResults.Cast<ManagementBaseObject>().ToArray();
        try
        {
            if (system.Length != 1 || product.Length != 1) throw new InvalidDataException("Inventaire VM ambigu");
            ValidateGuest(expected, Environment.MachineName, system[0]["Manufacturer"] as string,
                system[0]["Model"] as string, system[0]["HypervisorPresent"] as bool?, product[0]["UUID"] as string);
        }
        finally { foreach (var item in system) item.Dispose(); foreach (var item in product) item.Dispose(); }
    }

    internal static async Task RunAsync(L3ServiceConfigLab config, CancellationToken stop, Action<bool>? readiness = null)
    {
        using X509Certificate2 root = LabServiceCertificates.Find(StoreName.Root, config.RootHash, false);
        using X509Certificate2 client = LabServiceCertificates.Find(StoreName.My, config.ClientHash, true);
        LabServiceCertificates.ValidateIdentities(root, client, DateTime.UtcNow);
        var binding = new FrameBridgeBinding("l3-lab", config.Organization, config.Hub, "pending", 1);
        var options = new QuicTransportOptionsLab(config.Local, config.Remote, config.ServerName, root, client, binding);
        await L3WintunBridgeLab.RunAsync(config.Policy, options, stop,
            config.Policy.CreateAdapter ? () => ValidateCurrentGuest(config.ExpectedGuestSmbiosUuid ?? throw new InvalidDataException("UUID SMBIOS absent")) : null,
            readiness,
            (eventName, count) => Kermaria.Client.Agent.AuditSink?.Invoke(JsonSerializer.Serialize(new
            {
                timestamp = DateTimeOffset.UtcNow, mode = "LAB_ONLY", event_name = "l3_data", direction = eventName, count
            }))).ConfigureAwait(false);
    }
}
