using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.ServerProduction;

internal sealed record CommercialHaConfiguration(string Schema, HaRoleTopology Topology,
    string ListenAddress, int ListenPort, string PeerAddress, int PeerPort, string PeerServerName,
    string ServerCertificateSha256, string ClientCertificateSha256, string PeerServerSha256,
    string PeerClientSha256, int MaxConcurrentClients, int TimeoutMs, int? ReplicationIntervalMs = null,
    bool ForwardPeerMutations = false, bool ReplicateLocalHubAccounts = false,
    CommercialIngressVip? IngressVip = null, HaCoordinationSettings? Coordination = null,
    CommercialHaZabbixObservation? Zabbix = null, CommercialHaExternalExclusionSettings? ExternalExclusion = null)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    [JsonIgnore] internal IPEndPoint Listen => new(Address(ListenAddress), ListenPort);
    [JsonIgnore] internal IPEndPoint Peer => new(Address(PeerAddress), PeerPort);
    [JsonIgnore] internal TimeSpan Timeout => TimeSpan.FromMilliseconds(TimeoutMs);

    internal static CommercialHaConfiguration Load(string root)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFullPath(root),root,StringComparison.OrdinalIgnoreCase) ||
            new DriveInfo(Path.GetPathRoot(root)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("An explicit Windows data directory is required.");
        static void RequireMachineOwner(FileSystemSecurity acl)
        {
            if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
                (!owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && !owner.IsWellKnown(WellKnownSidType.LocalSystemSid)) ||
                !acl.AreAccessRulesProtected)
                throw new InvalidDataException("A protected machine-owned HA location is required.");
        }
        StorageSecurity.Verify(root, false);
        RequireMachineOwner(new DirectoryInfo(root).GetAccessControl());
        if (!ConfigurationStore.IsHaManaged(root))
            throw new InvalidOperationException("HA is not configured for this data directory.");

        string path = Path.Combine(Path.GetFullPath(root), "configuration-ha.json");
        // A missing file, including when the authority journal remains, is an error.
        StorageSecurity.Verify(path, true);
        RequireMachineOwner(new FileInfo(path).GetAccessControl());
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        StorageSecurity.Verify(root, false);
        RequireMachineOwner(new DirectoryInfo(root).GetAccessControl());
        StorageSecurity.Verify(path, true);
        RequireMachineOwner(new FileInfo(path).GetAccessControl());
        if (input.Length is < 2 or > 65536) throw new InvalidDataException("Invalid HA configuration size.");
        byte[] bytes = new byte[checked((int)input.Length)];
        input.ReadExactly(bytes);
        if (input.ReadByte() != -1) throw new InvalidDataException("Invalid HA configuration size.");
        var settings = Parse(bytes);
        string authorityDirectory = ConfigurationStore.AuthorityDirectory(root);
        if (settings.IngressVip is null && (HaRoleAuthority.JournalExists(authorityDirectory, HaExclusiveRole.IngressVip) ||
            HaIngressVip.BindingExists(authorityDirectory)))
            throw new InvalidDataException("Ingress VIP configuration is required while its authority journal exists.");
        return settings;
    }

    internal static CommercialHaConfiguration Parse(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length is < 2 or > 65536) throw new InvalidDataException("Invalid HA configuration size.");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        if (document.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Invalid HA configuration.");
        ConfigurationStore.Unique(document.RootElement);
        if (document.RootElement.TryGetProperty("replicationIntervalMs", out var interval) &&
            interval.ValueKind is not (JsonValueKind.Number or JsonValueKind.Null))
            throw new InvalidDataException("Invalid replication interval.");
        var result = document.Deserialize<CommercialHaConfiguration>(Json) ?? throw new InvalidDataException("Invalid HA configuration.");
        result.Validate();
        return result;
    }

    internal void Validate()
    {
        var t = Topology;
        if (Schema != "kermaria-configuration-ha-v1" || t is null || !Identifier(t.ClusterId) || t.Generation == 0 ||
            !Identifier(t.LocalNode) || !Identifier(t.PeerNode) ||
            string.Equals(t.LocalNode, t.PeerNode, StringComparison.OrdinalIgnoreCase) ||
            (t.ConfigurationOwner != t.LocalNode && t.ConfigurationOwner != t.PeerNode) ||
            (t.IngressOwner != t.LocalNode && t.IngressOwner != t.PeerNode) ||
            ListenPort is < 1 or > 65535 || PeerPort is < 1 or > 65535 ||
            string.IsNullOrWhiteSpace(PeerServerName) || Uri.CheckHostName(PeerServerName) != UriHostNameType.Dns ||
            !Digest(ServerCertificateSha256) || !Digest(ClientCertificateSha256) || !Digest(PeerServerSha256) || !Digest(PeerClientSha256) ||
            MaxConcurrentClients is < 1 or > 256 || TimeoutMs is < 1 or > 30000 ||
            ReplicationIntervalMs is < 250 or > 60000)
            throw new InvalidDataException("Invalid HA configuration.");
        if (new[] { ServerCertificateSha256, ClientCertificateSha256 }.Intersect(
            new[] { PeerServerSha256, PeerClientSha256 }, StringComparer.OrdinalIgnoreCase).Any())
            throw new InvalidDataException("Distinct local and peer certificate identities are required.");
        var listen = Listen;
        var peer = Peer;
        if (listen.Equals(peer)) throw new InvalidDataException("Distinct HA endpoints are required.");
        if (IngressVip is { } vip)
        {
            vip.Validate();
            var address = IPAddress.Parse(vip.ServiceAddress);
            if (address.Equals(listen.Address) || address.Equals(peer.Address) ||
                (listen.Address.IsIPv4MappedToIPv6 && address.Equals(listen.Address.MapToIPv4())) ||
                (peer.Address.IsIPv4MappedToIPv6 && address.Equals(peer.Address.MapToIPv4())))
                throw new InvalidDataException("Ingress VIP must be distinct from HA endpoints.");
        }
        Coordination?.Validate(t);
        if (Zabbix is not null)
        {
            if (Coordination is null) throw new InvalidDataException("Zabbix supervision requires explicit HA coordination.");
            Zabbix.Validate();
        }
        if (ExternalExclusion is { } external)
        {
            external.Validate();
            var externalHost = new Uri(external.ApiUrl).IdnHost.TrimEnd('.');
            string[] rolePins = [ServerCertificateSha256, ClientCertificateSha256, PeerServerSha256, PeerClientSha256];
            if (string.Equals(externalHost, PeerServerName.TrimEnd('.'), StringComparison.OrdinalIgnoreCase) ||
                (IPAddress.TryParse(externalHost, out var externalAddress) &&
                    (externalAddress.MapToIPv6().Equals(listen.Address.MapToIPv6()) ||
                     externalAddress.MapToIPv6().Equals(peer.Address.MapToIPv6()))) ||
                rolePins.Contains(external.ServerCertificateSha256, StringComparer.OrdinalIgnoreCase) ||
                rolePins.Contains(external.ClientCertificateSha256, StringComparer.OrdinalIgnoreCase) ||
                string.Equals(external.ServerCertificateSha256, external.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase) ||
                Zabbix is { } monitoring &&
                    (string.Equals(externalHost, new Uri(monitoring.ApiUrl).IdnHost.TrimEnd('.'), StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(external.ServerCertificateSha256, monitoring.CertificateSha256, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("External exclusion requires an independent endpoint and dedicated identities.");
        }
    }

    private static bool Identifier(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    private static bool Digest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    private static IPAddress Address(string? value)
    {
        if (!IPAddress.TryParse(value, out var ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.IsIPv6Multicast || ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] >= 224)
            throw new InvalidDataException("An explicit unicast HA address is required.");
        return ip;
    }

    internal static X509Certificate2 OpenCertificate(string sha256)
    {
        if (!OperatingSystem.IsWindows() || !Digest(sha256)) throw new InvalidDataException("Invalid certificate reference.");
        byte[] expected = Convert.FromHexString(sha256);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        X509Certificate2? selected = null;
        bool success = false;
        try
        {
            foreach (var cert in certificates)
            {
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(cert.RawData), expected)) continue;
                if (selected is not null) throw new InvalidDataException("Ambiguous certificate.");
                selected = cert;
            }
            if (selected is null || !selected.HasPrivateKey) throw new InvalidDataException("Certificate identity unavailable.");
            success = true;
            return selected;
        }
        finally
        {
            foreach (var cert in certificates)
                if (!success || !ReferenceEquals(cert, selected)) cert.Dispose();
        }
    }
}

internal sealed record CommercialIngressVip(string ServiceAddress, int PrefixLength, Guid InterfaceId)
{
    // The interface is node-local; the peer compares only the shared address and prefix.
    [JsonIgnore] internal string IdentitySha256
    {
        get
        {
            Validate();
            return IngressVipAdmission.VipIdentity(ServiceAddress, PrefixLength);
        }
    }

    internal void Validate()
    {
        if (InterfaceId == Guid.Empty || PrefixLength is < 1 or > 32 ||
            !IPAddress.TryParse(ServiceAddress, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            !string.Equals(ip.ToString(), ServiceAddress, StringComparison.Ordinal))
            throw new InvalidDataException("An explicit canonical IPv4 VIP, prefix and interface are required.");
        var bytes = ip.GetAddressBytes();
        if (bytes[0] == 0 || bytes[0] == 127 || bytes[0] >= 224 ||
            (bytes[0] == 169 && bytes[1] == 254))
            throw new InvalidDataException("A usable unicast IPv4 VIP is required.");
        uint value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        if (PrefixLength <= 30)
        {
            uint hostMask = uint.MaxValue >> PrefixLength;
            if ((value & hostMask) == 0 || (value & hostMask) == hostMask)
                throw new InvalidDataException("The VIP cannot be a subnet or broadcast address.");
        }
    }
}
