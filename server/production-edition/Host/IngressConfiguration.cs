using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.ServerTls;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

// All fields are explicit, including the nullable proxy configuration.
public sealed record IngressBackendConfig(string Id, string Address, int Port, bool SendProxyProtocolV2,
    int? StatusPort = null, string Organization = "", ulong PolicyRevision = 0, string PolicySha256 = "", string? TokenPath = null, IngressRemoteConfig? Remote = null);
public sealed record IngressRemoteConfig(string EndpointAddress, int EndpointPort, string ServerName, string ServerSha256, string ClientCertificateSha256, string ClusterId, string NodeId, ulong Generation);
public sealed record IngressProxyConfig(string[] TrustedSources, int HeaderTimeoutMs);
public sealed record IngressVipAuthorityConfig(string AuthorityDirectory, string ClusterId, ulong Generation,
    string LocalNode, int PrefixLength);
public sealed record IngressConfiguration(string Schema, string ListenAddress, int ListenPort,
    string PreferredBackendId, IngressBackendConfig[] Backends, int MaxConnections, int BufferSize, int Backlog,
    int ConnectTimeoutMs, int? SessionTimeoutMs, int ReadinessMaxAgeMs, int ProbeIntervalMs, int ProbeTimeoutMs,
    IngressProxyConfig? ProxyProtocolV2,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IngressVipAuthorityConfig? VipAuthority = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool DynamicPreference = false)
{
    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
        RespectRequiredConstructorParameters = true
    };

    internal static void Unique(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new InvalidDataException("Duplicate field");
                Unique(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) Unique(item);
    }

    internal static IPAddress Ip(string? value) => IPAddress.TryParse(value, out var ip) ? ip : throw new InvalidDataException("Invalid IP address");
    internal static IPAddress ObservationAddress(string? value)
    {
        var address = Ip(value);
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.IsIPv6Multicast ||
            address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes()[0] >= 224)
            throw new InvalidDataException("An explicit observation address is required");
        return address;
    }
    internal static bool Port(int port) => port is > 0 and <= 65535;
    internal static bool Id(string? value) => value is { Length: > 0 and <= 128 } && !string.IsNullOrWhiteSpace(value) && value.All(c => !char.IsControl(c));
    internal static TimeSpan Duration(int milliseconds) => TimeSpan.FromMilliseconds(milliseconds);
    internal static bool LocalFile(string? path)
    {
        if (!ProductionConfig.Local(path) || path is null || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\') return false;
        foreach (var part in path[3..].Split('\\'))
        {
            if (part.Length == 0 || part.EndsWith(' ') || part.EndsWith('.')) return false;
            var name = part.Split('.')[0];
            if (name.Equals("CON", StringComparison.OrdinalIgnoreCase) || name.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase) || name.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("AUX", StringComparison.OrdinalIgnoreCase) || name.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
                name.Length == 4 && (name.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || name.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
                (name[3] is >= '1' and <= '9' or '¹' or '²' or '³')) return false;
        }
        return true;
    }

    public static IngressConfiguration Parse(byte[] bytes)
    {
        if (bytes.Length is < 2 or > 65536) throw new InvalidDataException("Invalid configuration size");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        if (document.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Invalid configuration");
        Unique(document.RootElement);
        var c = document.Deserialize<IngressConfiguration>(JsonOptions) ?? throw new InvalidDataException("Invalid configuration");
        _ = c.Validate();
        return c;
    }

    public static IngressConfiguration Parse(byte[] bytes, string sha256)
    {
        VerifyDigest(bytes, sha256);
        return Parse(bytes);
    }

    internal static void VerifyDigest(byte[] bytes, string sha256)
    {
        if (!Digest(sha256)) throw new InvalidDataException("Invalid configuration digest");
        var expected = Convert.FromHexString(sha256);
        var actual = SHA256.HashData(bytes);
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new InvalidDataException("Configuration digest mismatch");
    }

    internal IngressOptions Validate()
    {
        if (Schema != "kermaria-tcp-ingress-host-v1" || !Port(ListenPort) || !Id(PreferredBackendId) ||
            Backends is not { Length: >= 1 and <= 32 } ||
            ConnectTimeoutMs is < 1 or > 86400000 || SessionTimeoutMs is < 1 or > 86400000 || ReadinessMaxAgeMs is < 1 or > 86400000)
            throw new InvalidDataException("Invalid ingress configuration");
        var backends = new List<Backend>();
        var localPorts = new HashSet<int>();
        foreach (var b in Backends)
        {
            if (b is null || !Id(b.Id) || !EngineId(b.Organization) || !Port(b.Port) ||
                b.PolicyRevision == 0 || !Digest(b.PolicySha256))
                throw new InvalidDataException("Invalid backend configuration");
            var dataEndpoint = new IPEndPoint(Ip(b.Address), b.Port);
            backends.Add(new Backend(b.Id, dataEndpoint, b.SendProxyProtocolV2));
            if (b.Remote is null)
            {
                if (b.StatusPort is not int status || !Port(status) || !LocalFile(b.TokenPath) || !localPorts.Add(status)) throw new InvalidDataException("Invalid local source");
            }
            else
            {
                var r = b.Remote;
                var probeAddress = ObservationAddress(r.EndpointAddress);
                if (b.StatusPort is not null || b.TokenPath is not null || !Port(r.EndpointPort) ||
                    probeAddress.Equals(dataEndpoint.Address) && r.EndpointPort == dataEndpoint.Port ||
                    Uri.CheckHostName(r.ServerName) != UriHostNameType.Dns || !Digest(r.ServerSha256) || !Digest(r.ClientCertificateSha256) ||
                    !EngineId(r.ClusterId) || !EngineId(r.NodeId) || r.Generation == 0) throw new InvalidDataException("Invalid remote source");
            }
        }
        if (!backends.Any(b => b.Id == PreferredBackendId)) throw new InvalidDataException("Preferred backend absent");
        ProxyProtocolIngress? proxy = null;
        if (ProxyProtocolV2 is { } p)
        {
            if (p.TrustedSources is null || p.HeaderTimeoutMs is < 1 or > 30000) throw new InvalidDataException("Invalid proxy configuration");
            proxy = new ProxyProtocolIngress(p.TrustedSources.Select(Ip).ToArray(), Duration(p.HeaderTimeoutMs));
        }
        var options = new IngressOptions(new IPEndPoint(Ip(ListenAddress), ListenPort), backends, MaxConnections,
            Duration(ConnectTimeoutMs), SessionTimeoutMs is { } session ? Duration(session) : Timeout.InfiniteTimeSpan,
            Duration(ReadinessMaxAgeMs), BufferSize, Backlog, proxy);
        if (VipAuthority is not null) _ = VipScope();
        if (ProbeIntervalMs is < 1 or > 60000 || ProbeTimeoutMs is < 1 or > 30000 || ReadinessMaxAgeMs <= 1000 || ProbeIntervalMs >= ReadinessMaxAgeMs)
            throw new InvalidDataException("Invalid probe deadlines");
        _ = new Ingress(options, () => new SelectionSnapshot(PreferredBackendId, []));
        return options;
    }

    internal static bool EngineId(string? value) => value is { Length: > 0 and <= 64 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    internal static bool Digest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);

    internal IngressVipAdmissionScope? VipScope()
    {
        if (VipAuthority is not { } vip) return null;
        var address = Ip(ListenAddress);
        if (!LocalFile(vip.AuthorityDirectory) ||
            !string.Equals(Path.GetFileName(vip.AuthorityDirectory), "configuration-ha-authority", StringComparison.OrdinalIgnoreCase) ||
            !EngineId(vip.ClusterId) || !EngineId(vip.LocalNode) || vip.Generation == 0 || vip.PrefixLength is < 1 or > 32 ||
            address.AddressFamily != AddressFamily.InterNetwork || address.ToString() != ListenAddress)
            throw new InvalidDataException("An exact local ingress VIP authority is required.");
        var bytes = address.GetAddressBytes();
        if (bytes[0] is 0 or 127 or >= 224 || bytes[0] == 169 && bytes[1] == 254)
            throw new InvalidDataException("The gated relay requires a usable IPv4 VIP.");
        if (vip.PrefixLength <= 30)
        {
            uint mask = uint.MaxValue >> vip.PrefixLength;
            uint value = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes) & mask;
            if (value == 0 || value == mask) throw new InvalidDataException("The VIP cannot be a subnet or broadcast address.");
        }
        return new(vip.AuthorityDirectory, vip.ClusterId, vip.Generation, vip.LocalNode,
            IngressVipAdmission.VipIdentity(ListenAddress, vip.PrefixLength));
    }

    public AdmissionIngress Create(List<X509Certificate2> identities, Func<bool>? admissionAllowed = null,
        Func<string?>? readPreference = null)
        => CreateCore(identities, admissionAllowed, readPreference, null);

    internal AdmissionIngress CreateWithPreferenceState(List<X509Certificate2> identities, Func<bool>? admissionAllowed,
        Func<IngressPreferenceSelection?>? readPreferenceState)
        => CreateCore(identities, admissionAllowed, null, readPreferenceState);

    private AdmissionIngress CreateCore(List<X509Certificate2> identities, Func<bool>? admissionAllowed,
        Func<string?>? readPreference, Func<IngressPreferenceSelection?>? readPreferenceState)
    {
        if (DynamicPreference != (readPreference is not null || readPreferenceState is not null))
            throw new InvalidOperationException("Dynamic preference requires an explicit reader.");
        if ((VipAuthority is null) != (admissionAllowed is null))
            throw new InvalidOperationException("The relay must use its configured ingress VIP admission gate.");
        var options = Validate() with { AdmissionAllowed = admissionAllowed };
        var local = new List<LocalAdmissionSource>();
        var remote = new List<RemoteAdmissionSource>();
        foreach (var b in Backends)
        {
            if (b.Remote is not { } r) local.Add(new LocalAdmissionSource(b.Id, b.StatusPort!.Value, b.Organization, b.PolicyRevision, b.PolicySha256, () => ReadToken(b.TokenPath!)));
            else
            {
                var identity = CertificateStore.Open(r.ClientCertificateSha256);
                identities.Add(identity);
                var client = new RemoteObservationClient(new IPEndPoint(Ip(r.EndpointAddress), r.EndpointPort), r.ServerName, r.ServerSha256, identity, Duration(ProbeTimeoutMs));
                remote.Add(new RemoteAdmissionSource(b.Id, b.Organization, b.PolicyRevision, b.PolicySha256, new ObservationMember(r.ClusterId, r.NodeId, r.Generation), client));
            }
        }
        return new AdmissionIngress(options, local, remote, PreferredBackendId, Duration(ProbeIntervalMs), Duration(ProbeTimeoutMs), readPreference: readPreference, readPreferenceState: readPreferenceState);
    }

    internal static void VerifyFile(string path)
    {
        if (!OperatingSystem.IsWindows() || !LocalFile(path)) throw new InvalidDataException("Local Windows file required");
        StorageSecurity.Verify(path, true);
        // Protection additionally rejects non-machine owners, fixed-disk violations and untrusted read/write ACLs.
        Protection.Directory(Path.GetDirectoryName(path)!);
        Protection.File(path, true);
    }

    internal static byte[] ReadToken(string path)
    {
        VerifyFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        VerifyFile(path);
        if (file.Length is < 32 or > 256) throw new InvalidDataException("Invalid probe key size");
        var result = new byte[checked((int)file.Length)];
        try
        {
            file.ReadExactly(result);
            if (file.ReadByte() != -1 || !result.All(b => char.IsAsciiLetterOrDigit((char)b)))
                throw new InvalidDataException("Invalid probe key");
            return result;
        }
        catch { CryptographicOperations.ZeroMemory(result); throw; }
    }

    public static IngressConfiguration LoadProtected(string path, string? sha256 = null)
    {
        var bytes = ReadProtected(path);
        var c = sha256 is null ? Parse(bytes) : Parse(bytes, sha256);
        if (c.DynamicPreference && sha256 is null)
            throw new InvalidDataException("Dynamic preference requires a configuration digest.");
        foreach (var backend in c.Backends.Where(b => b.Remote is null)) { var token = ReadToken(backend.TokenPath!); CryptographicOperations.ZeroMemory(token); }
        return c;
    }

    internal static byte[] ReadProtected(string path, FileShare share = FileShare.Read, int maxBytes = 65536)
    {
        VerifyFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, share);
        VerifyFile(path);
        if (file.Length < 2 || file.Length > maxBytes) throw new InvalidDataException("Invalid configuration size");
        var bytes = new byte[checked((int)file.Length)];
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1) throw new InvalidDataException("Invalid configuration size");
        return bytes;
    }
}
