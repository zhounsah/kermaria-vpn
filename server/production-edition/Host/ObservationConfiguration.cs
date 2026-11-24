using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.TcpIngress;

namespace Kermaria.ServerProduction;

public sealed record ObservationConfiguration(string Schema, string ListenAddress, int ListenPort,
    string ServerCertificateSha256, string[] AllowedClientSha256, int MaxConcurrentClients, int TimeoutMs,
    string ClusterId, string NodeId, ulong Generation, int ReadinessMaxAgeMs, IngressBackendConfig Backend)
{
    public static ObservationConfiguration Parse(byte[] bytes)
    {
        if (bytes.Length is < 2 or > 65536) throw new InvalidDataException("Invalid configuration size");
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        if (document.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Invalid configuration");
        IngressConfiguration.Unique(document.RootElement);
        var c = document.Deserialize<ObservationConfiguration>(IngressConfiguration.JsonOptions) ?? throw new InvalidDataException("Invalid configuration");
        c.Validate();
        return c;
    }

    public static ObservationConfiguration Parse(byte[] bytes, string sha256)
    {
        IngressConfiguration.VerifyDigest(bytes, sha256);
        return Parse(bytes);
    }

    private void Validate()
    {
        var ip = IngressConfiguration.ObservationAddress(ListenAddress);
        if (Schema != "kermaria-ingress-observation-host-v1" || !IngressConfiguration.Port(ListenPort) ||
            !IngressConfiguration.Digest(ServerCertificateSha256) ||
            AllowedClientSha256 is not { Length: > 0 and <= 32 } || AllowedClientSha256.Any(p => !IngressConfiguration.Digest(p)) ||
            AllowedClientSha256.Distinct(StringComparer.OrdinalIgnoreCase).Count() != AllowedClientSha256.Length ||
            MaxConcurrentClients is < 1 or > 256 || TimeoutMs is < 1 or > 30000 || ReadinessMaxAgeMs is < 1001 or > 86400000 ||
            !IngressConfiguration.EngineId(ClusterId) || !IngressConfiguration.EngineId(NodeId) || Generation == 0 ||
            Backend is null || Backend.Remote is not null || !IngressConfiguration.Id(Backend.Id) || !IngressConfiguration.EngineId(Backend.Organization) ||
            !IngressConfiguration.Port(Backend.Port) || Backend.StatusPort is not int status || !IngressConfiguration.Port(status) ||
            !IngressConfiguration.LocalFile(Backend.TokenPath) || Backend.PolicyRevision == 0 || !IngressConfiguration.Digest(Backend.PolicySha256))
            throw new InvalidDataException("Invalid observation configuration");
        var backendIp = IngressConfiguration.ObservationAddress(Backend.Address);
        if (ip.Equals(backendIp) && ListenPort == Backend.Port ||
            ip.Equals(IPAddress.Loopback) && ListenPort == status)
            throw new InvalidDataException("A distinct observation listener is required");
    }

    public static ObservationConfiguration LoadProtected(string path, string? sha256 = null)
    {
        var bytes = IngressConfiguration.ReadProtected(path);
        var c = sha256 is null ? Parse(bytes) : Parse(bytes, sha256);
        var token = IngressConfiguration.ReadToken(c.Backend.TokenPath!);
        CryptographicOperations.ZeroMemory(token);
        return c;
    }

    internal RemoteObservationPublisher Create(List<X509Certificate2> identities)
    {
        Validate();
        var cert = CertificateStore.Open(ServerCertificateSha256);
        identities.Add(cert);
        var b = Backend;
        var source = new LocalAdmissionSource(b.Id, b.StatusPort!.Value, b.Organization, b.PolicyRevision, b.PolicySha256, () => IngressConfiguration.ReadToken(b.TokenPath!));
        var backend = new Backend(b.Id, new IPEndPoint(IngressConfiguration.Ip(b.Address), b.Port), b.SendProxyProtocolV2);
        var member = new ObservationMember(ClusterId, NodeId, Generation);
        var observe = RemoteAdmissionEvidence.CreatePublisher(source, backend, member, IngressConfiguration.Duration(ReadinessMaxAgeMs));
        return new RemoteObservationPublisher(new IPEndPoint(IngressConfiguration.Ip(ListenAddress), ListenPort), cert,
            AllowedClientSha256, MaxConcurrentClients, IngressConfiguration.Duration(TimeoutMs), observe);
    }
}
