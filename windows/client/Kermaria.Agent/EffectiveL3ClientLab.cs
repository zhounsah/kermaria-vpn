using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Kermaria.Agent;

// The relay attests the effective, signature-verified Rust revision over mTLS.
// The machine does not possess the Ed25519 verification key and must never treat
// a local policy file or an unverified HTTPS peer as an effective authorization.
internal static class EffectiveL3ClientLab
{
    private const int MaximumBytes = 2 * 1024 * 1024;
    internal static NetworkChangeSet Fetch(PilotProfile profile, Guid localSession, AcceptedSessionLab accepted)
    {
        var settings = profile.Settings;
        if (!profile.L3Required || localSession == Guid.Empty || !QuicTransportLab.IsLabPair(settings.Local, settings.Remote))
            throw new EffectivePolicyUnavailableException();
        MachineEnrollmentLab.ValidateProfile(profile);
        var adapter = PilotMiniports.Assign(new MiniportAssignment(profile.Id, settings.Profile.Luid,
            Convert.ToHexString(settings.Profile.InstanceId), Convert.ToHexString(settings.Profile.Mac)), PilotMiniports.Discover());
        using var certs = LabServiceCertificates.Open(settings);
        using var handler = CreateHandler(settings, certs.Root, certs.Client);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        var address = new UriBuilder(Uri.UriSchemeHttps, settings.ServerName, settings.Remote.Port, "/machine/v1/effective-l3") {
            Query = "hubId=" + Uri.EscapeDataString(settings.Profile.Hub) + "&portId=" + settings.Profile.Port +
                "&generation=" + accepted.Binding.Session.ToLowerInvariant()
        }.Uri;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var response = client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, deadline.Token).GetAwaiter().GetResult();
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength > MaximumBytes)
            throw new EffectivePolicyUnavailableException();
        using var input = response.Content.ReadAsStream();
        using var result = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            int count = input.ReadAsync(buffer, deadline.Token).AsTask().GetAwaiter().GetResult();
            if (count == 0) break;
            if (result.Length + count > MaximumBytes) throw new InvalidDataException("Réponse L3 trop grande");
            result.Write(buffer, 0, count);
        }
        var changes = Parse(result.ToArray(), profile, localSession, accepted, adapter);
        EnsureSupported(changes);
        var current = PilotMiniports.Assign(new MiniportAssignment(profile.Id, settings.Profile.Luid,
            Convert.ToHexString(settings.Profile.InstanceId), Convert.ToHexString(settings.Profile.Mac)), PilotMiniports.Discover());
        if (current != adapter) throw new InvalidDataException("Miniport modifié pendant l'autorisation L3");
        VerifyNextHops(adapter, changes.Routes);
        return changes;
    }
    internal static void EnsureSupported(NetworkChangeSet changes)
    {
        if (changes.Routes.Length == 0 && changes.Dns.Length == 0) throw new InvalidDataException("Politique L3 sans changement réseau");
        // Do not create even a route when the same grant requires NRPT but the
        // native provider cannot yet establish ownership safely.
        if (changes.Dns.Length != 0) throw new NotSupportedException("Backend NRPT natif non qualifié");
    }

    internal static void VerifyNextHops(PilotMiniport adapter, SplitRoute[] routes)
    {
        var interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(x => Guid.TryParse(x.Id, out var id) && id == adapter.InterfaceGuid).ToArray();
        if (interfaces.Length != 1) throw new InvalidDataException("Interface de passerelle absente ou ambiguë");
        var subnets = interfaces[0].GetIPProperties().UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork && x.IPv4Mask is not null)
            .Select(x => (address: x.Address, mask: x.IPv4Mask!)).ToArray();
        foreach (var route in routes)
        {
            if (!IPAddress.TryParse(route.NextHop, out var gateway) || gateway.AddressFamily != AddressFamily.InterNetwork ||
                !subnets.Any(x => CompatibleNextHop(x.address, x.mask, gateway)))
                throw new InvalidDataException("Passerelle hors sous-réseau du miniport");
        }
    }
    internal static bool CompatibleNextHop(IPAddress local, IPAddress mask, IPAddress gateway)
    {
        if (local.AddressFamily != AddressFamily.InterNetwork || mask.AddressFamily != AddressFamily.InterNetwork || gateway.AddressFamily != AddressFamily.InterNetwork) return false;
        static uint Number(IPAddress ip) { var b = ip.GetAddressBytes(); return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3]; }
        static bool Private(uint n) => n >> 24 == 10 || n >> 20 == 0xac1 || n >> 16 == 0xc0a8;
        uint a = Number(local), m = Number(mask), h = Number(gateway), inverse = ~m, network = a & m, broadcast = network | inverse;
        return m != 0 && inverse >= 3 && (inverse & (inverse + 1)) == 0 && Private(network) && Private(broadcast) &&
            Private(a) && Private(h) && (h & m) == network && a != h && a != network && a != broadcast && h != network && h != broadcast;
    }

    internal static SocketsHttpHandler CreateHandler(LabServiceSettings settings, X509Certificate2 root, X509Certificate2 client)
    {
        if (!QuicTransportLab.IsLabPair(settings.Local, settings.Remote) || !client.HasPrivateKey ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(root.RawData), settings.RootSha256) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(client.RawData), settings.ClientSha256))
            throw new AuthenticationException("Identité HTTPS LAB_ONLY invalide");
        var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag, DisableCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(3) };
        chain.CustomTrustStore.Add(root);
        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        var rootDer = root.RawData;
        return new SocketsHttpHandler {
            UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
            ConnectCallback = async (_, token) => {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try {
                    socket.Bind(new IPEndPoint(settings.Local.Address, 0));
                    await socket.ConnectAsync(settings.Remote, token).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                } catch { socket.Dispose(); throw; }
            },
            SslOptions = new SslClientAuthenticationOptions {
                TargetHost = settings.ServerName,
                EnabledSslProtocols = SslProtocols.Tls13, CertificateChainPolicy = chain,
                ClientCertificates = new X509CertificateCollection { client }, AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                    errors == SslPolicyErrors.None && certificate is not null && !certificate.GetRawCertData().AsSpan().SequenceEqual(rootDer)
            }
        };
    }

    internal static NetworkChangeSet Parse(byte[] bytes, PilotProfile profile, Guid localSession, AcceptedSessionLab accepted, PilotMiniport adapter)
    {
        using var response = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32 });
        PilotProfilesLab.ValidateUnique(response.RootElement);
        var r = response.RootElement;
        var s = profile.Settings;
        string cert = Convert.ToHexString(s.ClientSha256).ToLowerInvariant();
        string session = accepted.Binding.Session.ToLowerInvariant();
        if (r.GetProperty("mode").GetString() != "LAB_ONLY" || r.GetProperty("organization").GetString() != s.Profile.Organization ||
            r.GetProperty("hubId").GetString() != s.Profile.Hub || r.GetProperty("portId").GetUInt32() != s.Profile.Port ||
            r.GetProperty("certificateSha256").GetString() != cert || r.GetProperty("generation").GetString() != session ||
            r.GetProperty("revision").GetString() != accepted.PolicyRevision.ToString(System.Globalization.CultureInfo.InvariantCulture) ||
            accepted.ExpiresAtUnixSeconds <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            throw new InvalidDataException("Enveloppe L3 incohérente");
        byte[] document = Convert.FromBase64String(r.GetProperty("policyDocumentBase64").GetString() ?? "");
        byte[] signature = Convert.FromBase64String(r.GetProperty("policySignatureBase64").GetString() ?? "");
        if (document.Length is < 2 or > 1024 * 1024 || signature.Length != 64 ||
            r.GetProperty("policySha256").GetString() != Convert.ToHexString(SHA256.HashData(document)).ToLowerInvariant())
            throw new InvalidDataException("Empreinte de politique L3 incohérente");
        using var policy = JsonDocument.Parse(document, new JsonDocumentOptions { MaxDepth = 32 });
        PilotProfilesLab.ValidateUnique(policy.RootElement);
        var p = policy.RootElement;
        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (p.GetProperty("version").GetInt32() != 2 || !p.GetProperty("lab_only").GetBoolean() ||
            p.GetProperty("organization_id").GetString() != s.Profile.Organization || p.GetProperty("revision").GetUInt64() != accepted.PolicyRevision ||
            p.GetProperty("issued_at").GetUInt64() > now || p.GetProperty("expires_at").GetUInt64() <= now ||
            p.GetProperty("revoked_subjects").EnumerateArray().Any(x => x.GetString() == cert))
            throw new InvalidDataException("Politique L3 expirée ou incohérente");
        var bindings = p.GetProperty("bindings").EnumerateArray().Where(x =>
            x.GetProperty("organization_id").GetString() == s.Profile.Organization && x.GetProperty("hub_id").GetString() == s.Profile.Hub &&
            x.GetProperty("port_id").GetUInt32() == s.Profile.Port && x.GetProperty("vlan_id").GetUInt16() == s.Profile.Vlan &&
            x.GetProperty("source_mac").EnumerateArray().Select(y => y.GetByte()).SequenceEqual(s.Profile.Mac.ToArray()) &&
            Convert.ToHexString(SHA256.HashData(x.GetProperty("certificate_der").EnumerateArray().Select(y => y.GetByte()).ToArray())).ToLowerInvariant() == cert).ToArray();
        if (bindings.Length != 1) throw new InvalidDataException("Binding L3 absent ou ambigu");
        var grants = p.GetProperty("router").GetProperty("client_networks").EnumerateArray().Where(x =>
            x.GetProperty("hub_id").GetString() == s.Profile.Hub && x.GetProperty("port_id").GetUInt32() == s.Profile.Port &&
            x.GetProperty("certificate_sha256").GetString() == cert).ToArray();
        if (grants.Length != 1) throw new InvalidDataException("Droit L3 absent ou ambigu");
        static SplitRoute[] Routes(JsonElement list) => list.EnumerateArray().Select(x => new SplitRoute(x.GetProperty("prefix").GetString()!, x.GetProperty("next_hop").GetString()!)).ToArray();
        static SplitDns[] Dns(JsonElement list) => list.EnumerateArray().Select(x => new SplitDns(x.GetProperty("suffix").GetString()!, x.GetProperty("servers").EnumerateArray().Select(y => y.GetString()!).ToArray())).ToArray();
        var routes = Routes(grants[0].GetProperty("routes")); var dns = Dns(grants[0].GetProperty("dns"));
        if (JsonSerializer.Serialize(routes) != JsonSerializer.Serialize(Routes(r.GetProperty("routes"))) ||
            JsonSerializer.Serialize(dns) != JsonSerializer.Serialize(Dns(r.GetProperty("dns"))))
            throw new InvalidDataException("Droit L3 différent de la politique effective");
        return new NetworkChangeSet(profile.Id, localSession, adapter.PnpId, adapter.InterfaceIndex,
            routes.Select(x => x.Prefix).ToArray(), dns, routes, dns);
    }
}
