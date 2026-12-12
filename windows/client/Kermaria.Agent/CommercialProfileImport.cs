using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal interface ICommercialProfileImportStore
{
    byte[]? ReadProfiles();
    string? ExistingCrl(L3ActiveProfile profile);
    void Publish(byte[] profiles, L3ActiveProfile added, string crlUrl, string expectedState, string actor);
}

internal sealed class CommercialProfileImportException(string code) : IOException(code)
{
    internal string Code { get; } = code;
}

internal sealed class CommercialProfileImport(ICommercialProfileImportStore store, Func<DateTimeOffset>? clock = null)
{
    sealed record Pending(string Actor, CommercialProfileImportReview Review, L3ActiveProfile Profile, string State);
    readonly Dictionary<string, Pending> pending = new(StringComparer.Ordinal);
    readonly object gate = new();
    static readonly JsonSerializerOptions Json = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 6 };
    DateTimeOffset Now => clock?.Invoke() ?? DateTimeOffset.UtcNow;
    internal static string State(byte[]? bytes) => bytes is null ? "absent" : Convert.ToHexString(SHA256.HashData(bytes));
    internal static bool Text(string? value, int limit) => value is { Length: > 0 } && value.Length <= limit && value == value.Trim() && !value.Any(char.IsControl);
    static bool Digest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
    static bool Mac(string? value) => value is { Length: 12 } && value.All(Uri.IsHexDigit) && value != "000000000000" && (Convert.FromHexString(value)[0] & 1) == 0;
    static bool Ip(string? value) => IPAddress.TryParse(value, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork &&
        ip.ToString() == value && !ip.Equals(IPAddress.Any) && !IPAddress.IsLoopback(ip) && ip.GetAddressBytes()[0] < 224;

    internal static L3ActiveProfileDocument ParseDocument(byte[] bytes)
    {
        if (bytes.Length is < 1 or > 65536) throw new InvalidDataException("Taille de profil invalide.");
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 6 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        var document = json.Deserialize<L3ActiveProfileDocument>(Json) ?? throw new InvalidDataException();
        if (document.Mode != "ACTIVE_CANDIDATE" || document.Profiles is null || document.Profiles.Length > 128 ||
            document.Profiles.Any(p => p is null || !L3ActiveProfiles.ValidId(p.Id) || !Text(p.DisplayName, 100)) ||
            document.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != document.Profiles.Length)
            throw new InvalidDataException("Document de profils invalide.");
        return document;
    }

    internal static L3ActiveProfile Validate(byte[] bytes)
    {
        var document = ParseDocument(bytes);
        if (document.Profiles.Length != 1) throw new InvalidDataException("Un seul profil commercial requis.");
        var p = document.Profiles[0];
        L3ActiveSession.ValidatePasswordGrantProfile(p);
        if (!L3ActiveProfiles.ValidId(p.Organization) || !L3ActiveProfiles.ValidId(p.Hub) ||
            !CandidateVpnRevocation.ValidScope(p.DeploymentScope) || p.Authentication is not ("DirectoryPassword" or "CommercialCertificate") ||
            p.Protocol != VpnProtocols.Kermaria || p.LabAuthorization is not null ||
            p.WindowsAuthenticationEndpoint is not null || p.NetworkAccessEndpoint is not null || p.DnsServers is { Length: > 0 } ||
            !Text(p.ServerName, 253) || Uri.CheckHostName(p.ServerName) != UriHostNameType.Dns || !Text(p.AdapterName, 127) ||
            (!Ip(p.TransportLocalIp) && !(p.AutomaticTransportBinding && p.TransportLocalIp == "0.0.0.0")) ||
            !Ip(p.TransportRemoteIp) || p.TransportRemotePort == 0 || p.Port == 0 ||
            (p.RevocationListUrl is not null && !CommercialProfileImportInput.ValidCrlUrl(p.RevocationListUrl)) ||
            p.Vlan is < 1 or > 4094 || p.Revision == 0 || !Mac(p.LocalMac) || !Digest(p.RootSha256) || !Digest(p.TlsServerCertificateSha256) ||
            (p.Authentication == "CommercialCertificate" ? !Digest(p.ClientSha256) : p.ClientSha256 != "" && !Digest(p.ClientSha256)))
            throw new InvalidDataException("Profil commercial TLS/TCP invalide.");
        _ = WssDataTransport.ProfileEndpoint(p);
        ValidateHttpProxy(p, ActiveTlsSelection.ProfileEndpoints(p));
        if (p.EthernetDhcp) L3ActiveSession.ValidateAddressingLayer(p, 2);
        else
        {
            if (!Mac(p.PeerMac) || p.LocalMac.Equals(p.PeerMac, StringComparison.OrdinalIgnoreCase) || !Ip(p.LocalIp) || !Ip(p.PeerIp))
                throw new InvalidDataException("Adressage du profil invalide.");
            WintunIpConfigActive.ValidatePair(IPAddress.Parse(p.LocalIp), IPAddress.Parse(p.PeerIp));
        }
        using var root = ProfileTrustRoot.Load(p);
        using var clientIssuer = ProfileTrustRoot.LoadClientIssuer(p);
        if (root.HasPrivateKey || root.NotBefore.ToUniversalTime() > DateTime.UtcNow || root.NotAfter.ToUniversalTime() <= DateTime.UtcNow ||
            !root.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
            throw new InvalidDataException("Autorité publique invalide ou expirée.");
        return p;
    }

    private static void ValidateHttpProxy(L3ActiveProfile profile, ActiveTlsEndpoint[] endpoints)
    {
        if (profile.HttpProxy is not { } configured) return;
        var proxy = new CommercialProfileHttpProxy(configured.Address, configured.Port);
        if (!proxy.IsValid() || proxy.Address == profile.TransportLocalIp || proxy.Address == profile.LocalIp || proxy.Address == profile.PeerIp ||
            endpoints.Any(endpoint => endpoint.Port == proxy.Port && IPAddress.Parse(endpoint.Address).ToString() == proxy.Address))
            throw new InvalidDataException("Proxy HTTP CONNECT incompatible avec les adresses du profil.");
    }

    internal CommercialProfileImportReview Review(byte[] source, string? crlUrl, string actor,
        bool supportsEndpointPins = false, bool supportsEndpointPinSets = false, bool supportsHttpProxyReview = false,
        CommercialProfileHttpProxy? httpProxy = null, bool supportsWssReview = false, bool supportsPasswordGrantReview = false)
    {
        lock (gate)
        {
            foreach (var expired in pending.Where(pair => pair.Value.Review.ExpiresAt <= Now).Select(pair => pair.Key).ToArray()) pending.Remove(expired);
            if (pending.Count >= 32) throw new CommercialProfileImportException("import_unavailable");
            var profile = Validate(source);
            if (profile.PasswordNetworkGrantSigningSpki is not null && !supportsPasswordGrantReview)
                throw new CommercialProfileImportException("password_grant_review_required");
            string? grantFingerprint = profile.PasswordNetworkGrantSigningSpki is { } spki
                ? Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(spki))) : null;
            if (profile.WssEndpoint is not null && !supportsWssReview)
                throw new CommercialProfileImportException("wss_review_required");
            if ((profile.HttpProxy is not null || httpProxy is not null) && !supportsHttpProxyReview)
                throw new CommercialProfileImportException("http_proxy_review_required");
            var endpoints = ActiveTlsSelection.ProfileEndpoints(profile);
            if (httpProxy is not null)
            {
                var configured = new ActiveHttpProxy(httpProxy.Address, httpProxy.Port);
                if (profile.HttpProxy is not null && profile.HttpProxy != configured)
                    throw new CommercialProfileImportException("http_proxy_conflict");
                profile = profile with { HttpProxy = configured };
                ValidateHttpProxy(profile, endpoints);
            }
            var proxyReview = profile.HttpProxy is { } proxy ? new CommercialProfileHttpProxy(proxy.Address, proxy.Port) : null;
            var serverPin = profile.TlsServerCertificateSha256!;
            CommercialProfileEndpointReview[]? targetReview = null;
            bool hasPinSets = endpoints.Any(endpoint => endpoint.AdditionalServerCertificateSha256 is not null);
            if (hasPinSets && !supportsEndpointPinSets) throw new CommercialProfileImportException("endpoint_pin_set_review_required");
            bool hasEndpointPins = hasPinSets || endpoints.Any(endpoint => endpoint.ServerCertificateSha256 is not null);
            if (hasEndpointPins && !supportsEndpointPins) throw new CommercialProfileImportException("endpoint_review_required");
            if (hasEndpointPins || proxyReview is not null || profile.WssEndpoint is not null)
            {
                targetReview = endpoints.Select(endpoint => new CommercialProfileEndpointReview(
                    IPAddress.Parse(endpoint.Address).ToString(), endpoint.Port, endpoint.ServerCertificateSha256 ?? serverPin,
                    endpoint.AdditionalServerCertificateSha256?.ToArray())).ToArray();
            }
            var current = store.ReadProfiles();
            if (current is not null && ParseDocument(current).Profiles.Any(p => p.Id == profile.Id))
                throw new CommercialProfileImportException("profile_exists");
            crlUrl ??= profile.RevocationListUrl ?? store.ExistingCrl(profile);
            if (!CommercialProfileImportInput.ValidCrlUrl(crlUrl)) throw new CommercialProfileImportException("revocation_required");
            using var root = ProfileTrustRoot.Load(profile);
            using var clientIssuer = ProfileTrustRoot.LoadClientIssuer(profile);
            var clientReview = clientIssuer is not null && profile.ClientCertificateAuthority is { } client
                ? new CommercialProfileClientAuthorityReview(clientIssuer.Subject, client.IssuerSha256, client.RevocationListUrl)
                : null;
            var review = new CommercialProfileImportReview(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), Now.AddMinutes(2),
                profile.Id, profile.DisplayName, profile.ServerName, profile.Organization, profile.Hub, profile.Authentication!, profile.EthernetDhcp,
                root.Subject, profile.RootSha256, serverPin, InstalledPolicy.Hash(profile), crlUrl!, targetReview, clientReview, proxyReview,
                profile.WssEndpoint, grantFingerprint);
            pending.Add(review.Token, new(actor, review, profile, State(current)));
            return review;
        }
    }

    internal void Confirm(string token, string actor, string? approvedGrantFingerprint = null)
    {
        lock (gate)
        {
            if (!pending.TryGetValue(token, out var plan) || plan.Actor != actor || plan.Review.ExpiresAt <= Now)
                throw new CommercialProfileImportException("review_expired");
            pending.Remove(token); // Single use, including failed publication.
            if (!string.Equals(plan.Review.PasswordGrantKeySha256, approvedGrantFingerprint, StringComparison.OrdinalIgnoreCase))
                throw new CommercialProfileImportException("password_grant_key_not_confirmed");
            var current = store.ReadProfiles();
            if (State(current) != plan.State) throw new CommercialProfileImportException("configuration_changed");
            // Recheck public certificate validity at confirmation, without fetching
            // the source file again or accepting changed trust implicitly.
            var single = JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", [plan.Profile]));
            _ = Validate(single);
            var previous = current is null ? [] : ParseDocument(current).Profiles;
            if (previous.Length >= 128 || previous.Any(p => p.Id == plan.Profile.Id)) throw new CommercialProfileImportException("profile_exists");
            var merged = JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", [.. previous, plan.Profile]));
            if (merged.Length > 65536) throw new CommercialProfileImportException("import_unavailable");
            store.Publish(merged, plan.Profile, plan.Review.CrlUrl, plan.State, actor);
        }
    }
}
