using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Configuration;
using ProfileApi = CommercialPolicyAuthoringApi;

internal static class HubProfileExportTests
{
    internal static void Run(string output)
    {
        const string organization = "fixture-org", hub = "fixture-hub";
        const string dns = "vpn.example.test", revocation = "http://pki.example.test/root.crl";
        using var issuerKey = RSA.Create(2048);
        var issuerRequest = new CertificateRequest("CN=Profile fixture authority", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var issuer = issuerRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-2), DateTimeOffset.UtcNow.AddDays(1));
        using var serverKey = RSA.Create(2048);
        var serverRequest = new CertificateRequest("CN=Profile fixture listener", serverKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(dns);
        serverRequest.CertificateExtensions.Add(names.Build());
        serverRequest.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([revocation]));
        using var certificate = serverRequest.Create(issuer, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1),
            RandomNumberGenerator.GetBytes(16));

        byte[] issuerDer = issuer.RawData, serverDer = certificate.RawData;
        int[] clientMac = [2, 0, 0, 0, 0, 1];
        const string subject = "local:0123456789abcdef0123456789abcdef";
        var policy = new ProfileApi.Policy(2, false, organization, 4, 1, ulong.MaxValue, 8, 8, [], [], [],
            new([new("gateway", hub, 81, 8, "192.168.2.1", "192.168.2.0", 30, [2, 0, 0, 0, 0, 2], 1400,
                [new("192.168.2.2", clientMac)])], []),
            [new(organization, subject, hub, 22U, 7, clientMac, ["l2"])], EthernetSegments: [new(hub, 7, null)]);
        const BindingFlags methods = BindingFlags.NonPublic | BindingFlags.Static;
        const BindingFlags constructors = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance;
        object PrivateRecord(Type owner, string name, params object?[] values) => Activator.CreateInstance(
            owner.GetNestedType(name, BindingFlags.NonPublic)!, constructors, null, values, null)!;
        var build = typeof(ProfileApi).GetMethod("BuildHubProfile", methods)!;
        var select = typeof(ProfileApi).GetMethod("SelectProfileIdentity", methods)!;
        var grantType = typeof(CommercialSessionsApi).GetNestedType("LocalPolicyGrant", BindingFlags.NonPublic)!;
        object Observation(bool hasAccess)
        {
            var grants = Array.CreateInstance(grantType, hasAccess ? 1 : 0);
            if (hasAccess) grants.SetValue(PrivateRecord(typeof(CommercialSessionsApi), "LocalPolicyGrant", subject, new[] { "l2" }), 0);
            return PrivateRecord(typeof(CommercialSessionsApi), "EngineLocalPolicy", 1, "COMMERCIAL", "engine",
                organization, hub, "4", new string('a', 64), grants);
        }
        var account = new LocalHubAccountView("fixture-account", true, [], ["l2"], [], subject, [new("l2", true, ["account:allow"])]);
        object Select(LocalHubAccountView desired, ProfileApi.Policy policyToCheck, object observation) =>
            select.Invoke(null, [Path.GetDirectoryName(output)!, organization, hub, subject, "l2", policyToCheck,
                new LocalHubAccountsView("1", [], [desired]), HubIdentitySnapshot.Empty, observation])!;
        void Deny(LocalHubAccountView desired, ProfileApi.Policy policyToCheck, object observation)
        {
            try { Select(desired, policyToCheck, observation); }
            catch (TargetInvocationException error) when (error.InnerException?.Message == "profile_access_not_applied") { return; }
            throw new InvalidOperationException("The export accepted rights missing from configuration, policy or observation");
        }
        Deny(account with { Enabled = false }, policy, Observation(true));
        Deny(account, policy, Observation(false));
        Deny(account, policy with { SubjectBindings = [] }, Observation(true));
        object Identity(ushort vlan, string pin = "") => PrivateRecord(typeof(ProfileApi), "HubProfileIdentity",
            "fixture-account", "DirectoryPassword", 22U, vlan, clientMac, pin, null);
        object Request(string mode, string server = dns, string? crl = null) => PrivateRecord(typeof(ProfileApi), "HubProfileRequest",
            mode, "192.0.2.10", server, "Fixture VPN", (ushort)8443, Convert.ToBase64String(issuerDer), crl);
        object Endpoint(byte[]? clientCa) => PrivateRecord(typeof(EngineProvisionApi), "ClientProfileEndpoint", (ushort)443, serverDer, clientCa);
        ProfileApi.ActiveProfile Build(object identity, object request, object endpoint) =>
            (ProfileApi.ActiveProfile)build.Invoke(null, [policy, organization, hub, identity, endpoint, request])!;
        void Refuse(object identity, object request, object endpoint, string code)
        {
            try { Build(identity, request, endpoint); }
            catch (TargetInvocationException error) when (error.InnerException?.Message == code) { return; }
            throw new InvalidOperationException("Hub profile export did not enforce " + code);
        }

        var ethernet = Build(Select(account, policy, Observation(true)), Request("l2"), Endpoint(null));
        if (!ethernet.EthernetDhcp || ethernet.Port != 22 || ethernet.Vlan != 7 ||
            ethernet.PeerIp != "" || ethernet.LocalMac != "020000000001" || ethernet.Revision != 4 ||
            ethernet.TransportRemotePort != 8443 || ethernet.TransportLocalIp != "0.0.0.0" || !ethernet.AutomaticTransportBinding ||
            ethernet.TrustedRootDerBase64 != Convert.ToBase64String(issuerDer) || ethernet.RevocationListUrl != revocation)
            throw new InvalidOperationException("TCP, Ethernet or revocation values did not match the selected policy and certificate");
        var l3 = Build(Identity(8), Request("l3"), Endpoint(null));
        if (l3.EthernetDhcp || l3.LocalIp != "192.168.2.2" || l3.PeerIp != "192.168.2.1" ||
            l3.PeerMac != "020000000002")
            throw new InvalidOperationException("L3 profile did not use the exact signed neighborhood");
        string certPin = new('a', 64);
        if (Build(Identity(7, certPin), Request("l2"), Endpoint(issuerDer)).ClientSha256 != certPin.ToUpperInvariant())
            throw new InvalidOperationException("Dual-proof account export lost its certificate reference");
        Refuse(Identity(7, certPin), Request("l2"), Endpoint(serverDer), "profile_client_ca_not_supported");
        Refuse(Identity(8), Request("l2"), Endpoint(null), "profile_network_not_supported");
        Refuse(Identity(7), Request("l2", "other.example.test"), Endpoint(null), "profile_server_name_mismatch");
        Refuse(Identity(7), Request("l2", crl: "http://other.example.test/crl"), Endpoint(null), "profile_revocation_url_unavailable");
        using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(file, new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { ethernet } });
        Console.WriteLine("PASS hub profile export preserves L2/L3, TLS name, certificate scope and CRL from the supported source");
    }
}
