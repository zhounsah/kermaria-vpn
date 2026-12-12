using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Configuration;
using ProfileApi = CommercialPolicyAuthoringApi;

internal static class HubProfileExportTests
{
    internal static void Run(string output, string? splitOutput = null, string? directoryOutput = null, string? groupOutput = null, string? wssOutput = null)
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
                new LocalHubAccountsView("1", [], [desired]), HubIdentitySnapshot.Empty, observation, null])!;
        void Deny(LocalHubAccountView desired, ProfileApi.Policy policyToCheck, object observation)
        {
            try { Select(desired, policyToCheck, observation); }
            catch (TargetInvocationException error) when (error.InnerException?.Message == "profile_access_not_applied") { return; }
            throw new InvalidOperationException("The export accepted rights missing from configuration, policy or observation");
        }
        Deny(account with { Enabled = false }, policy, Observation(true));
        Deny(account, policy, Observation(false));
        Deny(account, policy with { SubjectBindings = [] }, Observation(true));
        object Identity(ushort vlan, string pin = "", byte[]? storedClient = null) => PrivateRecord(typeof(ProfileApi), "HubProfileIdentity",
            "fixture-account", "DirectoryPassword", 22U, vlan, clientMac, pin, storedClient?.Select(value => (int)value).ToArray(), null);
        object Request(string mode, string server = dns, string? crl = null, string? clientDer = null, ushort? wssPort = null) => PrivateRecord(typeof(ProfileApi), "HubProfileRequest",
            mode, "192.0.2.10", server, "Fixture VPN", (ushort)8443, Convert.ToBase64String(issuerDer), crl, clientDer, null, false, null, null, wssPort);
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

        if (ethernet.WssEndpoint is not null) throw new InvalidOperationException("WSS enabled by default");
        if (wssOutput is not null)
        {
            var wss = Build(Select(account, policy, Observation(true)), Request("l2", wssPort: 7443), Endpoint(null));
            if (wss.WssEndpoint?.AbsoluteUri != $"wss://{dns}:8443/kermaria/data/v1" ||
                wss.TlsServerCertificateSha256 != ethernet.TlsServerCertificateSha256 || wss.Authentication != ethernet.Authentication)
                throw new InvalidOperationException("WSS export lost its reviewed external port or TLS identity");
            using var wssFile = new FileStream(wssOutput, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            JsonSerializer.Serialize(wssFile, new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { wss } });
        }
        const string ad = "S-1-5-21-1-2-3-1001";
        var adSetup = new ProfileApi.ManagedAttachment("ad", ad, 7, "", ["l2"], JoinedEthernet: true);
        var allocator = typeof(ProfileApi).GetMethod("AssignManagedSourceMacs", methods)!;
        var placement = ((ProfileApi.ManagedAttachment[])allocator.Invoke(null,
            [organization, hub, new ProfileApi.ManagedAttachments("0", [], []), new[] { adSetup }])!).Single();
        var config = ProductConfiguration.Empty with { Organizations = [new(organization, "Fixture")], Hubs = [new(hub, organization)] };
        var network = ProfileApi.CompileManagedPolicy(policy with { SubjectBindings = [] }, hub,
            new("1", [placement], []), new LocalHubAccountsView("0", [], []), HubIdentitySnapshot.Empty, config,
            new HashSet<(string, string?)> { (ad, null) }).Policy;
        var selectDirectory = typeof(ProfileApi).GetMethod("SelectManagedDirectoryProfile", methods)!;
        object SelectDirectory(ProfileApi.Policy signed, ProfileApi.ManagedAttachment saved) =>
            selectDirectory.Invoke(null, [organization, hub, "l2", signed, saved])!;
        var directoryClient = (ProfileApi.ActiveProfile)build.Invoke(null,
            [network, organization, hub, SelectDirectory(network, placement), Endpoint(null), Request("l2")])!;
        if (!directoryClient.EthernetDhcp || directoryClient.LocalMac != placement.SourceMac.Replace(":", "").ToUpperInvariant() ||
            directoryClient.Authentication != "DirectoryPassword" || directoryClient.ClientSha256 != "" || directoryClient.Vlan != 7)
            throw new InvalidOperationException("The AD profile did not match the signed Ethernet and password access");
        void RefuseDirectory(ProfileApi.Policy signed, ProfileApi.ManagedAttachment saved)
        {
            try { _ = SelectDirectory(signed, saved); }
            catch (TargetInvocationException error) when (error.InnerException?.Message == "profile_access_not_applied") { return; }
            throw new InvalidOperationException("The AD account profile accepted mismatched rights");
        }
        RefuseDirectory(network with { SubjectBindings = [network.SubjectBindings[0] with { RequireDirectoryFreshness = false }] }, placement);
        RefuseDirectory(network, placement with { GroupSid = "S-1-5-21-1-2-3-1201" });
        RefuseDirectory(network, placement with { VlanId = 8 });
        if (directoryOutput is not null)
        {
            using var directoryFile = new FileStream(directoryOutput, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            JsonSerializer.Serialize(directoryFile, new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { directoryClient } });
        }
        if (groupOutput is not null)
        {
            const string group = "S-1-5-21-1-2-3-2001";
            var groupDefinition = new ProfileApi.ManagedAttachment("ad_group", group, 7, "", ["l2"], JoinedEthernet: true);
            var resolve = typeof(ProfileApi).GetMethod("ResolveManagedGroupAttachments", methods)!;
            var resolved = (ProfileApi.ManagedAttachments)resolve.Invoke(null, [organization, hub,
                new ProfileApi.ManagedAttachments("0", [], []), new[] { groupDefinition },
                new Dictionary<string, (string[] Members, string? DisplayName)> { [group] = ([ad], "Fixture group") }, null])!;
            var groupPolicy = ProfileApi.CompileManagedPolicy(policy with { SubjectBindings = [] }, hub, resolved,
                new LocalHubAccountsView("0", [], []), HubIdentitySnapshot.Empty, config, new HashSet<(string, string?)> { (ad, group) }).Policy;
            var selectSaved = typeof(ProfileApi).GetMethod("SelectSavedDirectoryAttachment", methods)!;
            var groupMember = (ProfileApi.ManagedAttachment)selectSaved.Invoke(null, [resolved, ad, group, resolved.Revision])!;
            var groupedClient = (ProfileApi.ActiveProfile)build.Invoke(null,
                [groupPolicy, organization, hub, SelectDirectory(groupPolicy, groupMember), Endpoint(null), Request("l2")])!;
            if (groupedClient.Authentication != "DirectoryPassword" || groupedClient.ClientSha256 != "" ||
                groupedClient.LocalMac != groupMember.SourceMac.Replace(":", "").ToUpperInvariant() || !groupedClient.EthernetDhcp)
                throw new InvalidOperationException("Group profile lost the selected member's Ethernet identity or authentication");
            using var groupFile = new FileStream(groupOutput, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            JsonSerializer.Serialize(groupFile, new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { groupedClient } });
            Console.WriteLine("PASS compiled group attachment exports the exact signed Ethernet identity of the selected member");
        }
        Console.WriteLine("PASS AD profile uses the automatically allocated MAC and exact signed password access");
        var l3 = Build(Identity(8), Request("l3"), Endpoint(null));
        if (l3.EthernetDhcp || l3.LocalIp != "192.168.2.2" || l3.PeerIp != "192.168.2.1" ||
            l3.PeerMac != "020000000002")
            throw new InvalidOperationException("L3 profile did not use the exact signed neighborhood");
        string certPin = new('a', 64);
        if (Build(Identity(7, certPin), Request("l2"), Endpoint(issuerDer)).ClientSha256 != certPin.ToUpperInvariant())
            throw new InvalidOperationException("Dual-proof account export lost its certificate reference");
        Refuse(Identity(7, certPin), Request("l2"), Endpoint(serverDer), "profile_client_certificate_required");
        Refuse(Identity(8), Request("l2"), Endpoint(null), "profile_network_not_supported");
        Refuse(Identity(7), Request("l2", "other.example.test"), Endpoint(null), "profile_server_name_mismatch");
        Refuse(Identity(7), Request("l2", crl: "http://other.example.test/crl"), Endpoint(null), "profile_revocation_url_unavailable");
        using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        JsonSerializer.Serialize(file, new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { ethernet } });
        Console.WriteLine("PASS hub profile export preserves L2/L3, TLS name, certificate scope and CRL from the supported source");
        if (splitOutput is not null)
        {
            const string clientRevocation = "http://client-pki.example.test/client.crl";
            using var clientIssuerKey = RSA.Create(2048);
            var clientIssuerRequest = new CertificateRequest("CN=Client profile fixture authority", clientIssuerKey,
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            clientIssuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            clientIssuerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            using var clientIssuer = clientIssuerRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-2), DateTimeOffset.UtcNow.AddDays(1));
            using var clientKey = RSA.Create(2048);
            var clientRequest = new CertificateRequest("CN=Profile fixture client", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            clientRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            clientRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, true));
            clientRequest.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([clientRevocation]));
            using var client = clientRequest.Create(clientIssuer, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1),
                RandomNumberGenerator.GetBytes(16));
            string clientPin = Convert.ToHexStringLower(SHA256.HashData(client.RawData));
            string storedRoot = Path.Combine(Path.GetDirectoryName(output)!, "kvp-public-cert-" + Guid.NewGuid().ToString("N"));
            StorageSecurity.EnsurePrivateDirectory(storedRoot);
            ProfileApi.ActiveProfile split;
            try
            {
                var configuration = new ConfigurationStore(storedRoot);
                configuration.Commit(ProductConfiguration.Empty with
                {
                    Organizations = [new(organization, "Profile fixture")], Hubs = [new(hub, organization)]
                }, 0, "fixture", "Configure the isolated profile hub");
                var accounts = new LocalHubAccounts(storedRoot);
                var result = accounts.Commit(organization, hub, new([], [new("fixture-account", true, [], ["l2"], [],
                    "fixture-secret-1234", AuthenticationType: "certificate_password",
                    ClientCertificateSha256: JsonSerializer.SerializeToElement(clientPin),
                    ClientCertificateDerBase64: JsonSerializer.SerializeToElement(Convert.ToBase64String(client.RawData)))]),
                    0, configuration, "fixture", "Associate the fixture public certificate");
                var persisted = new LocalHubAccounts(storedRoot).ReadClientCertificateDer(organization, hub, result.Accounts.Single().SubjectId, clientPin);
                if (persisted is null || !persisted.SequenceEqual(client.RawData))
                    throw new InvalidOperationException("The account did not retain its exact public certificate for export");
                split = Build(Identity(7, clientPin, persisted), Request("l2"), Endpoint(clientIssuer.RawData));
            }
            finally { Directory.Delete(storedRoot, recursive: true); }
            var olderAccount = Build(Identity(7, clientPin), Request("l2", clientDer: Convert.ToBase64String(client.RawData)), Endpoint(clientIssuer.RawData));
            if (split.RevocationListUrl != revocation || split.ClientSha256 != clientPin.ToUpperInvariant() ||
                split.ClientCertificateAuthority?.RevocationListUrl != clientRevocation ||
                split.ClientCertificateAuthority.IssuerSha256 != Convert.ToHexString(SHA256.HashData(clientIssuer.RawData)) ||
                olderAccount.ClientCertificateAuthority != split.ClientCertificateAuthority)
                throw new InvalidOperationException("Export did not separate client authority and revocation");
            Refuse(Identity(7, clientPin), Request("l2", clientDer: Convert.ToBase64String(serverDer)), Endpoint(clientIssuer.RawData),
                "profile_client_certificate_mismatch");
            var selector = new HubSignedCertificateIdentity(Convert.ToHexStringLower(SHA256.HashData(clientIssuer.RawData)),
                "Profile fixture client");
            var byAuthority = account with { AuthenticationType = "signed_certificate", SignedCertificate = selector };
            var signedPolicy = policy with { SubjectBindings = [policy.SubjectBindings[0] with { SignedCertificate = selector }] };
            object forAuthority = select.Invoke(null, [Path.GetDirectoryName(output)!, organization, hub, subject, "l2", signedPolicy,
                new LocalHubAccountsView("1", [], [byAuthority]), HubIdentitySnapshot.Empty, Observation(true),
                Convert.ToBase64String(client.RawData)])!;
            var certificateOnly = Build(forAuthority, Request("l2"), Endpoint(clientIssuer.RawData));
            if (certificateOnly.Authentication != "CommercialCertificate" || certificateOnly.ClientCertificateAuthority != split.ClientCertificateAuthority)
                throw new InvalidOperationException("Signed certificate account exported a profile with the wrong identity method or issuer");
            using var second = new FileStream(splitOutput, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            var candidate = wssOutput is null ? split :
                Build(forAuthority, Request("l2", wssPort: 7443), Endpoint(clientIssuer.RawData));
            JsonSerializer.Serialize(second, new { Mode = "ACTIVE_CANDIDATE", Profiles = new[] { candidate } });
            Console.WriteLine("PASS distinct client issuer profile and exact public certificate association");
        }
    }
}
