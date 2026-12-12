using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class CommercialProfileImportTests
{
    internal static void RunNative()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Elevated administrator required for the explicitly isolated native fixture.");
        int checks = 0;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Native import check {checks} failed"); }
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string fixture = Path.Combine(programData, "KermariaVPN-Import-LAB-" + Guid.NewGuid().ToString("N"));
        if (!fixture.StartsWith(programData + Path.DirectorySeparatorChar + "KermariaVPN-Import-LAB-", StringComparison.OrdinalIgnoreCase) || Path.Exists(fixture))
            throw new InvalidDataException("New isolated fixture required.");
        try
        {
            WindowsCommercialProfileImportStore.EnsurePrivate(fixture);
            string target = Path.Combine(fixture, "client"); WindowsCommercialProfileImportStore.EnsurePrivate(target);
            using var key = RSA.Create(2048);
            var csr = new CertificateRequest("CN=LAB_ONLY native import root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            csr.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            csr.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            csr.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(csr.PublicKey, false));
            using var root = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            byte[] der = root.Export(X509ContentType.Cert);
            var profile = new L3ActiveProfile("imported", "LAB_ONLY native import", "020000000001", "", "", "", 1, 20, 1,
                "TAP fixture", "192.0.2.10", "192.0.2.20", 443, "vpn.example.test", "fixture-org", "fixture-hub",
                Convert.ToHexString(SHA256.HashData(der)), "", DeploymentScope: "fixture-scope",
                TlsServerCertificateSha256: new string('B', 64), Authentication: "DirectoryPassword",
                TrustedRootDerBase64: Convert.ToBase64String(der), EthernetDhcp: true);
            byte[] Document(L3ActiveProfile p) => JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", [p]));
            var legacy = profile with { Id = "legacy" }; byte[] legacyBytes = Document(legacy);
            string legacyPath = Path.Combine(target, "profiles.json"); File.WriteAllBytes(legacyPath, legacyBytes);
            string checkpointDirectory = Path.Combine(target, "legacy-revocation"); WindowsCommercialProfileImportStore.EnsurePrivate(checkpointDirectory);
            string checkpoint = Path.Combine(checkpointDirectory, "vpn-crl.v1.json");
            var builder = new CertificateRevocationListBuilder();
            byte[] newer = builder.Build(root, new System.Numerics.BigInteger(3), DateTimeOffset.UtcNow.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-1));
            byte[] older = builder.Build(root, System.Numerics.BigInteger.One, DateTimeOffset.UtcNow.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-1));
            new Kermaria.Crl.PublicationCheckpoint(checkpoint).Accept(newer, profile.RootSha256);
            byte[] checkpointBytes = File.ReadAllBytes(checkpoint);
            string crl = "http://crl.example.test/root.crl";
            var trust = new CandidateVpnTrust("kermaria-candidate-trust-v1", profile.DeploymentScope!, profile.RootSha256, crl, checkpointDirectory);
            File.WriteAllBytes(Path.Combine(target, "candidate-trust.json"), JsonSerializer.SerializeToUtf8Bytes(trust, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            var store = new WindowsCommercialProfileImportStore(target); var importer = new CommercialProfileImport(store);
            var review = importer.Review(Document(profile), null, "LAB_ONLY-admin");
            Check(!Directory.Exists(Path.Combine(target, "imported-profiles")));
            importer.Confirm(review.Token, "LAB_ONLY-admin");
            Check(File.ReadAllBytes(legacyPath).SequenceEqual(legacyBytes));
            var loaded = L3ActiveProfiles.LoadDirectory(target);
            Check(loaded.Count == 2 && InstalledPolicy.Hash(loaded.Single(p => p.Id == profile.Id)) == review.ProfileHash);
            Check(CandidateVpnRevocation.LoadFrom(profile, target)?.FetchEndpoint.AbsoluteUri == crl);
            Check(File.ReadAllBytes(checkpoint).SequenceEqual(checkpointBytes));
            var second = profile with { Id = "second", Organization = "other-org", DeploymentScope = "other-scope" };
            var another = importer.Review(Document(second), crl, "LAB_ONLY-admin"); importer.Confirm(another.Token, "LAB_ONLY-admin");
            Check(L3ActiveProfiles.LoadDirectory(target).Count == 3);
            var scoped = JsonSerializer.Deserialize<CandidateVpnTrust>(WindowsCommercialProfileImportStore.ReadPrivate(WindowsCommercialProfileImportStore.TrustPath(target, second.Id), 8192), new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
            Check(scoped.CheckpointDirectory == checkpointDirectory);
            Check(File.ReadAllBytes(checkpoint).SequenceEqual(checkpointBytes));
            try { new Kermaria.Crl.PublicationCheckpoint(checkpoint).Accept(older, profile.RootSha256); throw new Exception("Old CRL accepted after import"); }
            catch (CryptographicException) { checks++; }
            Check(File.ReadAllBytes(checkpoint).SequenceEqual(checkpointBytes));
            try { importer.Review(Document(profile), crl, "LAB_ONLY-admin"); throw new Exception("Existing profile replaced"); }
            catch (CommercialProfileImportException error) when (error.Code == "profile_exists") { checks++; }
            Check(File.ReadAllBytes(legacyPath).SequenceEqual(legacyBytes));
            string audit = File.ReadAllText(Path.Combine(target, "profile-import-audit.jsonl"));
            Check(audit.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length == 2 && !audit.Contains("ProtectedPassword", StringComparison.Ordinal));
            string freshTarget = Path.Combine(fixture, "fresh-client");
            var freshStore = new WindowsCommercialProfileImportStore(freshTarget); var freshImporter = new CommercialProfileImport(freshStore);
            Check(freshStore.ReadProfiles() is null && !Directory.Exists(freshTarget));
            var freshReview = freshImporter.Review(Document(profile), crl, "LAB_ONLY-admin");
            Check(!Directory.Exists(freshTarget));
            freshImporter.Confirm(freshReview.Token, "LAB_ONLY-admin");
            Check(L3ActiveProfiles.LoadDirectory(freshTarget).Single().Id == profile.Id);
            Check(!File.Exists(Path.Combine(freshTarget, "profiles.json")) && !File.Exists(Path.Combine(freshTarget, "candidate-trust.json")));
            Check(CandidateVpnRevocation.LoadFrom(profile, freshTarget)?.FetchEndpoint.AbsoluteUri == crl);
            Check(Directory.Exists(Path.Combine(freshTarget, "crl-checkpoints", profile.RootSha256)));
            Console.WriteLine($"PASS : {checks} native protected import checks on isolated ProgramData LAB fixture; production ACLs, append-only profile publication, real runtime reload, per-profile trust, preserved legacy bytes and CRL3 checkpoint, CRL1 refused. No service, machine store, NIC or VPN changed.");
        }
        finally
        {
            if (fixture.StartsWith(programData + Path.DirectorySeparatorChar + "KermariaVPN-Import-LAB-", StringComparison.OrdinalIgnoreCase) && Directory.Exists(fixture))
                Directory.Delete(fixture, recursive: true);
        }
        Check(!Directory.Exists(fixture));
        Console.WriteLine("PASS isolated native fixture removed.");
    }
    sealed class Store : ICommercialProfileImportStore
    {
        internal byte[]? Bytes;
        internal string? Crl;
        internal int Writes;
        internal readonly Dictionary<string, string> Trusts = [];
        public byte[]? ReadProfiles() => Bytes?.ToArray();
        public string? ExistingCrl(L3ActiveProfile profile) => Crl;
        public void Publish(byte[] bytes, L3ActiveProfile profile, string crl, string expectedState, string actor)
        {
            if (CommercialProfileImport.State(Bytes) != expectedState) throw new CommercialProfileImportException("configuration_changed");
            Bytes = bytes.ToArray(); Trusts.Add(profile.Id, crl); Writes++;
        }
    }

    internal static void ImportExportedHubProfile(string path)
    {
        byte[] document = File.ReadAllBytes(path);
        var profile = CommercialProfileImport.Validate(document);
        var store = new Store();
        var import = new CommercialProfileImport(store);
        var review = import.Review(document, null, "fixture-admin", supportsEndpointPins: true, supportsWssReview: true);
        import.Confirm(review.Token, "fixture-admin");
        var imported = CommercialProfileImport.ParseDocument(store.Bytes!).Profiles.Single();
        if (profile.RevocationListUrl != review.CrlUrl || store.Trusts[profile.Id] != profile.RevocationListUrl ||
            InstalledPolicy.Hash(imported) != review.ProfileHash || !imported.AutomaticTransportBinding ||
            imported.TransportLocalIp != "0.0.0.0" || store.Writes != 1 ||
            profile.WssEndpoint != imported.WssEndpoint || imported.WssEndpoint != review.WssEndpoint ||
            !ActiveProtocol.ValidEndpointReview(review))
            throw new InvalidOperationException("The exported hub profile did not reach the client's import format or revocation binding");
        if (profile.ClientCertificateAuthority is { } client &&
            (review.ClientCertificateAuthority is not { } confirmed || confirmed.IssuerSha256 != client.IssuerSha256 ||
             confirmed.CrlUrl != client.RevocationListUrl ||
             imported.ClientCertificateAuthority != client))
            throw new InvalidOperationException("The exported client issuer did not survive reviewed import");
        Console.WriteLine("PASS client imported the hub export with its scoped CRL and automatic transport binding");
    }
    internal static void Run()
    {
        int checks = 0;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Import check {checks} failed"); }
        void Reject(Action action, string? code = null)
        {
            checks++;
            try { action(); }
            catch (Exception error) when (error is InvalidDataException or JsonException or CryptographicException or IOException)
            {
                if (code is not null && (error is not CommercialProfileImportException controlled || controlled.Code != code)) throw;
                return;
            }
            throw new Exception($"Import refusal {checks} missing");
        }
        using var key = RSA.Create(2048);
        var csr = new CertificateRequest("CN=LAB_ONLY public root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        csr.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        csr.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        csr.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(csr.PublicKey, false));
        using var root = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] der = root.Export(X509ContentType.Cert);
        var profile = new L3ActiveProfile("fixture", "LAB_ONLY imported fixture", "020000000001", "", "", "", 1, 20, 1,
            "TAP fixture", "192.0.2.10", "192.0.2.20", 443, "vpn.example.test", "fixture-org", "fixture-hub",
            Convert.ToHexString(SHA256.HashData(der)), "", DeploymentScope: "fixture-scope",
            TlsEndpoints: [new("192.0.2.20", 443), new("192.0.2.20", 9443)], TlsServerCertificateSha256: new string('B', 64),
            Authentication: "DirectoryPassword", TrustedRootDerBase64: Convert.ToBase64String(der), EthernetDhcp: true);
        byte[] Document(params L3ActiveProfile[] profiles) => JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", profiles));
        var configuredProxy = new ActiveHttpProxy("192.0.2.42", 8080);
        var proxyProfile = profile with { HttpProxy = configuredProxy };
        Check(CommercialProfileImport.Validate(Document(proxyProfile)).HttpProxy == configuredProxy);
        var wssProfile = proxyProfile with
        {
            WssEndpoint = new Uri("wss://vpn.example.test/kermaria/data/v1"),
            TlsEndpoints = [new("192.0.2.20", 443), new("192.0.2.21", 443, new string('C', 64))]
        };
        Check(CommercialProfileImport.Validate(Document(wssProfile)).WssEndpoint == wssProfile.WssEndpoint);
        Reject(() => CommercialProfileImport.Validate(Document(wssProfile with { TlsServerCertificateSha256 = null })));
        foreach (var endpoint in new[] { "wss://vpn.example.test:8443/kermaria/data/v1",
            "wss://wrong.example.test/kermaria/data/v1", "wss://vpn.example.test/other",
            "wss://vpn.example.test/kermaria/data/v1?v=1", "ws://vpn.example.test/kermaria/data/v1" })
            Reject(() => CommercialProfileImport.Validate(Document(wssProfile with { WssEndpoint = new Uri(endpoint) })));
        var wssStore = new Store();
        var wssImporter = new CommercialProfileImport(wssStore);
        Reject(() => wssImporter.Review(Document(wssProfile), "http://crl.example.test/root.crl", "admin-a"),
            "wss_review_required");
        var wssReview = wssImporter.Review(Document(wssProfile), "http://crl.example.test/root.crl", "admin-a",
            supportsEndpointPins: true, supportsHttpProxyReview: true, supportsWssReview: true);
        Check(wssReview.WssEndpoint == wssProfile.WssEndpoint && wssReview.HttpProxy?.Port == configuredProxy.Port &&
            wssReview.Endpoints?.Length == 2 && wssReview.ProfileHash == InstalledPolicy.Hash(wssProfile));
        wssImporter.Confirm(wssReview.Token, "admin-a");
        Check(CommercialProfileImport.ParseDocument(wssStore.Bytes!).Profiles.Single().WssEndpoint == wssProfile.WssEndpoint);
        var proxyStore = new Store();
        var proxyImporter = new CommercialProfileImport(proxyStore);
        var requestedProxy = new CommercialProfileHttpProxy(configuredProxy.Address, configuredProxy.Port);
        const string fixtureCrl = "http://crl.example.test/root.crl";
        Reject(() => proxyImporter.Review(Document(proxyProfile), fixtureCrl, "admin-a"), "http_proxy_review_required");
        Reject(() => proxyImporter.Review(Document(proxyProfile), fixtureCrl, "admin-a",
            supportsHttpProxyReview: true, httpProxy: requestedProxy with { Port = 8081 }), "http_proxy_conflict");
        var reviewProxy = proxyImporter.Review(Document(profile), fixtureCrl, "admin-a", supportsHttpProxyReview: true,
            httpProxy: requestedProxy);
        Check(reviewProxy.HttpProxy == requestedProxy && reviewProxy.ProfileHash == InstalledPolicy.Hash(proxyProfile) &&
            reviewProxy.Endpoints!.Select(endpoint => (endpoint.Address, endpoint.Port))
                .SequenceEqual(profile.TlsEndpoints!.Select(endpoint => (endpoint.Address, endpoint.Port))) && proxyStore.Writes == 0);
        Reject(() => proxyImporter.Confirm(reviewProxy.Token, "admin-b"), "review_expired");
        proxyImporter.Confirm(reviewProxy.Token, "admin-a");
        Check(CommercialProfileImport.ParseDocument(proxyStore.Bytes!).Profiles.Single().HttpProxy == configuredProxy);
        Reject(() => proxyImporter.Confirm(reviewProxy.Token, "admin-a"), "review_expired");
        foreach (var invalid in new[] {
            configuredProxy with { Address = profile.TransportLocalIp }, new(profile.TransportRemoteIp, profile.TransportRemotePort),
            new("127.0.0.1", 8080), new("169.254.2.1", 8080), new("198.18.1.1", 8080),
            new("192.0.2.042", 8080), new("192.0.2.42", 0), new("::1", 8080) })
            Reject(() => CommercialProfileImport.Validate(Document(profile with { HttpProxy = invalid })));
        var l3 = profile with { EthernetDhcp = false, LocalIp = "10.0.0.1", PeerIp = "10.0.0.2", PeerMac = "020000000002" };
        Check(CommercialProfileImport.Validate(Document(l3 with { HttpProxy = configuredProxy })).HttpProxy == configuredProxy);
        using var grantKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var grantProfile = l3 with { PasswordNetworkGrantSigningSpki = Convert.ToBase64String(grantKey.ExportSubjectPublicKeyInfo()) };
        Check(CommercialProfileImport.Validate(Document(grantProfile)).PasswordNetworkGrantSigningSpki == grantProfile.PasswordNetworkGrantSigningSpki);
        Reject(() => CommercialProfileImport.Validate(Document(grantProfile with { PasswordNetworkGrantSigningSpki = "invalid" })));
        Reject(() => CommercialProfileImport.Validate(Document(grantProfile with { Authentication = "CommercialCertificate" })));
        Reject(() => CommercialProfileImport.Validate(Document(grantProfile with { EthernetDhcp = true })));
        var grantStore = new Store();
        Reject(() => new CommercialProfileImport(grantStore).Review(Document(grantProfile), fixtureCrl, "admin-a"), "password_grant_review_required");
        Check(grantStore.Writes == 0 && grantStore.Bytes is null);
        var grantImporter = new CommercialProfileImport(grantStore);
        string expectedGrantHash = Convert.ToHexString(SHA256.HashData(grantKey.ExportSubjectPublicKeyInfo()));
        foreach (string? wrong in new string?[] { null, new string('A', 64) })
        {
            var grantReview = grantImporter.Review(Document(grantProfile), fixtureCrl, "admin-a", supportsPasswordGrantReview: true);
            Check(grantReview.PasswordGrantKeySha256 == expectedGrantHash);
            Reject(() => grantImporter.Confirm(grantReview.Token, "admin-a", wrong), "password_grant_key_not_confirmed");
            Reject(() => grantImporter.Confirm(grantReview.Token, "admin-a", expectedGrantHash), "review_expired");
        }
        var reviewedGrant = grantImporter.Review(Document(grantProfile), fixtureCrl, "admin-a", supportsPasswordGrantReview: true);
        grantImporter.Confirm(reviewedGrant.Token, "admin-a", expectedGrantHash.ToLowerInvariant());
        Check(grantStore.Writes == 1 && CommercialProfileImport.ParseDocument(grantStore.Bytes!).Profiles.Single().PasswordNetworkGrantSigningSpki ==
            grantProfile.PasswordNetworkGrantSigningSpki);
        Reject(() => CommercialProfileImport.Validate(Document(l3 with { HttpProxy = new(l3.PeerIp, 8080) })));
        var store = new Store(); var now = DateTimeOffset.UtcNow;
        var importer = new CommercialProfileImport(store, () => now);
        byte[] source = Document(profile);
        var review = importer.Review(source, "http://crl.example.test/root.crl", "admin-a");
        Check(store.Writes == 0 && store.Bytes is null); // Preparation is read only.
        Check(review.Server == profile.ServerName && review.RootSha256 == profile.RootSha256 && review.ProfileHash == InstalledPolicy.Hash(profile));
        source[0] = 0; // A source-file replacement cannot change the approved bytes.
        Reject(() => importer.Confirm(review.Token, "admin-b"), "review_expired");
        importer.Confirm(review.Token, "admin-a");
        var installed = CommercialProfileImport.ParseDocument(store.Bytes!).Profiles.Single();
        Check(store.Writes == 1 && InstalledPolicy.Hash(installed) == InstalledPolicy.Hash(profile));
        Check(ActiveTlsSelection.ProfileEndpoints(installed).SequenceEqual(profile.TlsEndpoints!) &&
            installed.TlsServerCertificateSha256 == profile.TlsServerCertificateSha256);
        Check(store.Trusts[profile.Id] == review.CrlUrl);
        Reject(() => importer.Confirm(review.Token, "admin-a"), "review_expired");
        Reject(() => importer.Review(Document(profile), review.CrlUrl, "admin-a"), "profile_exists");
        var other = profile with { Id = "second", Organization = "another-org", DeploymentScope = "another-scope" };
        var next = importer.Review(Document(other), "http://other.example.test/other.crl", "admin-a");
        importer.Confirm(next.Token, "admin-a");
        Check(store.Writes == 2 && CommercialProfileImport.ParseDocument(store.Bytes!).Profiles.Select(p => p.Id).SequenceEqual(new[] { "fixture", "second" }));
        Check(store.Trusts.Count == 2 && store.Trusts[profile.Id] != store.Trusts[other.Id]);
        var distinctPins = profile with
        {
            Id = "alternate",
            TlsEndpoints = [new("192.0.2.20", 443), new("192.0.2.20", 9443, new string('D', 64))]
        };
        Reject(() => importer.Review(Document(distinctPins), review.CrlUrl, "admin-a"), "endpoint_review_required");
        var endpointReview = importer.Review(Document(distinctPins), review.CrlUrl, "admin-a", supportsEndpointPins: true);
        Check(endpointReview.Endpoints is { Length: 2 } targets &&
            targets[0] == new CommercialProfileEndpointReview("192.0.2.20", 443, new string('B', 64)) &&
            targets[1] == new CommercialProfileEndpointReview("192.0.2.20", 9443, new string('D', 64)) &&
            endpointReview.ProfileHash == InstalledPolicy.Hash(distinctPins));
        Reject(() => importer.Confirm(endpointReview.Token, "admin-b"), "review_expired");
        var pinnedStore = new Store();
        var pinnedImporter = new CommercialProfileImport(pinnedStore, () => now);
        var approved = pinnedImporter.Review(Document(distinctPins), review.CrlUrl, "admin-a", supportsEndpointPins: true);
        pinnedImporter.Confirm(approved.Token, "admin-a");
        var pinnedInstalled = CommercialProfileImport.ParseDocument(pinnedStore.Bytes!).Profiles.Single();
        Check(InstalledPolicy.Hash(pinnedInstalled) == approved.ProfileHash &&
            pinnedInstalled.TlsEndpoints![1].ServerCertificateSha256 == new string('D', 64));
        var setProfile = profile with { Id = "pin-set", TlsEndpoints = [
            new("192.0.2.20", 443, AdditionalServerCertificateSha256: [new string('C', 64)]),
            new("192.0.2.20", 9443, new string('D', 64), [new string('E', 64), new string('F', 64)])] };
        var setStore = new Store(); var setImporter = new CommercialProfileImport(setStore, () => now);
        Reject(() => setImporter.Review(Document(setProfile), review.CrlUrl, "admin-a"), "endpoint_pin_set_review_required");
        Reject(() => setImporter.Review(Document(setProfile), review.CrlUrl, "admin-a", supportsEndpointPins: true), "endpoint_pin_set_review_required");
        Check(setStore.Writes == 0);
        var setReview = setImporter.Review(Document(setProfile), review.CrlUrl, "admin-a", supportsEndpointPins: true, supportsEndpointPinSets: true);
        Check(setReview.Endpoints is { Length: 2 } setTargets && setTargets[0].ServerCertificateSha256 == new string('B', 64) &&
            setTargets[0].AdditionalServerCertificateSha256!.SequenceEqual(new[] { new string('C', 64) }) &&
            setTargets[1].ServerCertificateSha256 == new string('D', 64) &&
            setTargets[1].AdditionalServerCertificateSha256!.SequenceEqual(new[] { new string('E', 64), new string('F', 64) }));
        setImporter.Confirm(setReview.Token, "admin-a");
        Check(JsonSerializer.SerializeToUtf8Bytes(CommercialProfileImport.ParseDocument(setStore.Bytes!)).SequenceEqual(Document(setProfile)) &&
            setReview.ProfileHash == InstalledPolicy.Hash(setProfile));
        var singleSet = setProfile with { Id = "single-set", TlsEndpoints = [setProfile.TlsEndpoints![0]] };
        var singleReview = new CommercialProfileImport(new Store(), () => now).Review(Document(singleSet), review.CrlUrl, "admin-a", true, true);
        Check(singleReview.Endpoints is { Length: 1 } && ActiveProtocol.ValidEndpointReview(singleReview));
        foreach (var invalidPins in new string[][] { [], [new string('B', 64)], [new string('C', 64), new string('c', 64)], ["bad"], [new string('1', 64), new string('2', 64), new string('3', 64), new string('4', 64)] })
            Reject(() => CommercialProfileImport.Validate(Document(singleSet with { TlsEndpoints = [singleSet.TlsEndpoints![0] with { AdditionalServerCertificateSha256 = invalidPins }] })));
        string fixtureRoot = Path.Combine(Path.GetTempPath(), "kvp-import-" + Guid.NewGuid().ToString("N"));
        var oldTrust = new CandidateVpnTrust("kermaria-candidate-trust-v1", "old-scope", profile.RootSha256, review.CrlUrl, Path.Combine(fixtureRoot, "old-journal"));
        Check(WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, profile, [oldTrust]) == oldTrust.CheckpointDirectory);
        Check(WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, other, [oldTrust]) == oldTrust.CheckpointDirectory);
        var earlierClient = oldTrust with { IssuerSha256 = new string(profile.RootSha256[0] == 'A' ? 'B' : 'A', 64),
            ClientRevocation = new ClientCertificateRevocation(profile.RootSha256, oldTrust.CrlUrl, oldTrust.CheckpointDirectory) };
        Check(WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, profile, [earlierClient]) == oldTrust.CheckpointDirectory);
        Reject(() => WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, profile, [oldTrust, oldTrust with { CheckpointDirectory = Path.Combine(fixtureRoot, "other-journal") }]), "configuration_changed");
        Check(WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, profile, []).EndsWith(profile.RootSha256, StringComparison.Ordinal));
        Check(!Directory.Exists(fixtureRoot)); // Pure selection creates no journal.
        Reject(() => WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, profile, [oldTrust with { CheckpointDirectory = "relative" }]));
        Directory.CreateDirectory(fixtureRoot);
        try
        {
            string sourcePath = Path.Combine(fixtureRoot, "public-profile.json");
            File.WriteAllBytes(sourcePath, Document(profile));
            Check(WindowsCommercialProfileImportStore.ReadSource(sourcePath).SequenceEqual(Document(profile)));
            Directory.CreateDirectory(oldTrust.CheckpointDirectory);
            string journal = Path.Combine(oldTrust.CheckpointDirectory, "vpn-crl.v1.json");
            var crlBuilder = new CertificateRevocationListBuilder();
            byte[] newerCrl = crlBuilder.Build(root, new System.Numerics.BigInteger(3), DateTimeOffset.UtcNow.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-1));
            byte[] olderCrl = crlBuilder.Build(root, System.Numerics.BigInteger.One, DateTimeOffset.UtcNow.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-1));
            new Kermaria.Crl.PublicationCheckpoint(journal).Accept(newerCrl, profile.RootSha256);
            string selectedJournal = Path.Combine(WindowsCommercialProfileImportStore.SelectCheckpoint(fixtureRoot, other, [oldTrust]), "vpn-crl.v1.json");
            Check(selectedJournal == journal);
            byte[] savedCheckpoint = File.ReadAllBytes(journal);
            Reject(() => new Kermaria.Crl.PublicationCheckpoint(selectedJournal).Accept(olderCrl, other.RootSha256));
            Check(File.ReadAllBytes(journal).SequenceEqual(savedCheckpoint));
            Parallel.For(0, 4, _ => new Kermaria.Crl.PublicationCheckpoint(selectedJournal).Accept(newerCrl, profile.RootSha256));
            Check(File.ReadAllBytes(journal).SequenceEqual(savedCheckpoint));
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            bool elevated = new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            if (!elevated)
            {
                Reject(() => new WindowsCommercialProfileImportStore(fixtureRoot).ReadProfiles());
                Check(!File.Exists(Path.Combine(fixtureRoot, "profiles.json")) && !Directory.Exists(Path.Combine(fixtureRoot, "imported-profiles")));
                Console.WriteLine("PASS native source read and rejection of user-owned destination. SKIP successful protected publication: current process is not elevated.");
            }
        }
        finally { Directory.Delete(fixtureRoot, recursive: true); }

        var empty = new Store(); var otherImporter = new CommercialProfileImport(empty, () => now);
        Reject(() => otherImporter.Review(Document(profile), null, "a"), "revocation_required");
        empty.Crl = review.CrlUrl;
        var inherited = otherImporter.Review(Document(profile), null, "a");
        Check(inherited.CrlUrl == review.CrlUrl && empty.Writes == 0);
        now = now.AddMinutes(3);
        Reject(() => otherImporter.Confirm(inherited.Token, "a"), "review_expired");
        Check(empty.Writes == 0);
        now = DateTimeOffset.UtcNow;
        var changed = otherImporter.Review(Document(profile), review.CrlUrl, "a");
        empty.Bytes = Document(other);
        Reject(() => otherImporter.Confirm(changed.Token, "a"), "configuration_changed");
        Check(empty.Writes == 0);

        foreach (var invalid in new[] { profile with { DeploymentScope = "LAB_ONLY" }, profile with { LabAuthorization = "lab.json" },
            profile with { Authentication = "Kerberos" }, profile with { ClientSha256 = "missing", Authentication = "CommercialCertificate" },
            profile with { RootSha256 = new string('C', 64) }, profile with { TlsServerCertificateSha256 = null },
            profile with { ServerName = "192.0.2.20" }, profile with { TransportRemoteIp = "127.0.0.1" },
            profile with { Organization = "../org" }, profile with { EthernetDhcp = true, LocalIp = "10.0.0.1" },
            profile with { WindowsAuthenticationEndpoint = "https://other.example.test/" }, profile with { NetworkAccessEndpoint = "https://other.example.test/" },
            profile with { DnsServers = ["1.1.1.1"] }, profile with { Revision = 0 } })
            Reject(() => CommercialProfileImport.Validate(Document(invalid)));
        Reject(() => CommercialProfileImport.Validate(Document(profile, other)));
        Reject(() => CommercialProfileImport.Validate(Document()));
        Reject(() => CommercialProfileImport.Validate(System.Text.Encoding.UTF8.GetBytes("{\"Mode\":\"ACTIVE_CANDIDATE\",\"Mode\":\"ACTIVE_CANDIDATE\",\"Profiles\":[]}")));
        Reject(() => CommercialProfileImport.Validate(new byte[65537]));
        foreach (var url in new[] { "https://crl.example.test/root.crl", "http://user:pass@crl.example.test/", "http://crl.example.test/#fragment", "file:///C:/test" })
            Reject(() => new CommercialProfileImportInput(FilePath: @"C:\fixture.json", CrlUrl: url).Validate("ReviewCommercialProfile"));

        string challenge = new('A', 64);
        var input = new CommercialProfileImportInput(FilePath: @"C:\fixture.json", CrlUrl: review.CrlUrl);
        var parsed = L3ActiveControlPipe.Parse(ActiveProtocol.Request("ReviewCommercialProfile", challenge, null, profileImport: input), challenge);
        Check(parsed.ProfileImport == input);
        Check(CommercialProfileHttpProxy.Parse("192.0.2.42:8080") == requestedProxy);
        Check(CommercialProfileHttpProxy.Parse("proxy.example.test:8080") is null);
        Check(!JsonSerializer.Serialize(input).Contains("HttpProxy", StringComparison.Ordinal));
        var proxyInput = input with { SupportsHttpProxyReview = true, HttpProxy = requestedProxy };
        Check(L3ActiveControlPipe.Parse(ActiveProtocol.Request("ReviewCommercialProfile", challenge, null, profileImport: proxyInput),
            challenge).ProfileImport == proxyInput);
        Reject(() => (input with { HttpProxy = requestedProxy }).Validate("ReviewCommercialProfile"));
        Reject(() => new CommercialProfileImportInput(ReviewToken: challenge, HttpProxy: requestedProxy).Validate("ImportCommercialProfile"));
        var pinSupport = input with { SupportsEndpointPins = true };
        Check(L3ActiveControlPipe.Parse(ActiveProtocol.Request("ReviewCommercialProfile", challenge, null, profileImport: pinSupport),
            challenge).ProfileImport == pinSupport);
        Check(!JsonSerializer.Serialize(input).Contains("SupportsEndpointPins", StringComparison.Ordinal));
        Check(!JsonSerializer.Serialize(input).Contains("SupportsEndpointPinSets", StringComparison.Ordinal));
        var setSupport = input with { SupportsEndpointPins = true, SupportsEndpointPinSets = true };
        Check(L3ActiveControlPipe.Parse(ActiveProtocol.Request("ReviewCommercialProfile", challenge, null, profileImport: setSupport), challenge).ProfileImport == setSupport);
        Reject(() => (input with { SupportsEndpointPinSets = true }).Validate("ReviewCommercialProfile"));
        Reject(() => new CommercialProfileImportInput(ReviewToken: challenge, SupportsEndpointPins: true, SupportsEndpointPinSets: true).Validate("ImportCommercialProfile"));
        var forwarded = L3ActiveControlPipe.Parse(JsonSerializer.Serialize(parsed with { Challenge = new string('D', 64) }), new string('D', 64));
        Check(forwarded.ProfileImport == input);
        Reject(() => ActiveProtocol.Request("Connect", challenge, "p", profileImport: input));
        Reject(() => ActiveProtocol.Request("ReviewCommercialProfile", challenge, "p", profileImport: input));
        Reject(() => new CommercialProfileImportInput(FilePath: @"\\server\share\file.json").Validate("ReviewCommercialProfile"));
        Reject(() => new CommercialProfileImportInput(ReviewToken: "bad").Validate("ImportCommercialProfile"));
        var reply = new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null, ImportReview: review with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(1) });
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(reply), "ReviewCommercialProfile").ImportReview?.ProfileId == profile.Id);
        var wssReply = reply with { ImportReview = wssReview };
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(wssReply), "ReviewCommercialProfile").ImportReview?.WssEndpoint == wssProfile.WssEndpoint);
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(wssReply with
            { ImportReview = wssReview with { WssEndpoint = new Uri("wss://unexpected.invalid/kermaria/data/v1") } }), "ReviewCommercialProfile"));
        Reject(() => new CommercialProfileImportInput(ReviewToken: challenge, SupportsWssReview: true).Validate("ImportCommercialProfile"));
        var proxyReply = reply with { ImportReview = reviewProxy };
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(proxyReply), "ReviewCommercialProfile").ImportReview?.HttpProxy == requestedProxy);
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(proxyReply with
            { ImportReview = reviewProxy with { HttpProxy = new("127.0.0.1", 8080) } }), "ReviewCommercialProfile"));
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(proxyReply with
            { ImportReview = reviewProxy with { Endpoints = null } }), "ReviewCommercialProfile"));
        var pinReply = reply with { ImportReview = endpointReview with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(1) } };
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(pinReply), "ReviewCommercialProfile").ImportReview?.Endpoints?.Length == 2);
        var setReply = reply with { ImportReview = setReview with { ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(1) } };
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(setReply), "ReviewCommercialProfile").ImportReview!.Endpoints![1].AdditionalServerCertificateSha256!.Length == 2);
        foreach (var invalidPins in new string[][] { [], [new string('B', 64)], [new string('C', 64), new string('c', 64)], ["bad"], [new string('1', 64), new string('2', 64), new string('3', 64), new string('4', 64)] })
            Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(setReply with { ImportReview = setReply.ImportReview! with {
                Endpoints = [setReview.Endpoints![0] with { AdditionalServerCertificateSha256 = invalidPins }, setReview.Endpoints[1]] } }), "ReviewCommercialProfile"));
        var setRefusal = reply with { Result = "import_refused", ImportReview = null, ImportError = "endpoint_pin_set_review_required" };
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(setRefusal), "ReviewCommercialProfile").ImportError == "endpoint_pin_set_review_required");
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(setRefusal), "ImportCommercialProfile"));
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(pinReply with
        {
            ImportReview = endpointReview with { Endpoints = [endpointReview.Endpoints![1], endpointReview.Endpoints[0]] }
        }), "ReviewCommercialProfile"));
        var pinRefusal = reply with { Result = "import_refused", ImportReview = null, ImportError = "endpoint_review_required" };
        Check(ActiveProtocol.Parse(JsonSerializer.Serialize(pinRefusal), "ReviewCommercialProfile").ImportError == "endpoint_review_required");
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(pinRefusal), "ImportCommercialProfile"));
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(reply), "Connect"));
        Reject(() => ActiveProtocol.Parse(JsonSerializer.Serialize(reply with { ImportReview = review with { RootSha256 = "bad" } }), "ReviewCommercialProfile"));
        Console.WriteLine($"PASS : {checks} commercial import checks; public profile validation, explicit review, SID/expiry/replay, immutable source, configuration conflict, preservation and scoped trust (memory store, no VPN or machine configuration).");
    }
}
