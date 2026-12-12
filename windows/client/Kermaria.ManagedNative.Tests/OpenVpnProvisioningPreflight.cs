using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NetworkAccess;
using System.Text.Json.Nodes;
using Kermaria.NativeVpn;
using static OpenVpnProvisioningInputs;

internal static class OpenVpnProvisioningPreflight
{
    private const long WorkerLimit = 256L * 1024 * 1024;
    private const string SystemAndAdmins = "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    internal static int Run(string[] args)
    {
        string step = "arguments";
        try
        {
            if (!OperatingSystem.IsWindows()) throw new InvalidDataException();
            if (args is ["--openvpn-incomplete-fixtures"])
            {
                step = "incomplete_fixtures";
                RunIncompleteFixtures();
                return 0;
            }
            if (args is ["--openvpn-provisioning-fixtures", var worker, var expected] &&
                ManagedNativeContract.Hash(expected))
            {
                step = "fixtures";
                RunFixtures(worker, expected);
                return 0;
            }
            if (args is not ["--openvpn-provisioning", var root, var profileId, var expectedPin] ||
                !L3ActiveProfiles.ValidId(profileId) || !ManagedNativeContract.Hash(expectedPin))
                throw new InvalidDataException();

            step = "candidate_build";
            if (!ManagedNativeContract.OpenVpnCandidateBuild) throw new InvalidDataException();
            step = "base_profile";
            RequireLocal(root);
            var profile = RequireManagedProfile(L3ActiveProfiles.LoadDirectory(root)
                .SingleOrDefault(item => item.Id == profileId));
            step = "kerberos_metadata";
            var metadata = NativeClientProfiles.ReadProtected(Path.Combine(root, "update-config.json"));
            _ = ManagedNativeTrust.ReadProvisionedMetadata(profile, metadata);
            step = "provider_plan";
            var plan = NativeClientProfiles.ReadJson<ManagedOpenVpnClientPlan>(
                Path.Combine(root, "openvpn-provider-" + profile.Id + ".json"));
            var (package, ca, crl) = RequirePlan(plan);
            step = "worker_pin";
            RequireExpectedPin(plan.WorkerSha256, expectedPin);
            step = "worker_path_or_content";
            RequireLocal(plan.WorkerExecutable);
            // Hold the bounded file across the Agent's exact path, ACL and digest check.
            using var bounded = OpenBoundedWorker(plan.WorkerExecutable);
            using (ManagedOpenVpnClientRuntime.OpenVerifiedBinary(plan)) { }
            step = "community_package";
            VerifyPackagePins(package);
            step = "server_ca";
            VerifyCertificateFile(ca);
            step = "server_crl";
            VerifyCrlFile(crl);
            step = "worker_workspace";
            RequireLocal(plan.WorkRoot);
            var workRoot = new DirectoryInfo(plan.WorkRoot);
            PilotProfilesLab.CheckDirectory(workRoot);
            L3ServiceLab.RequireDacl(workRoot.GetAccessControl());
            step = "machine_certificate";
            CheckLocalCertificate(plan.MachineCertificateThumbprint, profile.ClientSha256);

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                role = "client", verdict = "PASS_LOCAL_PROVISIONING", workerSha256 = expectedPin.ToUpperInvariant(),
                profileId = ManagedNativeContract.ProfileId(profile.Id, "openvpn"),
                protectedPlan = true, kerberosMetadata = true, machineCertificate = true,
                communityPackagePins = true, publicPemParsed = true, nativeSessionQualified = false
            }));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            AuthenticationException or JsonException or ArgumentException or FormatException or CryptographicException or
            System.Security.SecurityException or KeyNotFoundException or InvalidOperationException)
        {
            Console.Error.WriteLine($"REFUS client OpenVPN ({step}, {error.GetType().Name})");
            return 2;
        }
    }

    private static (CommunityWorkerPackage Package, CommunityWorkerPublicFile Ca, CommunityWorkerPublicFile Crl)
        RequirePlan(ManagedOpenVpnClientPlan plan)
    {
        if (plan.Tap is null || string.IsNullOrWhiteSpace(plan.WorkerExecutable) || string.IsNullOrWhiteSpace(plan.WorkRoot))
            throw new InvalidDataException();
        plan.Tap.Validate();
        return (RequirePackage(plan.Package), RequirePublicFile(plan.ServerCa), RequirePublicFile(plan.ServerCrl));
    }

    private static L3ActiveProfile RequireManagedProfile(L3ActiveProfile? profile)
    {
        if (profile is null || profile.DeploymentScope != ManagedNativeContract.Mode ||
            profile.WindowsAuthenticationEndpoint is null ||
            !ManagedNativeContract.Id(profile.Organization) || !ManagedNativeContract.Id(profile.Hub) ||
            !ManagedNativeContract.Hash(profile.RootSha256) || !ManagedNativeContract.Hash(profile.ClientSha256) ||
            profile.Authentication is not (null or "Certificate" or "CommercialCertificate"))
            throw new InvalidDataException();
        return profile;
    }

    private static void RequireExpectedPin(string configured, string expected)
    {
        if (!ManagedNativeContract.Hash(configured) ||
            !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(configured), Convert.FromHexString(expected)))
            throw new InvalidDataException();
    }

    private static FileStream OpenBoundedWorker(string path)
    {
        var metadata = new FileInfo(path);
        if ((metadata.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is > 0 and <= WorkerLimit) return file;
        file.Dispose();
        throw new InvalidDataException();
    }

    private static void CheckLocalCertificate(string thumbprint, string expected)
    {
        if (thumbprint is not { Length: 40 } || !thumbprint.All(Uri.IsHexDigit)) throw new InvalidDataException();
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        // A local identity check only. Chain and revocation are checked during admission.
        var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        try { RequireMachineBinding(matches, expected, DateTime.UtcNow); }
        finally { foreach (var certificate in matches) certificate.Dispose(); }
    }

    private static void RequireMachineBinding(X509Certificate2Collection matches, string expected, DateTime now)
    {
        if (matches.Count != 1 || !matches[0].HasPrivateKey || matches[0].NotBefore.ToUniversalTime() > now ||
            matches[0].NotAfter.ToUniversalTime() <= now ||
            !string.Equals(matches[0].GetCertHashString(HashAlgorithmName.SHA256), expected, StringComparison.OrdinalIgnoreCase))
            throw new AuthenticationException();
    }

    private static void RunFixtures(string worker, string expected)
    {
        static FileSecurity Acl(string sddl)
        {
            var acl = new FileSecurity();
            acl.SetSecurityDescriptorSddlForm(sddl);
            return acl;
        }
        static void Reject(Action action)
        {
            try { action(); }
            catch (Exception error) when (error is InvalidDataException or AuthenticationException or CryptographicException) { return; }
            throw new InvalidOperationException("Une divergence a été acceptée.");
        }
        Reject(() => RequireLocal("relative-fixture.exe"));
        Reject(() => RequireLocal(@"\\fixture\nonlocal\worker.exe"));
        RequireLocal(worker);
        string actual;
        using (var file = OpenBoundedWorker(worker))
            actual = Convert.ToHexString(SHA256.HashData(file));
        RequireExpectedPin(actual, expected);
        PilotProfilesLab.CheckAcl(Acl(SystemAndAdmins));
        PilotProfilesLab.CheckAcl(Acl(SystemAndAdmins + "(A;ID;FRFX;;;BU)"));
        Reject(() => PilotProfilesLab.CheckAcl(Acl(SystemAndAdmins + "(A;ID;FW;;;BU)")));
        Reject(() => PilotProfilesLab.CheckAcl(Acl(SystemAndAdmins.Replace("O:SY", "O:BU"))));
        Reject(() => L3ServiceLab.RequireDacl(Acl("O:SYD:NO_ACCESS_CONTROL")));
        string wrong = (expected[0] == '0' ? "1" : "0") + expected[1..];
        Reject(() => RequireExpectedPin(wrong, expected));
        Reject(() => RequireExpectedPin(actual, wrong));

        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var now = DateTimeOffset.UtcNow;
        using var machineCert = new CertificateRequest("CN=Fixture", signer, HashAlgorithmName.SHA256)
            .CreateSelfSigned(now.AddMinutes(-5), now.AddMinutes(5));
        var certificateHash = machineCert.GetCertHashString(HashAlgorithmName.SHA256);
        var policy = new L3ActiveProfile("fixture", "Fixture", "020000000001", "020000000002",
            "10.10.2.10", "10.10.2.1", 1, 10, 1, "Fixture", "192.0.2.1", "192.0.2.2", 4433,
            "vpn.example.test", "org", "hub", new('A', 64), certificateHash, DeploymentScope: ManagedNativeContract.Mode,
            WindowsAuthenticationEndpoint: "https://vpn.example.test:5090/api/v1/client/windows-network-grant?clientId=fixture");
        byte[] Metadata(string scope, string id, byte[] key) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            deploymentScope = scope, clientCertificateSha256 = certificateHash,
            clientId = id, metadataPublicKey = Convert.ToBase64String(key)
        });
        var spki = signer.ExportSubjectPublicKeyInfo();
        var metadata = Metadata(ManagedNativeContract.Mode, "fixture", spki);
        _ = ManagedNativeTrust.ReadProvisionedMetadata(RequireManagedProfile(policy), metadata);
        Reject(() => RequireManagedProfile(policy with { DeploymentScope = "LAB_ONLY" }));
        Reject(() => RequireManagedProfile(policy with { Authentication = "Kerberos" }));
        Reject(() => RequireManagedProfile(policy with { WindowsAuthenticationEndpoint = null }));
        Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(policy, Metadata("LAB_ONLY", "fixture", spki)));
        Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(policy with { ClientSha256 = new('D', 64) }, metadata));
        Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(policy, Metadata(ManagedNativeContract.Mode, "other", spki)));
        Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(policy, Metadata(ManagedNativeContract.Mode,
            "fixture", otherCurve.ExportSubjectPublicKeyInfo())));
        Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(policy, Metadata(ManagedNativeContract.Mode, "fixture", [.. spki, 0])));
        foreach (var invalid in new[]
        {
            "http://vpn.example.test:5090/api/v1/client/windows-network-grant?clientId=fixture",
            "https://other.example.test:5090/api/v1/client/windows-network-grant?clientId=fixture",
            "https://vpn.example.test:5090/other?clientId=fixture"
        })
            Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(policy with { WindowsAuthenticationEndpoint = invalid }, metadata));

        var matches = new X509Certificate2Collection(machineCert);
        RequireMachineBinding(matches, certificateHash, now.UtcDateTime);
        Reject(() => RequireMachineBinding(new(), certificateHash, now.UtcDateTime));
        Reject(() => RequireMachineBinding(new(new[] { machineCert, machineCert }), certificateHash, now.UtcDateTime));
        Reject(() => RequireMachineBinding(matches, new('E', 64), now.UtcDateTime));
        Reject(() => RequireMachineBinding(matches, certificateHash, now.AddMinutes(10).UtcDateTime));
        using var publicOnly = X509CertificateLoader.LoadCertificate(machineCert.RawData);
        Reject(() => RequireMachineBinding(new(publicOnly), certificateHash, now.UtcDateTime));
        Console.WriteLine("PASS client OpenVPN : ACL, épingle, profil Kerberos, identité, origine, clé P-256 et certificat machine local.");
    }

    private static void RunIncompleteFixtures()
    {
        static void Reject(Action action)
        {
            try { action(); }
            catch (Exception error) when (error is JsonException or InvalidDataException) { return; }
            throw new InvalidOperationException("Un profil ou un plan client partiel a été accepté.");
        }

        string pin = new('A', 64);
        var ca = new CommunityWorkerPublicFile(@"C:\Fixture\server-ca.pem", pin);
        var crl = ca with { Path = @"C:\Fixture\server-crl.pem" };
        var package = new CommunityWorkerPackage(@"C:\Fixture\openvpn.exe", pin, pin, pin, pin, pin);
        var plan = new ManagedOpenVpnClientPlan(@"C:\Fixture\worker.exe", pin, package,
            new TapWindows6Binding(Guid.NewGuid(), @"ROOT\FIXTURE\0001", "020000000001"), new('B', 40),
            ca, crl, @"C:\Fixture\work");
        _ = RequirePlan(plan);
        foreach (string field in new[] { "tap", "package", "serverCa", "serverCrl" })
        {
            var json = JsonSerializer.SerializeToNode(plan, NativeGrantVerifier.Json)!.AsObject();
            json[field] = null;
            Reject(() => RequirePlan(json.Deserialize<ManagedOpenVpnClientPlan>(NativeGrantVerifier.Json)!));
            json.Remove(field);
            Reject(() => RequirePlan(json.Deserialize<ManagedOpenVpnClientPlan>(NativeGrantVerifier.Json)!));
        }
        Reject(() => RequirePlan(plan with { Package = package with { VcRuntimeSha256 = null! } }));
        Reject(() => RequirePlan(plan with { ServerCa = ca with { Path = null! } }));
        Reject(() => RequirePlan(plan with { ServerCrl = crl with { Sha256 = "" } }));

        var profile = new L3ActiveProfile("fixture", "Fixture", "020000000001", "020000000002",
            "10.10.2.10", "10.10.2.1", 1, 10, 1, "Fixture", "192.0.2.1", "192.0.2.2", 4433,
            "vpn.example.test", "org", "hub", pin, pin, DeploymentScope: ManagedNativeContract.Mode,
            WindowsAuthenticationEndpoint: "https://vpn.example.test:5090/api/v1/client/windows-network-grant?clientId=fixture");
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = JsonSerializer.SerializeToNode(new
        {
            clientId = "fixture", deploymentScope = ManagedNativeContract.Mode, clientCertificateSha256 = pin,
            metadataPublicKey = Convert.ToBase64String(signer.ExportSubjectPublicKeyInfo())
        })!.AsObject();
        _ = ManagedNativeTrust.ReadProvisionedMetadata(profile, JsonSerializer.SerializeToUtf8Bytes(metadata));
        foreach (string field in new[] { "clientId", "deploymentScope", "clientCertificateSha256", "metadataPublicKey" })
        {
            var incomplete = metadata.DeepClone().AsObject();
            incomplete[field] = null;
            Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(profile, JsonSerializer.SerializeToUtf8Bytes(incomplete)));
            incomplete.Remove(field);
            Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(profile, JsonSerializer.SerializeToUtf8Bytes(incomplete)));
            incomplete[field] = 123;
            Reject(() => ManagedNativeTrust.ReadProvisionedMetadata(profile, JsonSerializer.SerializeToUtf8Bytes(incomplete)));
        }
        Console.WriteLine("PASS client Community : plans nuls ou incomplets, références partielles et métadonnées gérées invalides.");
    }
}
