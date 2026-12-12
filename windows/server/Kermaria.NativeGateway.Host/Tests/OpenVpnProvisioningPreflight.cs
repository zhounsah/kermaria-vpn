using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Agent;
using Kermaria.NetworkAccess;
using static OpenVpnProvisioningInputs;

namespace Kermaria.NativeGateway.Host;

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
            if (args is ["--openvpn-incomplete-fixtures", var scratch])
            {
                step = "incomplete_fixtures";
                RunIncompleteFixtures(scratch);
                return 0;
            }
            if (args is not [_, _, _] || !ManagedNativeContract.Hash(args[2]))
                throw new InvalidDataException();
            if (args[0] == "--openvpn-provisioning-fixtures")
            {
                step = "fixtures";
                RunFixtures(args[1], args[2]);
                return 0;
            }

            step = "candidate_build";
            if (!ManagedNativeContract.OpenVpnCandidateBuild) throw new InvalidDataException();
            step = "runtime_config";
            RequireLocal(args[1]);
            NativeGatewayRuntimeConfig config;
            using (OpenBounded(args[1], 131072))
                config = HostConfiguration.Read(args[1]);
            step = "provider_registration";
            RequireLocal(config.StateRoot);
            var plan = WindowsOpenVpnProviderPlan.Read(config);
            step = "provider_bindings";
            var (package, ca, crl) = RequirePlan(plan);
            _ = WindowsNativeOpenVpnTransport.ValidateBindings(config, plan);
            step = "worker_pin";
            RequireExpectedPin(plan.WorkerSha256, args[2]);
            step = "worker_private_path";
            RequireLocal(plan.WorkerExecutable);
            HostStateSecurity.PrivatePath(plan.WorkerExecutable, false);
            step = "worker_content";
            RequireWorkerContent(plan.WorkerExecutable, args[2]);
            step = "server_profile_private_path";
            RequireLocal(plan.ProfileFile);
            HostStateSecurity.PrivatePath(plan.ProfileFile, false);
            if (new FileInfo(plan.ProfileFile).Length is <= 0 or > 16384) throw new InvalidDataException();
            step = "community_package";
            VerifyPackagePins(package);
            step = "client_ca";
            VerifyCertificateFile(ca);
            step = "client_crl";
            VerifyCrlFile(crl);

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                role = "server", verdict = "PASS_LOCAL_PROVISIONING", workerSha256 = args[2].ToUpperInvariant(),
                privateWorker = true, protectedRegistration = true, protectedServerProfile = true,
                communityPackagePins = true, publicPemParsed = true, nativeSessionQualified = false
            }));
            return 0;
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            JsonException or ArgumentException or CryptographicException or System.Security.SecurityException or InvalidOperationException)
        {
            Console.Error.WriteLine($"REFUS serveur OpenVPN ({step}, {error.GetType().Name})");
            return 2;
        }
    }

    private static (CommunityWorkerPackage Package, CommunityWorkerPublicFile Ca, CommunityWorkerPublicFile Crl)
        RequirePlan(WindowsOpenVpnProviderPlan plan)
    {
        if (plan.Tap is null || string.IsNullOrWhiteSpace(plan.WorkerExecutable) || string.IsNullOrWhiteSpace(plan.ProfileFile))
            throw new InvalidDataException();
        return (RequirePackage(plan.Package), RequirePublicFile(plan.ClientCa), RequirePublicFile(plan.ClientCrl));
    }

    private static void RequireExpectedPin(string configured, string expected)
    {
        if (!ManagedNativeContract.Hash(configured) ||
            !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(configured), Convert.FromHexString(expected)))
            throw new InvalidDataException();
    }

    private static void RequireWorkerContent(string path, string expected)
    {
        using var file = OpenBounded(path, WorkerLimit);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(file), Convert.FromHexString(expected)))
            throw new InvalidDataException();
    }

    private static FileStream OpenBounded(string path, long limit)
    {
        var metadata = new FileInfo(path);
        if (!metadata.Exists || (metadata.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException();
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length > 0 && file.Length <= limit) return file;
        file.Dispose();
        throw new InvalidDataException();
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
            catch (Exception error) when (error is UnauthorizedAccessException or InvalidDataException) { return; }
            throw new InvalidOperationException("Une divergence a été acceptée.");
        }
        HostStateSecurity.RequirePrivateAcl(Acl(SystemAndAdmins), true);
        var inheritedUsers = Acl("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;ID;FRFX;;;BU)");
        Reject(() => HostStateSecurity.RequirePrivateAcl(inheritedUsers, true));
        HostStateSecurity.RequirePrivateAcl(inheritedUsers, false);
        Reject(() => HostStateSecurity.RequirePrivateAcl(Acl(SystemAndAdmins + "(A;;SD;;;BU)"), false));
        Reject(() => HostStateSecurity.RequirePrivateAcl(Acl(SystemAndAdmins.Replace("O:SY", "O:BU")), true));
        Reject(() => HostStateSecurity.RequirePrivateAcl(Acl("O:SYD:NO_ACCESS_CONTROL"), true));
        Reject(() => RequireLocal("relative-fixture.exe"));
        Reject(() => RequireLocal(@"\\fixture\nonlocal\worker.exe"));
        RequireLocal(worker);
        Reject(() => { using var bounded = OpenBounded(worker, 1); });
        RequireExpectedPin(expected, expected);
        string wrong = (expected[0] == '0' ? "1" : "0") + expected[1..];
        Reject(() => RequireExpectedPin(wrong, expected));
        RequireWorkerContent(worker, expected);
        Reject(() => RequireWorkerContent(worker, wrong));
        var config = Fixture.Config() with { PhysicalAddress = "10.71.12.2", EnabledProtocols = ["openvpn"] };
        var publicFile = new CommunityWorkerPublicFile(@"C:\Fixture\public.crt", expected);
        var package = new CommunityWorkerPackage(@"C:\Fixture\openvpn.exe", expected, expected, expected, expected, expected);
        var plan = new WindowsOpenVpnProviderPlan(worker, expected, package, @"C:\Fixture\server.ovpn",
            "10.71.12.2:11194", 11194, new TapWindows6Binding(Guid.NewGuid(), @"ROOT\FIXTURE\0001", "020000000001"),
            publicFile, publicFile with { Path = @"C:\Fixture\public.crl" });
        var bytes = JsonSerializer.SerializeToUtf8Bytes(plan, ManagedNativeContract.Json);
        var planPin = Convert.ToHexString(SHA256.HashData(bytes));
        var read = WindowsOpenVpnProviderPlan.ReadPinned(bytes, planPin);
        _ = WindowsNativeOpenVpnTransport.ValidateBindings(config, read);
        Reject(() => WindowsOpenVpnProviderPlan.ReadPinned(bytes[..^1], planPin));
        Reject(() => WindowsNativeOpenVpnTransport.ValidateBindings(config, read with { ListenPort = 11195 }));
        Reject(() => WindowsNativeOpenVpnTransport.ValidateBindings(config with { PhysicalAddress = "10.71.12.3" }, read));
        Reject(() => WindowsNativeOpenVpnTransport.ValidateBindings(config, read with { Tap = read.Tap with { InterfaceId = Guid.Empty } }));
        Console.WriteLine("PASS serveur OpenVPN : DACL, chemins, empreintes, worker signé, inscription, écoute et GUID TAP.");
    }

    private static void RunIncompleteFixtures(string scratch)
    {
        static void Reject(Action action)
        {
            try { action(); }
            catch (Exception error) when (error is JsonException or IOException or InvalidDataException or CryptographicException) { return; }
            throw new InvalidOperationException("Un plan ou fichier Community partiel a été accepté.");
        }

        RequireLocal(scratch);
        string directory = Directory.CreateDirectory(Path.Combine(scratch, Guid.NewGuid().ToString("N"))).FullName;
        var image = new byte[] { 1, 2, 3 };
        string pin = Convert.ToHexString(SHA256.HashData(image));
        string executable = Path.Combine(directory, "openvpn.exe");
        File.WriteAllBytes(executable, image);
        var package = new CommunityWorkerPackage(executable, pin, pin, pin, pin, pin);
        foreach (string library in new[] { "libcrypto-3-x64.dll", "libssl-3-x64.dll", "libpkcs11-helper-1.dll" })
            File.WriteAllBytes(Path.Combine(directory, library), image);
        Reject(() => VerifyPackagePins(package));
        var lastDll = Path.Combine(directory, "vcruntime140.dll");
        File.WriteAllBytes(lastDll, Array.Empty<byte>());
        Reject(() => VerifyPackagePins(package));
        File.WriteAllBytes(lastDll, image);
        VerifyPackagePins(package);
        Reject(() => VerifyPackagePins(package with { OpensslCryptoSha256 = new('D', 64) }));

        CommunityWorkerPublicFile WritePublic(string name, string content)
        {
            string path = Path.Combine(directory, name);
            byte[] data = System.Text.Encoding.UTF8.GetBytes(content);
            File.WriteAllBytes(path, data);
            return new(path, Convert.ToHexString(SHA256.HashData(data)));
        }

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        using var authority = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
        var list = new CertificateRevocationListBuilder().Build(authority, 1, now.AddHours(1),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        var ca = WritePublic("ca.pem", authority.ExportCertificatePem());
        var crl = WritePublic("crl.pem", PemEncoding.WriteString("X509 CRL", list));
        VerifyCertificateFile(ca);
        VerifyCrlFile(crl);
        Reject(() => VerifyCertificateFile(ca with { Path = Path.Combine(directory, "missing.pem") }));
        Reject(() => VerifyCrlFile(WritePublic("empty.pem", "")));
        Reject(() => VerifyCertificateFile(ca with { Sha256 = new('D', 64) }));
        Reject(() => VerifyCertificateFile(WritePublic("truncated.pem", authority.ExportCertificatePem()[..^8])));
        Reject(() => VerifyCrlFile(WritePublic("bad-der.pem", PemEncoding.WriteString("X509 CRL", list[..^1]))));
        Reject(() => VerifyCrlFile(ca));

        var plan = new WindowsOpenVpnProviderPlan(Path.Combine(directory, "worker.exe"), pin, package,
            Path.Combine(directory, "server.ovpn"), "10.71.12.2:11194", 11194,
            new TapWindows6Binding(Guid.NewGuid(), @"ROOT\FIXTURE\0001", "020000000001"), ca, crl);
        _ = RequirePlan(plan);
        WindowsOpenVpnProviderPlan ReadFixture(JsonNode json)
        {
            byte[] data = JsonSerializer.SerializeToUtf8Bytes(json);
            return WindowsOpenVpnProviderPlan.ReadPinned(data, Convert.ToHexString(SHA256.HashData(data)));
        }
        foreach (string field in new[] { "tap", "package", "clientCa", "clientCrl" })
        {
            var json = JsonSerializer.SerializeToNode(plan, ManagedNativeContract.Json)!.AsObject();
            json[field] = null;
            Reject(() => RequirePlan(ReadFixture(json)));
            json.Remove(field);
            Reject(() => RequirePlan(ReadFixture(json)));
        }
        Reject(() => RequirePlan(plan with { Package = package with { Executable = null! } }));
        Reject(() => RequirePlan(plan with { ClientCa = ca with { Sha256 = null! } }));
        Reject(() => RequirePlan(plan with { ClientCrl = crl with { Path = null! } }));
        Console.WriteLine("PASS serveur Community : plans nuls ou incomplets, paquet partiel, empreintes et fichiers publics PEM incomplets.");
    }
}
