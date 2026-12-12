using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.NetworkAccess;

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
            if (!OperatingSystem.IsWindows() || args is not [_, _, _] || !ManagedNativeContract.Hash(args[2]))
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
            if (plan.Tap is null) throw new InvalidDataException();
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

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                role = "server", verdict = "PASS_LOCAL_PROVISIONING", workerSha256 = args[2].ToUpperInvariant(),
                privateWorker = true, protectedRegistration = true, protectedServerProfile = true, nativeSessionQualified = false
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

    private static void RequireLocal(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException();
        var chain = new Stack<string>();
        for (var item = new DirectoryInfo(Path.GetFullPath(path)); item is not null; item = item.Parent)
            chain.Push(item.FullName);
        foreach (var item in chain)
            if ((File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException();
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
}
