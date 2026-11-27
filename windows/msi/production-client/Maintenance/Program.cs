using System.Runtime.InteropServices;
using System.Management;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.Win32;

return ClientMsiMaintenance.Run(args);

internal static class ClientMsiMaintenance
{
    private const string Family = "{D708401E-830A-47A6-B8F0-C0B74B3935B4}";
    private static readonly string[] LocalConfiguration = ["profiles.json", "imported-profiles", "service-runtime.json"];
    private static string DataRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "Client");
    private static readonly (string Component, string Path)[] Components =
    [
        ("{806AF8EE-C3FA-504F-B2B4-8F995174BD49}", @"host\Kermaria.ServiceHost.exe"),
        ("{C3E3C7CB-B52B-5F27-B04B-08B6A852ED24}", @"service\Kermaria.Agent.exe"),
        ("{C9D193FA-577D-5DAB-BD94-DA2D90647432}", @"updater\Kermaria.Update.Service.exe")
    ];
    private static readonly (string Name, int ComponentIndex, string[] Arguments)[] Services =
    [
        ("KermariaVpnClientService", 0, ["--role", "supervisor"]),
        ("KermariaVpnClientPolicy", 0, ["--role", "policy"]),
        ("KermariaVpnClientTrayManager", 0, ["--role", "tray"]),
        ("KermariaVpnClientTunnel", 1, ["--service-tunnel"]),
        ("KermariaVpnClientUpdater", 2, ["--service-updater"])
    ];

    internal static int Run(string[] args)
    {
        try
        {
            if (args is ["preflight", var installPath, var previousProduct, var version])
                CheckUpgrade(installPath, previousProduct, version);
            else if (args is [var accessCommand, var accessProduct, var sid] && Guid.TryParseExact(accessProduct, "B", out var accessCode) &&
                accessCode != Guid.Empty && accessCommand is "authorize" or "undo-access" or "commit-access")
                ChangeInstallerAccess(accessCommand, accessCode, sid);
            else if (args is [var command, var product, var userSid] && Guid.TryParseExact(product, "B", out var productCode) &&
                productCode != Guid.Empty && command is "reset" or "restore" or "commit")
                ChangeConfiguration(command, productCode, userSid);
            else throw new InvalidDataException("Unrecognized client MSI maintenance action.");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }

    private static void CheckUpgrade(string installPath, string previousProduct, string version)
    {
        if (!Guid.TryParseExact(previousProduct, "B", out var previous) || previous == Guid.Empty ||
            !Version.TryParse(version, out var nextVersion))
            throw new InvalidDataException("A single prior installation is required.");
        var code = new StringBuilder(39);
        if (MsiEnumRelatedProducts(Family, 0, 0, code) != 0 || !Guid.TryParseExact(code.ToString(), "B", out var installed) ||
            installed != previous || MsiQueryProductState(previousProduct) != 5 ||
            MsiEnumRelatedProducts(Family, 0, 1, new StringBuilder(39)) != 259 ||
            ProductProperty(previousProduct, "AssignmentType") != "1" ||
            !Version.TryParse(ProductProperty(previousProduct, "VersionString"), out var installedVersion) || installedVersion >= nextVersion)
            throw new InvalidDataException("The prior Windows Installer product or version could not be verified.");
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installPath));
        if (!Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal) || root == Path.GetPathRoot(root))
            throw new InvalidDataException("The installed client requires a local directory.");
        foreach (var (component, path) in Components)
        {
            var componentPath = new StringBuilder(1024);
            uint length = (uint)componentPath.Capacity;
            string expected = Path.Combine(root, path);
            if (MsiGetComponentPath(previousProduct, component, componentPath, ref length) != 3 ||
                !string.Equals(componentPath.ToString(), expected, StringComparison.OrdinalIgnoreCase) || !File.Exists(expected))
                throw new InvalidDataException("The previous MSI components do not belong to the upgrade location.");
            RejectRedirectedPath(expected);
        }
        foreach (var (service, index, arguments) in Services)
        {
            using var key = OpenServiceKey(service);
            if (key is null) continue;
            if (key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string command ||
                !string.Equals(key.GetValue("ObjectName") as string, "LocalSystem", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("A client service has an unrecognized configuration.");
            string[] parts = Arguments(command);
            if (!string.Equals(parts[0], Path.Combine(root, Components[index].Path), StringComparison.OrdinalIgnoreCase) ||
                !parts.Skip(1).SequenceEqual(arguments, StringComparer.OrdinalIgnoreCase))
                throw new InvalidDataException("A client service belongs to another installation.");
        }
    }

    private static string ProductProperty(string product, string property)
    {
        var value = new StringBuilder(256);
        uint length = (uint)value.Capacity;
        if (MsiGetProductInfo(product, property, value, ref length) != 0)
            throw new InvalidDataException("Installed product properties unavailable.");
        return value.ToString();
    }

    private static void RejectRedirectedPath(string path)
    {
        for (string? current = path; current is not null; current = Path.GetDirectoryName(current))
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Redirected installation or configuration path refused.");
    }

    private static RegistryKey? OpenServiceKey(string name) =>
        Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);

    private static void ChangeConfiguration(string command, Guid product, string userSid)
    {
        RequireSystem();
        string root = DataRoot;
        var rootAttributes = AttributesIfPresent(root);
        if (rootAttributes is { } attributes)
        {
            if (!attributes.HasFlag(FileAttributes.Directory)) throw new InvalidDataException("Invalid client data directory.");
            RejectRedirectedPath(root);
            StorageSecurity.Verify(root, confidential: false);
        }
        string staged = Path.Combine(root, ".msi-config-reset-" + product.ToString("N"));
        string savedConnections = Path.Combine(staged, "ethernet-connections.json");
        switch (command)
        {
            case "reset":
            {
                foreach (var (service, _, _) in Services)
                {
                    using var key = OpenServiceKey(service);
                    if (key is null) continue;
                    using var controller = new ServiceController(service);
                    if (controller.Status != ServiceControllerStatus.Stopped)
                        throw new InvalidOperationException("Stop the VPN services before resetting the local configuration.");
                }
                if (rootAttributes is not null && Directory.EnumerateFileSystemEntries(root, ".msi-config-reset-*").Any())
                    throw new InvalidOperationException("A previous configuration reset requires Windows Installer recovery.");
                var entries = ConfigurationEntries(root).ToArray();
                using var registry = EthernetConnectionReset.Open(userSid);
                var remembered = EthernetConnectionReset.Read(registry);
                if (entries.Length == 0 && remembered.Length == 0) return;
                if (rootAttributes is null) StorageSecurity.EnsurePrivateDirectory(root, machineOwned: true);
                StorageSecurity.EnsurePrivateDirectory(staged, machineOwned: true);
                if (remembered.Length != 0)
                    WritePrivateFile(savedConnections, JsonSerializer.SerializeToUtf8Bytes(
                        new EthernetConnectionReset.Snapshot(userSid, remembered)));
                foreach (string entry in entries) Move(entry, Path.Combine(staged, Path.GetFileName(entry)));
                if (registry is not null) EthernetConnectionReset.Remove(registry, remembered);
                break;
            }
            case "restore":
            case "commit":
                if (AttributesIfPresent(staged) is null) return;
                StorageSecurity.Verify(staged, confidential: true);
                var backup = ConfigurationEntries(staged).ToArray();
                var registryBackup = AttributesIfPresent(savedConnections) is null ? null :
                    EthernetConnectionReset.ReadSnapshot(savedConnections, userSid);
                if (Directory.EnumerateFileSystemEntries(staged).Count() != backup.Length + (registryBackup is null ? 0 : 1))
                    throw new InvalidDataException("Unexpected entries in the transactional backup.");
                foreach (string entry in backup)
                {
                    if (command == "restore") Move(entry, Path.Combine(root, Path.GetFileName(entry)));
                    else if (Directory.Exists(entry)) Directory.Delete(entry, recursive: true);
                    else File.Delete(entry);
                }
                if (registryBackup is not null)
                {
                    if (command == "restore") EthernetConnectionReset.Restore(registryBackup);
                    File.Delete(savedConnections);
                }
                Directory.Delete(staged, recursive: false);
                break;
            default: throw new InvalidDataException("Unrecognized client configuration action.");
        }
    }

    private static void RequireSystem()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true)
            throw new InvalidOperationException("Windows Installer system context required.");
    }

    private static void ChangeInstallerAccess(string command, Guid product, string value)
    {
        RequireSystem();
        var sid = new SecurityIdentifier(value);
        if (sid.Value != value || sid.AccountDomainSid is null)
            throw new InvalidDataException("A Windows user account is required.");
        string root = DataRoot;
        string authorization = Path.Combine(root, "client-access.json");
        string journal = Path.Combine(root, ".msi-client-access-" + product.ToString("N") + ".json");
        if (command == "authorize")
        {
            StorageSecurity.EnsurePrivateDirectory(root, machineOwned: true);
            if (AttributesIfPresent(authorization) is { } existing)
            {
                if (existing.HasFlag(FileAttributes.Directory)) throw new InvalidDataException("Invalid client authorization file.");
                StorageSecurity.Verify(authorization, confidential: false);
                if (AttributesIfPresent(journal) is { } stale)
                {
                    if (stale.HasFlag(FileAttributes.Directory)) throw new InvalidDataException("Invalid client authorization journal.");
                    StorageSecurity.Verify(journal, confidential: true);
                    File.Delete(journal);
                }
                return;
            }
            if (AttributesIfPresent(journal) is not null)
                throw new InvalidDataException("A previous client authorization operation requires recovery.");
            byte[] contents = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = "kermaria-client-control-v1", machineUuid = ReadMachineUuid(), allowedUserSids = new[] { sid.Value }
            });
            WritePrivateFile(journal, contents);
            string temporary = authorization + "." + Guid.NewGuid().ToString("N") + ".pending";
            try
            {
                WritePrivateFile(temporary, contents);
                File.Move(temporary, authorization);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
            return;
        }
        if (AttributesIfPresent(journal) is not { } backup) return;
        if (backup.HasFlag(FileAttributes.Directory)) throw new InvalidDataException("Invalid client authorization journal.");
        StorageSecurity.Verify(journal, confidential: true);
        if (command == "undo-access" && AttributesIfPresent(authorization) is { } attributes)
        {
            if (attributes.HasFlag(FileAttributes.Directory)) throw new InvalidDataException("Invalid client authorization file.");
            StorageSecurity.Verify(authorization, confidential: true);
            var saved = new FileInfo(journal);
            var current = new FileInfo(authorization);
            if (saved.Length is < 1 or > 32768 || current.Length != saved.Length ||
                !File.ReadAllBytes(authorization).AsSpan().SequenceEqual(File.ReadAllBytes(journal)))
                throw new InvalidDataException("The client authorization changed during installation.");
            // Roll back only the authorization created by this MSI operation.
            File.Delete(authorization);
        }
        File.Delete(journal);
    }

    private static Guid ReadMachineUuid()
    {
        using var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct");
        using var products = query.Get();
        var ids = products.Cast<ManagementObject>().Select(product =>
            Guid.TryParse(product["UUID"] as string, out var id) ? id : Guid.Empty).Take(2).ToArray();
        if (ids.Length != 1 || ids[0] == Guid.Empty)
            throw new InvalidDataException("The machine identity could not be determined.");
        return ids[0];
    }

    private static void WritePrivateFile(string path, byte[] contents)
    {
        using var stream = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl, FileShare.None,
            4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());
        stream.Write(contents);
        stream.Flush(flushToDisk: true);
    }

    private static IEnumerable<string> ConfigurationEntries(string root)
    {
        foreach (string name in LocalConfiguration)
        {
            string path = Path.Combine(root, name);
            if (AttributesIfPresent(path) is not { } attributes) continue;
            if (attributes.HasFlag(FileAttributes.Directory) != (name == "imported-profiles"))
                throw new InvalidDataException("Unexpected local configuration entry type.");
            ValidateTree(path, attributes);
            yield return path;
        }
    }

    private static void ValidateTree(string path, FileAttributes attributes)
    {
        if (attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Redirected configuration entry refused.");
        StorageSecurity.Verify(path, confidential: false);
        if (attributes.HasFlag(FileAttributes.Directory))
            foreach (string entry in Directory.EnumerateFileSystemEntries(path))
                ValidateTree(entry, File.GetAttributes(entry));
    }

    private static FileAttributes? AttributesIfPresent(string path)
    {
        try { return File.GetAttributes(path); }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return null; }
    }

    private static void Move(string from, string to)
    {
        if (AttributesIfPresent(to) is not null) throw new InvalidDataException("The destination configuration has changed.");
        if (Directory.Exists(from)) Directory.Move(from, to);
        else File.Move(from, to);
    }

    private static string[] Arguments(string command)
    {
        IntPtr argv = CommandLineToArgvW(command, out int count);
        if (argv == IntPtr.Zero) throw new InvalidDataException("Invalid Windows service command.");
        try
        {
            if (count is < 1 or > 8) throw new InvalidDataException("Unexpected Windows service arguments.");
            return Enumerable.Range(0, count).Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, i * IntPtr.Size))
                ?? throw new InvalidDataException("Invalid Windows service argument.")).ToArray();
        }
        finally { _ = LocalFree(argv); }
    }

    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiEnumRelatedProducts(string upgrade, uint reserved, uint index, StringBuilder product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern int MsiQueryProductState(string product);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern uint MsiGetProductInfo(string product, string property, StringBuilder value, ref uint length);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] private static extern int MsiGetComponentPath(string product, string component, StringBuilder path, ref uint length);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern IntPtr CommandLineToArgvW(string command, out int count);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
}
