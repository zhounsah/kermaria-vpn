using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Kermaria.NativeGateway.Host;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

internal static class ServerUninstall
{
    private const uint AfUnix = 0x80000023;
    private sealed record Journal(string Root, Guid Product, bool DataPresent, OwnedServerUninstallServices.Snapshot Services,
        string[] WfpDirectories);

    private static string CommonData => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    private static string DataRoot => Path.Combine(CommonData, "KermariaVPN", "Server");
    private static string JournalPath(Guid product) => Path.Combine(CommonData, "Kermaria VPN Installer", "remove-" + product.ToString("N") + ".json");

    internal static void Prepare(string root, Guid product)
    {
        RequireSystem();
        RequireRegisteredInstallation(root, product);
        var services = OwnedServerUninstallServices.Preflight(root, includeManagement: true);
        var wfp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectRoot(root, confidential: false, remove: false, wfp);
        bool dataPresent = InspectRoot(DataRoot, confidential: true, remove: false, wfp);
        ServerOwnedWindowsResources.Check(root, DataRoot);
        string path = JournalPath(product);
        StorageSecurity.EnsurePrivateDirectory(Path.GetDirectoryName(path)!, machineOwned: true);
        using (var file = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.FullControl,
                   FileShare.None, 4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity()))
        {
            JsonSerializer.Serialize(file, new Journal(root, product, dataPresent, services, wfp.ToArray()));
            file.Flush(true);
        }
        RequireSuccess(OwnedServerUninstallServices.StopOnly(root, services));
    }

    internal static void Restore(string root, Guid product)
    {
        RequireSystem();
        if (!File.Exists(JournalPath(product))) return;
        var journal = ReadJournal(root, product);
        RequireSuccess(OwnedServerUninstallServices.RestoreRunning(root, journal.Services));
        ClearJournal(product);
    }

    internal static void Commit(string root, Guid product)
    {
        RequireSystem();
        var journal = ReadJournal(root, product);
        var wfp = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool present = InspectRoot(DataRoot, confidential: true, remove: false, wfp);
        if (present && !journal.DataPresent)
            throw new InvalidDataException("Le dossier de données serveur est apparu pendant la désinstallation.");
        InspectRoot(root, confidential: false, remove: false, wfp);
        if (!wfp.SetEquals(journal.WfpDirectories))
            throw new InvalidDataException("L'inventaire des états WFP a changé pendant la désinstallation.");
        RequireSuccess(OwnedServerUninstallServices.StopAndDelete(root, journal.Services));
        foreach (string stateDirectory in wfp)
            NativeGatewayMsiCleanup.VerifyOrPurge(stateDirectory, purge: true);
        ServerOwnedWindowsResources.Remove(root, DataRoot);
        if (present) InspectRoot(DataRoot, confidential: true, remove: true, wfp);
        InspectRoot(root, confidential: false, remove: true, wfp);
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        machine.DeleteSubKeyTree(@"Software\Kermaria VPN\Server", throwOnMissingSubKey: false);
        ClearJournal(product);
        RemoveEmpty(Path.GetDirectoryName(DataRoot)!);
        string programParent = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Kermaria VPN");
        if (ExplicitServiceGuard.SamePath(root, Path.Combine(programParent, "Server"))) RemoveEmpty(programParent);
    }

    private static bool InspectRoot(string path, bool confidential, bool remove, HashSet<string> wfp)
    {
        if (!Path.Exists(path)) return false;
        StorageSecurity.Verify(path, confidential);
        InspectDirectory(new DirectoryInfo(path), remove, wfp);
        return true;
    }

    private static void InspectDirectory(DirectoryInfo directory, bool remove, HashSet<string> wfp)
    {
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Dossier de données serveur redirigé.");
        var entries = directory.GetFileSystemInfos();
        if (entries.Any(item => item.Name is "host-wfp-intent.json" or "host-wfp-receipt.json"))
        {
            if (remove && !wfp.Contains(directory.FullName))
                throw new InvalidDataException("Un nouvel état WFP est apparu pendant la désinstallation.");
            if (!remove && wfp.Add(directory.FullName))
                NativeGatewayMsiCleanup.VerifyOrPurge(directory.FullName, purge: false);
        }
        foreach (var item in entries)
        {
            if ((item.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                if (item is DirectoryInfo || ReparseTag(item.FullName) != AfUnix)
                    throw new InvalidDataException("Élément redirigé dans le dossier de données serveur.");
                if (remove) File.Delete(item.FullName);
            }
            else if (item is DirectoryInfo subdirectory)
            {
                InspectDirectory(subdirectory, remove, wfp);
            }
            else if (remove)
            {
                if ((item.Attributes & FileAttributes.ReadOnly) != 0)
                    item.Attributes &= ~FileAttributes.ReadOnly;
                item.Delete();
            }
        }
        if (remove) directory.Delete();
    }

    private static uint ReparseTag(string path)
    {
        const uint openExisting = 3, openReparsePoint = 0x00200000, shareEverything = 7;
        using var handle = CreateFileW(path, 0, shareEverything, IntPtr.Zero, openExisting, openReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid || !GetFileInformationByHandleEx(handle, 9, out var info, (uint)Marshal.SizeOf<AttributeTag>()))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return info.ReparseTag;
    }

    private static Journal ReadJournal(string root, Guid product)
    {
        string path = JournalPath(product);
        StorageSecurity.Verify(path, confidential: true);
        using var file = File.OpenRead(path);
        if (file.Length is < 1 or > 65536) throw new InvalidDataException("Journal de désinstallation invalide.");
        var journal = JsonSerializer.Deserialize<Journal>(file);
        if (journal is null || journal.Product != product || !ExplicitServiceGuard.SamePath(journal.Root, root) ||
            journal.Services is null || journal.WfpDirectories is null)
            throw new InvalidDataException("Journal d'une autre désinstallation.");
        return journal;
    }

    private static void RequireSuccess(IEnumerable<OwnedServerUninstallServices.ServiceResult> results)
    {
        if (results.FirstOrDefault(entry => entry.Outcome == "Failed") is { } failure)
            throw new InvalidOperationException($"{failure.Name} : {failure.Reason}");
    }

    private static void ClearJournal(Guid product)
    {
        string path = JournalPath(product);
        File.Delete(path);
        RemoveEmpty(Path.GetDirectoryName(path)!);
    }

    private static void RemoveEmpty(string path)
    {
        var directory = new DirectoryInfo(path);
        if (directory.Exists && (directory.Attributes & FileAttributes.ReparsePoint) == 0 &&
            !directory.EnumerateFileSystemInfos().Any()) directory.Delete();
    }

    private static void RequireSystem()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException("La désinstallation serveur exige LocalSystem.");
    }

    private static void RequireRegisteredInstallation(string root, Guid product)
    {
        const string setupComponent = "{87239DCA-7CEF-449A-BA4C-4AF9477F902A}";
        var path = new StringBuilder(32768);
        uint length = (uint)path.Capacity;
        int state = MsiGetComponentPathW(product.ToString("B"), setupComponent, path, ref length);
        string setup = Path.Combine(root, "setup", "Kermaria.Server.Setup.exe");
        if (state != 3 || !Path.IsPathFullyQualified(path.ToString()) || !ExplicitServiceGuard.SamePath(path.ToString(), setup))
            throw new InvalidDataException("Le dossier ne correspond pas au composant serveur enregistré par Windows Installer.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTag { public uint Attributes; public uint ReparseTag; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation,
        uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass, out AttributeTag value, uint size);
    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int MsiGetComponentPathW(string product, string component, StringBuilder path, ref uint length);
}
