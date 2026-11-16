using System.Security.Principal;
using System.Text;

namespace Kermaria.Agent;

// A protected durable gate survives a service restart and blocks new connections.
internal static class L3ActiveMaintenance
{
    private const string Name = "update-maintenance.v1";
    private const string Content = "KERMARIA-L3-ACTIVE-MAINTENANCE-1\n";
    private static string PathName => Path.Combine(L3ActiveProfiles.DirectoryPath, Name);
    private static void DirectoryCheck()
    {
        var dir = new DirectoryInfo(L3ActiveProfiles.DirectoryPath);
        PilotProfilesLab.CheckDirectory(dir);
        L3ServiceLab.RequireDacl(dir.GetAccessControl());
    }
    internal static bool IsBlocked()
    {
        if (L3ActiveProfiles.CanonicalService && !Directory.Exists(L3ActiveProfiles.DirectoryPath) && !File.Exists(L3ActiveProfiles.DirectoryPath)) return false;
        DirectoryCheck();
        var file = new FileInfo(PathName);
        if (!file.Exists) return false;
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Marqueur de maintenance redirigé");
        PilotProfilesLab.CheckAcl(file.GetAccessControl()); L3ServiceLab.RequireDacl(file.GetAccessControl());
        using var input = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length != Encoding.UTF8.GetByteCount(Content)) throw new InvalidDataException("Marqueur de maintenance invalide");
        using var reader = new StreamReader(input, new UTF8Encoding(false, true));
        if (reader.ReadToEnd() != Content) throw new InvalidDataException("Marqueur de maintenance invalide");
        return true;
    }
    internal static void Enter()
    {
        DirectoryCheck();
        if (IsBlocked()) return;
        using (var output = new FileStream(PathName, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { output.Write(Encoding.UTF8.GetBytes(Content)); output.Flush(true); }
        if (!IsBlocked()) throw new InvalidDataException("Maintenance non confirmée");
    }
    internal static void Exit()
    {
        if (!IsBlocked()) throw new InvalidDataException("Maintenance absente");
        File.Delete(PathName);
        if (File.Exists(PathName)) throw new IOException("Maintenance non levée");
    }
}
