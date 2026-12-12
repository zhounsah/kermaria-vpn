using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

// The directory must already be protected by the machine profile provisioner.
// The exclusive lock is held for the service lifetime.
internal sealed class ProtectedNetworkJournal : INetworkJournal, IDisposable
{
    private readonly string path;
    private readonly DirectoryInfo directory;
    private readonly FileStream journalLock;
    private static readonly JsonSerializerOptions Options = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16
    };

    internal ProtectedNetworkJournal(string directoryPath, string name = "network-changes")
    {
        if (name is not ("network-changes" or "password-network-dns") ||
            !OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(directoryPath) ||
            directoryPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(directoryPath)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Répertoire du journal non local");
        directory = new DirectoryInfo(Path.GetFullPath(directoryPath));
        PilotProfilesLab.CheckDirectory(directory);
        path = Path.Combine(directory.FullName, name + ".json");
        var lockPath = Path.Combine(directory.FullName, name + ".lock");
        CheckFileIfPresent(lockPath);
        journalLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None,
            4096, FileOptions.WriteThrough);
        try { CheckFileIfPresent(lockPath); }
        catch { journalLock.Dispose(); throw; }
    }

    private void CheckFileIfPresent(string filePath)
    {
        var file = new FileInfo(filePath);
        if (!file.Exists) return;
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Journal redirigé");
        PilotProfilesLab.CheckAcl(file.GetAccessControl());
    }

    public NetworkJournal? Read()
    {
        PilotProfilesLab.CheckDirectory(directory);
        CheckFileIfPresent(path);
        if (!File.Exists(path)) return null;
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 131072) throw new InvalidDataException("Taille du journal invalide");
        using var json = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 16 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        return json.Deserialize<NetworkJournal>(Options) ?? throw new InvalidDataException("Journal réseau vide");
    }

    public void Save(NetworkJournal entry)
    {
        PilotProfilesLab.CheckDirectory(directory);
        CheckFileIfPresent(path);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(entry, Options);
        if (bytes.Length > 131072) throw new InvalidDataException("Journal réseau trop volumineux");
        string temporary = Path.Combine(directory.FullName, ".network-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                4096, FileOptions.WriteThrough))
            { stream.Write(bytes); stream.Flush(flushToDisk: true); }
            CheckFileIfPresent(temporary);
            File.Move(temporary, path, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    public void Clear()
    {
        PilotProfilesLab.CheckDirectory(directory);
        CheckFileIfPresent(path);
        File.Delete(path);
    }

    public void Dispose() => journalLock.Dispose();
}
