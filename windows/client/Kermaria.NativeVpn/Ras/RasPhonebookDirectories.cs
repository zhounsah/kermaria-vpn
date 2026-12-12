using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Storage.FileSystem;

namespace Kermaria.NativeVpn.Ras;

// RAS reopens the phonebook by name. Hold each parent from the volume down,
// without delete sharing, for the entire lifetime of the phonebook handle.
internal sealed class RasPhonebookDirectories : IDisposable
{
    private readonly List<SafeFileHandle> directories = [];

    internal static RasPhonebookDirectories Open(string path, CancellationToken token)
    {
        var lease = new RasPhonebookDirectories();
        try
        {
            string? dir = Path.GetDirectoryName(path);
            var chain = new Stack<string>();
            while (dir is not null) { chain.Push(dir); dir = Path.GetDirectoryName(dir); }
            while (chain.TryPop(out var component))
            {
                token.ThrowIfCancellationRequested();
                // A metadata-only handle does not participate in Windows share checks.
                const uint traverse = 0x20; // FILE_TRAVERSE
                var handle = PInvoke.CreateFile(component, traverse, FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE,
                    null, FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OPEN_REPARSE_POINT, null!);
                if (handle.IsInvalid) { handle.Dispose(); throw new IOException("Impossible de verrouiller un ancêtre du PBK."); }
                lease.directories.Add(handle);
                if ((File.GetAttributes(component) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Point de réanalyse interdit dans le chemin du PBK.");
            }
            return lease;
        }
        catch { lease.Dispose(); throw; }
    }

    public void Dispose()
    {
        for (int i = directories.Count - 1; i >= 0; i--) directories[i].Dispose();
        directories.Clear();
    }
}
