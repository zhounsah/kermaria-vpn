using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Storage.FileSystem;

namespace Kermaria.NativeVpn.Ras;

// Les handles sont acquis de la racine vers la feuille, sans partage DELETE,
// puis conservés jusqu'à la disparition confirmée de la connexion RAS.
internal sealed class RasProfileLease : IDisposable
{
    private readonly List<SafeFileHandle> directories = [];
    private FileStream? phonebook;

    internal static RasProfileLease Open(RasConfiguration c, CancellationToken token)
    {
        var lease = new RasProfileLease();
        try
        {
            string path = Path.GetFullPath(c.PhonebookPath);
            string? dir = Path.GetDirectoryName(path);
            var chain = new Stack<string>();
            while (dir is not null) { chain.Push(dir); dir = Path.GetDirectoryName(dir); }
            while (chain.TryPop(out var component))
            {
                token.ThrowIfCancellationRequested();
                var handle = PInvoke.CreateFile(component, 0, FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE,
                    null, FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_OPEN_REPARSE_POINT, null!);
                if (handle.IsInvalid) { handle.Dispose(); throw new IOException("Impossible de verrouiller un ancêtre du PBK."); }
                lease.directories.Add(handle);
                if ((File.GetAttributes(component) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Point de réanalyse interdit dans le chemin du PBK.");
            }
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Point de réanalyse interdit pour le PBK.");
            lease.phonebook = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (c.Protocol == RasVpnProtocol.L2tp) VerifyNoDisableIpsec(lease.phonebook);
            var validation = new RasProfileValidator().Validate(c, token);
            if (validation.Code != RasValidationCode.EntryFieldsMatch)
                throw new InvalidOperationException($"Profil RAS refusé : {validation.Code} ({validation.NativeError}).");
            return lease;
        }
        catch { lease.Dispose(); throw; }
    }

    internal static void VerifyNoDisableIpsec(Stream stream)
    {
        if (stream.Length is <= 0 or > 1024 * 1024) throw new InvalidDataException("Taille du PBK invalide.");
        stream.Position = 0;
        using var reader = new StreamReader(stream, System.Text.Encoding.Latin1, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Contains('\0')) throw new InvalidDataException("Encodage PBK ambigu.");
            string trimmed = line.Trim();
            if (trimmed.StartsWith(';') || trimmed.StartsWith('#')) continue;
            int equals = trimmed.IndexOf('=');
            if (equals < 0) continue;
            if (trimmed[..equals].Trim().Equals("DisableIPSec", StringComparison.OrdinalIgnoreCase) &&
                trimmed[(equals + 1)..].Trim() != "0")
                throw new InvalidDataException("DisableIPSec interdit.");
        }
        stream.Position = 0;
    }

    public void Dispose()
    {
        phonebook?.Dispose();
        phonebook = null;
        for (int i = directories.Count - 1; i >= 0; i--) directories[i].Dispose();
        directories.Clear();
    }
}
