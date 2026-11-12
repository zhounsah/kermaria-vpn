using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

internal sealed class PeerFiles(string directory)
{
    private const string Root = @"C:\LAB_ONLY\speed8-tunnel-20261112";
    private string Peer => Path.Combine(directory, "peer-public.txt");
    private string Public => Path.Combine(directory, "public.json");
    private string Stop => Path.Combine(directory, "stop.marker");

    internal static string ValidatePath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || !string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetFileName(path), "peer-public.txt", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Chemin canonique peer-public.txt requis.");
        string parent = Path.GetDirectoryName(path)!;
        if (!parent.Equals(Root, StringComparison.OrdinalIgnoreCase) &&
            !parent.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Chemin hors laboratoire.");
        return parent;
    }

    internal static PeerFiles OpenProtected(string path)
    {
        if (!OperatingSystem.IsWindows() || WindowsIdentity.GetCurrent().User?.Value != "S-1-5-18")
            throw new UnauthorizedAccessException("Mode fichier réservé à SYSTEM.");
        string parent = ValidatePath(path);
        string current = @"C:\LAB_ONLY";
        CheckDirectory(current);
        foreach (var part in Path.GetRelativePath(current, parent).Split(Path.DirectorySeparatorChar))
        {
            current = Path.Combine(current, part);
            CheckDirectory(current);
        }
        var files = new PeerFiles(parent);
        if (File.Exists(files.Peer) || File.Exists(files.Public) || File.Exists(files.Stop))
            throw new IOException("Fichier de synchronisation déjà présent.");
        return files;
    }

    private static void CheckDirectory(string path)
    {
        var info = new DirectoryInfo(path);
        if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException("Répertoire absent ou point de réanalyse.");
        var acl = info.GetAccessControl();
        if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner))
            throw new UnauthorizedAccessException("Propriétaire du répertoire non fiable.");
        const FileSystemRights dangerous = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & dangerous) != 0 &&
                !Trusted((SecurityIdentifier)rule.IdentityReference))
                throw new UnauthorizedAccessException("ACL du répertoire non fiable.");
    }

    private static bool Trusted(SecurityIdentifier sid) => sid.Value is "S-1-5-18" or "S-1-5-32-544" or "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    internal void WritePublic(byte[] publicKey, string role)
    {
        using var output = new FileStream(Public, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        JsonSerializer.Serialize(output, new { schema = "kvp-speed8-wireguard-public-v1", role, public_key = Convert.ToBase64String(publicKey) });
        output.Flush(true);
    }

    internal async Task<string> WaitForPeerAsync(CancellationToken stop)
    {
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            if (File.Exists(Peer))
            {
                if ((File.GetAttributes(Peer) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier pair non fiable.");
                using var input = new FileStream(Peer, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length is < 44 or > 48) throw new InvalidDataException("Taille de clé publique invalide.");
                using var reader = new StreamReader(input, Encoding.ASCII, detectEncodingFromByteOrderMarks: false);
                return (await reader.ReadToEndAsync(stop)).TrimEnd('\r', '\n');
            }
            await Task.Delay(250, stop);
        }
    }

    internal async Task MonitorStopAsync(CancellationTokenSource deadline, CancellationToken stop)
    {
        try
        {
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                if (File.Exists(Stop))
                {
                    if ((File.GetAttributes(Stop) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Marqueur non fiable.");
                    Bench.Log("stop_requested", new { });
                    await deadline.CancelAsync();
                    return;
                }
                await Task.Delay(250, stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception error)
        {
            Bench.Log("stop_monitor_error", new { type = error.GetType().Name });
            await deadline.CancelAsync();
        }
    }

    internal static async Task TestAsync()
    {
        if (ValidatePath(@"C:\LAB_ONLY\speed8-tunnel-20261112\peer-public.txt") != Root) throw new Exception("Chemin du banc refusé.");
        try { ValidatePath(@"C:\LAB_ONLY\speed8-tunnel-20261112-other\peer-public.txt"); throw new Exception("Chemin hors banc accepté."); }
        catch (UnauthorizedAccessException) { }
        string directory = Path.Combine(AppContext.BaseDirectory, "fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var files = new PeerFiles(directory);
            byte[] key = Enumerable.Repeat((byte)2, 32).ToArray();
            files.WritePublic(key, "fixture");
            try { files.WritePublic(key, "fixture"); throw new Exception("Fichier public écrasé."); }
            catch (IOException) { }
            using (var json = JsonDocument.Parse(await File.ReadAllTextAsync(files.Public)))
                if (json.RootElement.GetProperty("public_key").GetString() != Convert.ToBase64String(key)) throw new Exception("Clé publique non enregistrée.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            var waiting = files.WaitForPeerAsync(timeout.Token);
            await File.WriteAllTextAsync(files.Peer, Convert.ToBase64String(key) + "\r\n");
            if (await waiting != Convert.ToBase64String(key)) throw new Exception("Lecture de clé publique invalide.");
            using var stop = new CancellationTokenSource();
            using var watcher = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            var monitoring = files.MonitorStopAsync(stop, watcher.Token);
            await File.WriteAllTextAsync(files.Stop, "stop");
            await monitoring;
            if (!stop.IsCancellationRequested) throw new Exception("Marqueur d'arrêt ignoré.");
            string missing = Path.Combine(directory, "missing");
            Directory.CreateDirectory(missing);
            using var shortTimeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            try { await new PeerFiles(missing).WaitForPeerAsync(shortTimeout.Token); throw new Exception("Attente non bornée."); }
            catch (OperationCanceledException) when (shortTimeout.IsCancellationRequested) { }
            Console.WriteLine("PASS : échange de clé publique et marqueur d'arrêt sur fixtures locales.");
        }
        finally { Directory.Delete(directory, true); }
    }
}
