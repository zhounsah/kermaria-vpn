using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Update;

// One instance holds the exclusive lock until disposed; no automatic initialization.
public sealed class ReplayJournal : IDisposable
{
    private readonly string directory, statePath, binding;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly FileStream journalLock;
    private readonly object sync = new();
    private bool disposed;

    public ReplayJournal(string directory, string binding) : this(directory, binding, ProtectedDirectory.Check, ProtectedDirectory.CheckFile, false) { }

    public static void Provision(string directory, string binding) =>
        new ReplayJournal(directory, binding, ProtectedDirectory.Check, ProtectedDirectory.CheckFile, true).Dispose();

    internal ReplayJournal(string directory, string binding, Action<string> checkDirectory, Action<string> checkFile, bool provision)
    {
        if (binding.Length != 64 || !binding.All(Uri.IsHexDigit)) throw new InvalidDataException("Liaison du journal invalide");
        this.binding = binding.ToUpperInvariant();
        this.directory = Path.GetFullPath(directory);
        this.checkDirectory = checkDirectory; this.checkFile = checkFile;
        checkDirectory(this.directory);
        statePath = Path.Combine(this.directory, "update-replay.v1");
        var lockPath = Path.Combine(this.directory, "update-replay.lock");
        if (File.Exists(lockPath)) checkFile(lockPath);
        journalLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try
        {
            checkFile(lockPath);
            if (provision)
            {
                using var state = new FileStream(statePath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
                var bytes = Encode(new ReplayState(0, "", "")); state.Write(bytes); state.Flush(true);
                checkFile(statePath);
            }
            _ = Read();
        }
        catch { journalLock.Dispose(); throw; }
    }

    public static string Binding(string clientId, Uri origin, ReadOnlySpan<byte> metadataPublicKey)
    {
        if (string.IsNullOrWhiteSpace(clientId) || clientId.Contains('\n') || !origin.IsAbsoluteUri ||
            origin.Scheme != Uri.UriSchemeHttps || origin.AbsolutePath != "/" || origin.UserInfo.Length != 0 ||
            origin.Query.Length != 0 || origin.Fragment.Length != 0 || metadataPublicKey.IsEmpty)
            throw new InvalidDataException("Identité de journal invalide");
        var prefix = Encoding.UTF8.GetBytes("KVP-UPDATE-JOURNAL-1\n" + clientId + "\n" + origin.GetLeftPart(UriPartial.Authority) + "\n");
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(prefix); hash.AppendData(metadataPublicKey);
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    internal void RequireBinding(string expected)
    {
        if (!string.Equals(binding, expected, StringComparison.Ordinal)) throw new InvalidDataException("Identité du journal différente");
    }

    public ReplayState Read()
    {
        lock (sync) return ReadCore();
    }

    private ReplayState ReadCore()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        checkDirectory(directory); checkFile(statePath);
        using var file = new FileStream(statePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 512) throw new InvalidDataException("Journal invalide");
        using var reader = new StreamReader(file, new UTF8Encoding(false, true));
        var lines = reader.ReadToEnd().Split('\n');
        if (lines.Length != 6 || lines[0] != "KVP-UPDATE-REPLAY-1" || lines[1] != binding || lines[5] != "" ||
            !long.TryParse(lines[2], NumberStyles.None, CultureInfo.InvariantCulture, out long sequence) || sequence < 0 ||
            (sequence == 0 ? lines[3] != "" || lines[4] != "" :
                !Guid.TryParseExact(lines[3], "D", out _) || lines[4].Length != 64 || !lines[4].All(Uri.IsHexDigit)))
            throw new InvalidDataException("Contenu du journal invalide");
        return new ReplayState(sequence, lines[3], lines[4]);
    }

    // Reserve before any download or side effect; equal sequence is resumable only for identical bytes.
    public void Reserve(long sequence, string deploymentId, ReadOnlySpan<byte> envelope)
    {
        lock (sync) ReserveCore(sequence, deploymentId, envelope);
    }

    private void ReserveCore(long sequence, string deploymentId, ReadOnlySpan<byte> envelope)
    {
        var current = ReadCore();
        if (sequence <= 0 || !Guid.TryParseExact(deploymentId, "D", out _)) throw new InvalidDataException("Réservation invalide");
        var digest = Convert.ToHexString(SHA256.HashData(envelope));
        if (sequence == current.Sequence && deploymentId == current.DeploymentId && digest == current.EnvelopeSha256) return;
        if (sequence <= current.Sequence) throw new InvalidDataException("Rejeu refusé");
        var next = new ReplayState(sequence, deploymentId, digest);
        string temporary = Path.Combine(directory, ".update-journal-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            { file.Write(Encode(next)); file.Flush(true); }
            checkFile(temporary); checkDirectory(directory); checkFile(statePath);
            File.Move(temporary, statePath, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private byte[] Encode(ReplayState state) => Encoding.UTF8.GetBytes($"KVP-UPDATE-REPLAY-1\n{binding}\n{state.Sequence.ToString(CultureInfo.InvariantCulture)}\n{state.DeploymentId}\n{state.EnvelopeSha256}\n");
    public void Dispose() { lock (sync) { if (!disposed) { disposed = true; journalLock.Dispose(); } } }
}

public sealed record ReplayState(long Sequence, string DeploymentId, string EnvelopeSha256);
