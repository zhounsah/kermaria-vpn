using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

internal interface IAlwaysOnRevisionJournal
{
    void Accept(long revision, byte[] documentHash, byte[] keyHash);
}

// Both files are provisioned in a protected directory with exactly the genesis
// line. Never create or repair them here: absence and disagreement fail closed.
// Validation and I/O are deferred until a signed policy is actually available.
internal sealed class AlwaysOnRevisionJournal(string directory, Action<string> validate) : IAlwaysOnRevisionJournal
{
    internal static readonly string[] FileNames = ["always-on-revision.log", "always-on-revision.guard"];
    internal const string Genesis = "KVP-ALWAYS-ON-REVISION-1\n";
    private const int MaxBytes = 1024 * 1024;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public void Accept(long revision, byte[] documentHash, byte[] keyHash)
    {
        if (revision <= 0 || documentHash.Length != 32 || keyHash.Length != 32)
            throw new InvalidDataException("Révision Always On invalide");
        validate(directory);
        using var primary = Open(FileNames[0]);
        using var guard = Open(FileNames[1]);
        validate(directory);
        var first = Read(primary);
        var second = Read(guard);
        if (!first.AsSpan().SequenceEqual(second)) throw new InvalidDataException("Journaux Always On divergents");
        var text = Utf8.GetString(first);
        if (!text.StartsWith(Genesis, StringComparison.Ordinal) || !text.EndsWith('\n'))
            throw new InvalidDataException("Journal Always On incomplet");
        long previous = 0;
        string? priorDocument = null, priorKey = null;
        foreach (string line in text[Genesis.Length..].Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] parts = line.Split(' ');
            if (parts.Length != 3 || !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out long current) ||
                current <= previous || parts[0] != current.ToString(CultureInfo.InvariantCulture) ||
                !IsHash(parts[1]) || !IsHash(parts[2]))
                throw new InvalidDataException("Journal Always On invalide");
            previous = current; priorDocument = parts[1]; priorKey = parts[2];
        }
        // Reject blank records, including an extra newline after genesis or a record.
        if (text.Contains("\n\n", StringComparison.Ordinal)) throw new InvalidDataException("Journal Always On invalide");
        string document = Convert.ToHexString(documentHash), key = Convert.ToHexString(keyHash);
        if (revision < previous || (revision == previous && (priorDocument != document || priorKey != key)))
            throw new InvalidDataException("Rejeu ou retour arrière Always On");
        if (revision == previous) return;
        var record = Utf8.GetBytes($"{revision.ToString(CultureInfo.InvariantCulture)} {document} {key}\n");
        if (first.Length + record.Length > MaxBytes) throw new InvalidDataException("Journal Always On saturé");
        primary.Position = primary.Length;
        primary.Write(record); primary.Flush(true);
        guard.Position = guard.Length;
        guard.Write(record); guard.Flush(true);
    }

    private FileStream Open(string name) => new(Path.Combine(directory, name), FileMode.Open, FileAccess.ReadWrite, FileShare.None,
        4096, FileOptions.WriteThrough);
    private static byte[] Read(FileStream stream)
    {
        if (stream.Length is <= 0 or > MaxBytes) throw new InvalidDataException("Taille du journal Always On invalide");
        byte[] bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        return bytes;
    }
    private static bool IsHash(string value) => value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
}
