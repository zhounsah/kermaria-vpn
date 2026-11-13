using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record MachineInventoryReport(string ProductVersion, string ProductCode, long Sequence);
public sealed record MachineInventoryEntry(string Organization, string ClientId, string CertificateSha256, string EventId,
    MachineInventoryReport Report, DateTimeOffset ReceivedAt);
public sealed record MachineInventoryState(int Format, MachineInventoryEntry[] Entries);
public sealed class MachineInventoryConflictException(string message) : Exception(message);

// LAB_ONLY : état borné, conservé séparément des résultats d'installation.
public sealed class MachineInventoryStore : IDisposable
{
    private const int MaxEntries = 10000, MaxBytes = 4 * 1024 * 1024;
    private readonly object sync = new();
    private readonly string directory, path;
    private readonly Action<string> checkDirectory, checkFile;
    private readonly FileStream fileLock;
    private readonly List<MachineInventoryEntry> entries = [];
    private byte[] hash = [];
    private bool poisoned, disposed;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true,
        PropertyNameCaseInsensitive = false, MaxDepth = 5
    };
    public MachineInventoryStore(string directory, bool initialize = false)
        : this(directory, initialize, UpdateStorageProtection.CheckDirectory, UpdateStorageProtection.CheckFile) { }
    internal MachineInventoryStore(string directory, bool initialize, Action<string> checkDirectory, Action<string> checkFile)
    {
        if (!Path.IsPathFullyQualified(directory)) throw new InvalidDataException("Chemin absolu requis.");
        this.directory = Path.GetFullPath(directory); this.checkDirectory = checkDirectory; this.checkFile = checkFile;
        checkDirectory(this.directory); path = Path.Combine(this.directory, "machine-inventory.v1.json");
        var lockPath = Path.Combine(this.directory, "machine-inventory.lock");
        if (File.Exists(lockPath)) checkFile(lockPath);
        fileLock = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try {
            checkFile(lockPath);
            if (initialize) {
                using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
                output.Write(JsonSerializer.SerializeToUtf8Bytes(new MachineInventoryState(1, []), Json)); output.Flush(true);
            }
            checkFile(path);
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length is <= 0 or > MaxBytes) throw new InvalidDataException("Inventaire invalide.");
            using var document = JsonDocument.Parse(input, new JsonDocumentOptions { MaxDepth = 5 });
            UpdateStore.NoDuplicates(document.RootElement);
            var state = document.Deserialize<MachineInventoryState>(Json) ?? throw new InvalidDataException("Inventaire absent.");
            if (state.Format != 1 || state.Entries is null || state.Entries.Length > MaxEntries) throw new InvalidDataException("Inventaire invalide.");
            foreach (var entry in state.Entries) { ValidateNext(entry); entries.Add(entry); }
            input.Position = 0; hash = SHA256.HashData(input);
        } catch { fileLock.Dispose(); throw; }
    }
    public static MachineInventoryReport Parse(ReadOnlySpan<byte> bytes, string key)
    {
        if (bytes.Length is 0 or > 2048 || !CanonicalId(key, "D")) throw new InvalidDataException("Relevé invalide.");
        try {
            using var document = JsonDocument.Parse(bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 5 });
            UpdateStore.NoDuplicates(document.RootElement);
            var report = document.Deserialize<MachineInventoryReport>(Json) ?? throw new InvalidDataException("Relevé absent.");
            if (!UpdateAuthority.ValidProductVersion(report.ProductVersion) || !CanonicalId(report.ProductCode, "B") || report.Sequence <= 0)
                throw new InvalidDataException("Relevé invalide.");
            return report;
        } catch (JsonException e) { throw new InvalidDataException("Relevé invalide.", e); }
    }
    private static bool CanonicalId(string? text, string format) => Guid.TryParseExact(text, format, out var id) && id != Guid.Empty &&
        text == (format == "B" ? id.ToString("B").ToUpperInvariant() : id.ToString("D"));
    private void ValidateNext(MachineInventoryEntry e)
    {
        if (e is null || !LabSettings.ValidId(e.Organization ?? "") || !LabSettings.ValidId(e.ClientId ?? "") ||
            e.CertificateSha256 is not { Length: 64 } || e.CertificateSha256.Any(c => c is not (>= '0' and <= '9') and not (>= 'a' and <= 'f')) ||
            !CanonicalId(e.EventId, "D") || e.Report is null || !UpdateAuthority.ValidProductVersion(e.Report.ProductVersion) ||
            !CanonicalId(e.Report.ProductCode, "B") || e.Report.Sequence <= 0 || e.ReceivedAt.Offset != TimeSpan.Zero || e.ReceivedAt == default)
            throw new InvalidDataException("Entrée de relevé invalide.");
        if (entries.Any(x => x.EventId == e.EventId ||
            (x.Organization == e.Organization && x.ClientId == e.ClientId && x.CertificateSha256 != e.CertificateSha256) ||
            (x.CertificateSha256 == e.CertificateSha256 && (x.Organization != e.Organization || x.ClientId != e.ClientId))))
            throw new MachineInventoryConflictException("Identité ou clé ambiguë.");
        var last = entries.LastOrDefault(x => x.Organization == e.Organization && x.ClientId == e.ClientId);
        if (last is not null && (e.Report.Sequence <= last.Report.Sequence || e.ReceivedAt < last.ReceivedAt))
            throw new MachineInventoryConflictException("Séquence ou horloge non croissante.");
    }
    public bool Record(string organization, string client, string certificate, string key, MachineInventoryReport report, DateTimeOffset now)
    {
        lock (sync) {
            CheckReady();
            var candidate = new MachineInventoryEntry(organization, client, certificate, key, report, now.ToUniversalTime());
            var existing = entries.Find(x => x.EventId == key);
            if (existing is not null) {
                if (existing.Organization != organization || existing.ClientId != client || existing.CertificateSha256 != certificate || existing.Report != report)
                    throw new MachineInventoryConflictException("Collision de clé.");
                return false;
            }
            ValidateNext(candidate);
            int previousIndex = entries.FindIndex(x => x.Organization == organization && x.ClientId == client);
            if (previousIndex < 0 && entries.Count >= MaxEntries) throw new InvalidDataException("Inventaire saturé.");
            var next = entries.ToArray();
            if (previousIndex < 0) next = [.. next, candidate];
            else next[previousIndex] = candidate;
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new MachineInventoryState(1, next), Json);
            if (bytes.Length > MaxBytes) throw new InvalidDataException("Inventaire saturé.");
            var temp = Path.Combine(directory, ".machine-inventory-" + Guid.NewGuid().ToString("N"));
            try {
                using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { output.Write(bytes); output.Flush(true); }
                checkFile(temp); checkDirectory(directory); checkFile(path);
                File.Move(temp, path, true); hash = SHA256.HashData(bytes); entries.Clear(); entries.AddRange(next);
            } catch { poisoned = true; throw; }
            finally { if (File.Exists(temp)) File.Delete(temp); }
            return true;
        }
    }
    public MachineInventoryEntry[] Read(string organization)
    {
        lock (sync) { CheckReady(); return entries.Where(x => x.Organization == organization).GroupBy(x => x.ClientId).Select(g => g.Last()).ToArray(); }
    }
    private void CheckReady()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (poisoned) throw new InvalidDataException("Inventaire à rouvrir.");
        checkDirectory(directory); checkFile(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), hash)) throw new InvalidDataException("Inventaire modifié hors processus.");
    }
    public void Dispose() { lock (sync) { if (!disposed) { disposed = true; fileLock.Dispose(); } } }
}
