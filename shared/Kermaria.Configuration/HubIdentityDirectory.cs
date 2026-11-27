using System.Security.AccessControl;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record HubIdentityGroup([property: JsonRequired] string Id, [property: JsonRequired] string OrganizationId, [property: JsonRequired] string HubId, [property: JsonRequired] string Name, [property: JsonRequired] bool Enabled);
public sealed record HubIdentityUser([property: JsonRequired] string Id, [property: JsonRequired] string OrganizationId, [property: JsonRequired] string HubId, [property: JsonRequired] string DisplayName, [property: JsonRequired] string CertificateSha256, [property: JsonRequired] string[] GroupIds, [property: JsonRequired] bool Enabled, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? CertificateDerBase64 = null);
public sealed record HubIdentitySnapshot([property: JsonRequired] int SchemaVersion, [property: JsonRequired] ulong Revision, [property: JsonRequired] HubIdentityGroup[] Groups, [property: JsonRequired] HubIdentityUser[] Users)
{
    public static HubIdentitySnapshot Empty => new(1, 0, [], []);
}

// This directory is an additional deny input only; it is never an admission policy.
public sealed class HubIdentityDirectory
{
    public const int MaxBytes = 4 * 1024 * 1024;
    private readonly string directory, path, lockPath, auditPath;
    private readonly bool machineOwned;
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, WriteIndented = true };

    public HubIdentityDirectory(string dataRoot)
    {
        if (!Path.IsPathFullyQualified(dataRoot)) throw new InvalidDataException("Absolute data root required");
        directory = Path.GetFullPath(dataRoot);
        StorageSecurity.EnsurePrivateDirectory(directory);
        machineOwned = StorageSecurity.HasCommonMachineOwner(directory);
        path = Path.Combine(directory, "hub-identities.json");
        lockPath = Path.Combine(directory, "hub-identities.lock");
        auditPath = Path.Combine(directory, "hub-identities-audit.jsonl");
    }

    public static HubIdentitySnapshot Parse(byte[] bytes)
    {
        if (bytes.Length > MaxBytes) throw new InvalidDataException("Identity document exceeds limit");
        using var document = JsonDocument.Parse(bytes);
        ConfigurationStore.Unique(document.RootElement);
        var snapshot = document.Deserialize<HubIdentitySnapshot>(Json) ?? throw new InvalidDataException("Identity document required");
        ValidateShape(snapshot);
        return snapshot;
    }

    public HubIdentitySnapshot Read()
    {
        StorageSecurity.Verify(directory, false);
        if (!File.Exists(path)) return HubIdentitySnapshot.Empty;
        CheckFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length > MaxBytes) throw new InvalidDataException("Identity document exceeds limit");
        using var memory = new MemoryStream();
        file.CopyTo(memory);
        if (memory.Length > MaxBytes) throw new InvalidDataException("Identity document exceeds limit");
        return Parse(memory.ToArray());
    }

    public static void Validate(HubIdentitySnapshot snapshot, ProductConfiguration product)
    {
        ValidateShape(snapshot);
        ProductConfiguration.Validate(product);
        var organizations = product.Organizations.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        var hubs = product.Hubs.ToDictionary(x => x.Id, StringComparer.Ordinal);
        bool Scope(string org, string hub) => organizations.Contains(org) && hubs.TryGetValue(hub, out var found) && found.OrganizationId == org;
        if (snapshot.Groups.Any(g => !Scope(g.OrganizationId, g.HubId)) || snapshot.Users.Any(u => !Scope(u.OrganizationId, u.HubId)))
            throw new InvalidDataException("Identity scope must refer to a configured organization and its hub");
    }

    private static void ValidateShape(HubIdentitySnapshot snapshot)
    {
        static bool Id(string? value) => value is { Length: > 0 and <= 64 } && value.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_');
        static bool Label(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 256 && !value.Any(char.IsControl);
        if (snapshot.SchemaVersion != 1 || snapshot.Groups is null || snapshot.Users is null || snapshot.Groups.Length > 4096 || snapshot.Users.Length > 4096 || snapshot.Groups.Any(x => x is null) || snapshot.Users.Any(x => x is null)) throw new InvalidDataException("Invalid identity schema");
        var groups = new HashSet<(string, string, string)>();
        foreach (var g in snapshot.Groups)
            if (!Id(g.Id) || !ProductConfiguration.Id(g.OrganizationId) || !ProductConfiguration.Id(g.HubId) || !Label(g.Name) || !groups.Add((g.OrganizationId, g.HubId, g.Id))) throw new InvalidDataException("Invalid or duplicate group");
        var users = new HashSet<(string, string, string)>();
        var certificates = new HashSet<(string, string, string)>();
        foreach (var u in snapshot.Users)
        {
            if (!Id(u.Id) || !ProductConfiguration.Id(u.OrganizationId) || !ProductConfiguration.Id(u.HubId) || !Label(u.DisplayName) || u.CertificateSha256 is not { Length: 64 } || !u.CertificateSha256.All(Uri.IsHexDigit) || u.GroupIds is null || u.GroupIds.Length > 4096 || !users.Add((u.OrganizationId, u.HubId, u.Id)) || !certificates.Add((u.OrganizationId, u.HubId, u.CertificateSha256.ToUpperInvariant()))) throw new InvalidDataException("Invalid or duplicate user/certificate");
            if (u.CertificateDerBase64 is not null) ValidateCertificate(u.CertificateDerBase64, u.CertificateSha256);
            var memberships = new HashSet<string>(StringComparer.Ordinal);
            foreach (string group in u.GroupIds)
                if (!Id(group) || !memberships.Add(group) || !groups.Contains((u.OrganizationId, u.HubId, group))) throw new InvalidDataException("Invalid or missing group reference");
        }
    }

    internal static void ValidateCertificate(string encoded, string thumbprint)
    {
        if (encoded.Length is 0 or > 10924) throw new InvalidDataException("Invalid certificate size");
        try
        {
            byte[] der = Convert.FromBase64String(encoded);
            if (der.Length > 8192) throw new InvalidDataException("Invalid certificate size");
            if (Convert.ToBase64String(der) != encoded) throw new InvalidDataException("Canonical base64 required");
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            ValidateDerValues(sequence, 0);
            reader.ThrowIfNotEmpty();
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (!der.AsSpan().SequenceEqual(certificate.RawData) ||
                certificate.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority) ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(der), Convert.FromHexString(thumbprint)))
                throw new InvalidDataException("Leaf certificate and matching SHA256 required");
        }
        catch (Exception e) when (e is FormatException or CryptographicException or AsnContentException or ArgumentException)
        {
            throw new InvalidDataException("Invalid public DER certificate", e);
        }
    }

    private static void ValidateDerValues(AsnReader reader, int depth)
    {
        if (depth > 32) throw new InvalidDataException("Certificate nesting exceeds limit");
        while (reader.HasData)
        {
            var tag = reader.PeekTag();
            if (tag.IsConstructed)
            {
                AsnReader nested = tag.HasSameClassAndValue(Asn1Tag.SetOf) ? reader.ReadSetOf() : reader.ReadSequence(tag);
                ValidateDerValues(nested, depth + 1);
            }
            else if (tag.TagClass == TagClass.Universal)
            {
                switch ((UniversalTagNumber)tag.TagValue)
                {
                    case UniversalTagNumber.Boolean: reader.ReadBoolean(); break;
                    case UniversalTagNumber.Integer: reader.ReadIntegerBytes(); break;
                    case UniversalTagNumber.BitString: reader.ReadBitString(out _); break;
                    case UniversalTagNumber.Null: reader.ReadNull(); break;
                    case UniversalTagNumber.ObjectIdentifier: reader.ReadObjectIdentifier(); break;
                    default: reader.ReadEncodedValue(); break;
                }
            }
            else reader.ReadEncodedValue();
        }
    }

    public HubIdentitySnapshot Commit(HubIdentitySnapshot next, ulong expected, string actor, string reason, ConfigurationStore productStore)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || actor.Any(char.IsControl) || string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(char.IsControl)) throw new InvalidDataException("Administrator and change reason required");
        using var exclusive = LockForScopeChange();
        CheckFile(path); CheckFile(auditPath);
        var current = Read();
        if (current.Revision != expected || next.Revision != expected) throw new InvalidOperationException("Identity revision conflict");
        Validate(next, productStore.Read());
        var updated = next with { Revision = checked(expected + 1) };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(updated, Json);
        if (bytes.Length > MaxBytes) throw new InvalidDataException("Identity document exceeds limit");
        string contentSha256 = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));
        byte[] audit = JsonSerializer.SerializeToUtf8Bytes(new { phase="intent", at = DateTimeOffset.UtcNow, actor, reason, fromRevision = expected, toRevision = updated.Revision, contentSha256 });
        byte[] applied = JsonSerializer.SerializeToUtf8Bytes(new { phase="applied", at = DateTimeOffset.UtcNow, revision=updated.Revision, contentSha256 });
        if(File.Exists(auditPath)&&new FileInfo(auditPath).Length+audit.Length+applied.Length+2>MaxBytes)
            File.Move(auditPath,Path.Combine(directory,"hub-identities-audit-"+Guid.NewGuid().ToString("N")+".jsonl"));
        using var journal = OpenFile(auditPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileOptions.WriteThrough);
        journal.Seek(0, SeekOrigin.End); journal.Write(audit); journal.WriteByte((byte)'\n'); journal.Flush(true);
        string temporary = Path.Combine(directory, "hub-identities-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var file = OpenFile(temporary, FileMode.CreateNew, FileAccess.Write, FileOptions.WriteThrough)) { file.Write(bytes); file.Flush(true); }
            File.Move(temporary, path, true);
            // The durable intent binds the actor/reason to the exact published
            // revision and digest. That snapshot reconciles a missing completion
            // marker; do not report an unapplied write after publication.
            try { journal.Write(applied); journal.WriteByte((byte)'\n'); journal.Flush(true); }
            catch(IOException) { }
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
        return updated;
    }

    // Both identity writes and product scope changes acquire this lock first.
    internal IDisposable LockForScopeChange()
    {
        StorageSecurity.Verify(directory,false); CheckFile(lockPath);
        return OpenFile(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileOptions.None);
    }

    private void CheckFile(string file)
    {
        StorageSecurity.VerifyFileIfPresent(file);
        if (machineOwned) StorageSecurity.RequireCommonMachineFileOwnerIfPresent(file);
    }
    private FileStream OpenFile(string file, FileMode mode, FileAccess access, FileOptions options)
    {
        if (machineOwned && OperatingSystem.IsWindows()) return new FileInfo(file).Create(mode, FileSystemRights.FullControl, FileShare.None, 4096, options, StorageSecurity.CreateMachineCredentialSecurity());
        return new FileStream(file, mode, access, FileShare.None, 4096, options);
    }
}
