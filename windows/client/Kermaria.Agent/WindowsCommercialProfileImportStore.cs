using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

internal sealed class WindowsCommercialProfileImportStore(string root) : ICommercialProfileImportStore
{
    static readonly JsonSerializerOptions TrustJson = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true };
    internal static string TrustDirectory(string root, string id)
    {
        if (!L3ActiveProfiles.ValidId(id)) throw new InvalidDataException("Identifiant de profil invalide.");
        return Path.Combine(root, "profile-trust", id);
    }
    internal static string TrustPath(string root, string id) => Path.Combine(TrustDirectory(root, id), "candidate-trust.json");

    static void CheckFile(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Fichier absent ou redirigé.");
        PilotProfilesLab.CheckDirectory(file.Directory!);
        PilotProfilesLab.CheckAcl(file.GetAccessControl()); L3ServiceLab.RequireDacl(file.GetAccessControl());
    }
    internal static byte[] ReadPrivate(string path, int bound)
    {
        CheckFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 || file.Length > bound) throw new InvalidDataException("Taille de fichier invalide.");
        byte[] bytes = new byte[(int)file.Length]; file.ReadExactly(bytes); return bytes;
    }
    public byte[]? ReadProfiles()
    {
        if (!Directory.Exists(root))
        {
            if (File.Exists(root)) throw new InvalidDataException("Stockage indisponible.");
            return null;
        }
        PilotProfilesLab.CheckDirectory(new(root));
        return L3ActiveProfiles.HasProfilesAt(root) ? JsonSerializer.SerializeToUtf8Bytes(
            new L3ActiveProfileDocument("ACTIVE_CANDIDATE", L3ActiveProfiles.LoadDirectory(root).ToArray())) : null;
    }
    public string? ExistingCrl(L3ActiveProfile profile)
    {
        string scoped = TrustPath(root, profile.Id);
        string path = Path.Exists(TrustDirectory(root, profile.Id)) ? scoped : Path.Combine(root, "candidate-trust.json");
        if (!File.Exists(path)) return null;
        var config = JsonSerializer.Deserialize<CandidateVpnTrust>(ReadPrivate(path, 8192), TrustJson) ?? throw new InvalidDataException();
        CandidateVpnRevocation.ValidateTrust(profile, config);
        return config.CrlUrl;
    }

    internal static string SelectCheckpoint(string root, L3ActiveProfile profile, IEnumerable<CandidateVpnTrust> configurations) =>
        SelectCheckpoint(root, profile.RootSha256, configurations).Path;

    private static (string Path, bool ExistsInConfiguration) SelectCheckpoint(string root, string issuer, IEnumerable<CandidateVpnTrust> configurations)
    {
        if (issuer is not { Length: 64 } || !issuer.All(Uri.IsHexDigit))
            throw new InvalidDataException("Empreinte de l’autorité CRL invalide.");
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var trust in configurations)
        {
            Add(trust.IssuerSha256, trust.CrlUrl, trust.CheckpointDirectory);
            if (trust.ClientRevocation is { } client) Add(client.IssuerSha256, client.CrlUrl, client.CheckpointDirectory);

            void Add(string pin, string url, string directory)
            {
                if (!string.Equals(pin, issuer, StringComparison.OrdinalIgnoreCase)) return;
                if (trust.Schema != "kermaria-candidate-trust-v1" || !CandidateVpnRevocation.ValidScope(trust.Scope) ||
                    !Kermaria.ServiceProtocol.CommercialProfileImportInput.ValidCrlUrl(url) ||
                    !Path.IsPathFullyQualified(directory) || directory.StartsWith(Path.DirectorySeparatorChar))
                    throw new InvalidDataException("Confiance CRL ou journal local absolu invalide.");
                paths.Add(Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)));
            }
        }
        if (paths.Count > 1) throw new CommercialProfileImportException("configuration_changed");
        if (paths.Count == 1) return (paths.Single(), true);
        return (Path.Combine(root, "crl-checkpoints", issuer.ToUpperInvariant()), false);
    }

    private List<CandidateVpnTrust> ReadTrustConfigurations()
    {
        var configs = new List<CandidateVpnTrust>();
        void Add(string path)
        {
            if (!Path.Exists(path)) return;
            byte[] bytes = ReadPrivate(path, 8192);
            using var json = JsonDocument.Parse(bytes); PilotProfilesLab.ValidateUnique(json.RootElement);
            configs.Add(json.Deserialize<CandidateVpnTrust>(TrustJson) ?? throw new InvalidDataException());
        }
        Add(Path.Combine(root, "candidate-trust.json"));
        string parent = Path.Combine(root, "profile-trust");
        if (Path.Exists(parent))
        {
            PilotProfilesLab.CheckDirectory(new(parent));
            var directories = Directory.EnumerateDirectories(parent).Take(257).ToArray();
            if (directories.Length > 256) throw new InvalidDataException("Trop de configurations de confiance.");
            foreach (var directory in directories) Add(Path.Combine(directory, "candidate-trust.json"));
        }
        return configs;
    }

    private string ResolveCheckpoint(string issuer, List<CandidateVpnTrust> configurations)
    {
        var selected = SelectCheckpoint(root, issuer, configurations);
        if (selected.ExistsInConfiguration) PilotProfilesLab.CheckDirectory(new(selected.Path));
        return selected.Path;
    }

    internal static byte[] ReadSource(string path)
    {
        new Kermaria.ServiceProtocol.CommercialProfileImportInput(FilePath: path).Validate("ReviewCommercialProfile");
        string full = Path.GetFullPath(path);
        if (new DriveInfo(Path.GetPathRoot(full)!).DriveType != DriveType.Fixed || full.IndexOf(':', 2) >= 0)
            throw new InvalidDataException("Fichier local normal requis.");
        for (DirectoryInfo? parent = new FileInfo(full).Directory; parent is not null; parent = parent.Parent)
            if (!parent.Exists || (parent.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Source redirigée.");
        var info = new FileInfo(full);
        if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Source redirigée ou absente.");
        // Only an elevated administrator can invoke this operation. Source bytes
        // remain immutable in the review; no path is reopened at confirmation.
        using var file = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 1 or > 65536) throw new InvalidDataException("Source trop volumineuse.");
        byte[] bytes = new byte[(int)file.Length]; file.ReadExactly(bytes); return bytes;
    }

    internal static void EnsurePrivate(string path)
    {
        if (Directory.Exists(path)) { PilotProfilesLab.CheckDirectory(new(path)); L3ServiceLab.RequireDacl(new DirectoryInfo(path).GetAccessControl()); return; }
        var parent = Directory.GetParent(path) ?? throw new InvalidDataException();
        if (!parent.Exists) EnsurePrivate(parent.FullName);
        var security = new DirectorySecurity(); security.SetAccessRuleProtection(true, false);
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        foreach (var kind in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(kind, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(security);
        PilotProfilesLab.CheckDirectory(new(path));
    }
    static void WriteNew(string path, byte[] bytes)
    {
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        file.Write(bytes); file.Flush(true);
    }
    void Audit(string actor, string profileHash, string phase)
    {
        string path = Path.Combine(root, "profile-import-audit.jsonl");
        if (File.Exists(path)) CheckFile(path);
        using var file = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(new { at = DateTimeOffset.UtcNow, actor, profileHash, phase });
        file.Write(bytes); file.WriteByte(10); file.Flush(true);
    }
    public void Publish(byte[] profiles, L3ActiveProfile added, string crlUrl, string expectedState, string actor)
    {
        EnsurePrivate(root);
        string lockPath = Path.Combine(root, "profile-import.lock");
        if (File.Exists(lockPath)) CheckFile(lockPath);
        using var exclusive = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        if (CommercialProfileImport.State(ReadProfiles()) != expectedState) throw new CommercialProfileImportException("configuration_changed");
        string trustDir = TrustDirectory(root, added.Id), trustPath = TrustPath(root, added.Id);
        string importedDirectory = Path.Combine(root, "imported-profiles"), profilePath = Path.Combine(importedDirectory, added.Id + ".json");
        if (Path.Exists(profilePath)) throw new CommercialProfileImportException("profile_exists");
        var configurations = ReadTrustConfigurations();
        var clientRevocation = added.ClientCertificateAuthority is { } client
            ? new ClientCertificateRevocation(client.IssuerSha256, client.RevocationListUrl, ResolveCheckpoint(client.IssuerSha256, configurations))
            : null;
        var desired = new CandidateVpnTrust("kermaria-candidate-trust-v1", added.DeploymentScope!, added.RootSha256,
            crlUrl, ResolveCheckpoint(added.RootSha256, configurations), ClientRevocation: clientRevocation);
        CandidateVpnRevocation.ValidateTrust(added, desired);
        byte[] trustDocument = JsonSerializer.SerializeToUtf8Bytes(desired, TrustJson);
        if (trustDocument.Length > 8192) throw new CommercialProfileImportException("import_unavailable");
        // Never replace trust or a checkpoint left by an earlier import attempt.
        if (File.Exists(trustPath))
        {
            var existing = JsonSerializer.Deserialize<CandidateVpnTrust>(ReadPrivate(trustPath, 8192), TrustJson);
            if (existing != desired) throw new CommercialProfileImportException("configuration_changed");
        }
        Audit(actor, InstalledPolicy.Hash(added), "approved");
        EnsurePrivate(Path.Combine(root, "profile-trust")); EnsurePrivate(trustDir);
        EnsurePrivate(desired.CheckpointDirectory); EnsurePrivate(importedDirectory);
        if (clientRevocation is not null) EnsurePrivate(clientRevocation.CheckpointDirectory);
        if (!File.Exists(trustPath)) WriteNew(trustPath, trustDocument);
        string temporary = Path.Combine(root, ".profile-import-" + Guid.NewGuid().ToString("N") + ".tmp");
        bool committed = false;
        try
        {
            // Publish only the new profile. Never replace a legacy document or
            // another profile, even if an administrator writes concurrently.
            WriteNew(temporary, JsonSerializer.SerializeToUtf8Bytes(new L3ActiveProfileDocument("ACTIVE_CANDIDATE", [added]))); CheckFile(temporary);
            File.Move(temporary, profilePath, overwrite: false);
            committed = true;
            // No fallible operation follows the commit point. The durable audit
            // above records approval; file existence is the committed outcome.
        }
        finally { if (!committed && File.Exists(temporary)) File.Delete(temporary); }
    }
}
