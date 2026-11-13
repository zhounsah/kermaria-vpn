using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;

internal sealed class ManagedOverrideAuthority(string root)
{
    private static readonly JsonSerializerOptions Json = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 6
    };
    private readonly object gate = new();

    internal bool StorePassword(string organization, long revision, string password)
    {
        var path = FleetPath(organization);
        lock (gate)
        {
            var prior = Read(root, path, OverrideCredentialKind.Password);
            if (prior is not null && prior.Revision >= revision)
            {
                if (prior.Revision == revision && prior.Verify(password) is not null)
                    return false;
                throw new InvalidDataException("Révision de mot de passe déjà utilisée.");
            }
            Save(root, path, OverrideVerifier.FromPassword(password, revision), prior is not null);
            return true;
        }
    }

    internal string IssueRecovery(string directory, long revision)
    {
        var path = Path.Combine(directory, "override-recovery.json");
        lock (gate)
        {
            var prior = Read(directory, path, OverrideCredentialKind.RecoveryCode);
            if (prior is not null && prior.Revision >= revision)
                throw new InvalidDataException("Révision de secours déjà utilisée.");
            var (code, verifier) = OverrideVerifier.NewRecoveryCode(revision);
            Save(directory, path, verifier, prior is not null);
            return code;
        }
    }

    internal OverrideMaterial? ReadMaterial(string directory, DesiredConfiguration desired)
    {
        if (desired.OverridePolicy is not { } policy)
            return null;
        lock (gate)
        {
            var password = Read(root, FleetPath(desired.Scope.OrganizationId), OverrideCredentialKind.Password);
            if (password is null || password.Revision != policy.PasswordRevision)
                return null;
            var recovery = policy.RecoveryCodeRevision is null ? null :
                Read(directory, Path.Combine(directory, "override-recovery.json"), OverrideCredentialKind.RecoveryCode);
            if (recovery?.Revision != policy.RecoveryCodeRevision)
                recovery = null;
            return new(ManagedValidation.Version, desired.Scope, desired.Revision, password, recovery);
        }
    }

    private string FleetPath(string organization)
    {
        if (!LabSettings.ValidId(organization))
            throw new InvalidDataException("Organisation invalide.");
        var name = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(organization)));
        return Path.Combine(root, "override-fleet-" + name + ".json");
    }

    private static OverrideVerifier? Read(string directory, string path, OverrideCredentialKind kind)
    {
        UpdateStorageProtection.CheckDirectory(directory);
        if (!File.Exists(path))
            return null;
        UpdateStorageProtection.CheckFile(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > 8192)
            throw new InvalidDataException("Vérificateur de dérogation invalide.");
        var verifier = JsonSerializer.Deserialize<OverrideVerifier>(stream, Json);
        return verifier is not null && verifier.IsWellFormed() && verifier.Kind == kind
            ? verifier : throw new InvalidDataException("Vérificateur de dérogation incohérent.");
    }

    private static void Save(string directory, string path, OverrideVerifier verifier, bool overwrite)
    {
        UpdateStorageProtection.CheckDirectory(directory);
        var temporary = Path.Combine(directory, ".override-verifier-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 4096, FileOptions.WriteThrough))
            {
                JsonSerializer.Serialize(stream, verifier, Json);
                stream.Flush(flushToDisk: true);
            }
            UpdateStorageProtection.CheckFile(temporary);
            if (overwrite)
                UpdateStorageProtection.CheckFile(path);
            File.Move(temporary, path, overwrite);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }
}
