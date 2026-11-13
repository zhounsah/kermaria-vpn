using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;

namespace Kermaria.Agent;

internal sealed class ManagedOverrideVault(string directory, MachineScope scope,
    Action<string> checkDirectory, Action<string> checkFile)
{
    private static readonly JsonSerializerOptions Json = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };
    private readonly string path = Path.Combine(directory, "override-verifiers.dpapi");
    private readonly object gate = new();

    internal void Store(OverrideMaterial material)
    {
        if (material.Scope != scope || material.Version != ManagedValidation.Version)
            throw new InvalidDataException("Vérificateurs d’un autre enrôlement.");
        lock (gate)
        {
            var prior = Read();
            if (prior is not null)
            {
                if (prior.ConfigurationRevision > material.ConfigurationRevision ||
                    !Compatible(prior.Password, material.Password) || !Compatible(prior.Recovery, material.Recovery))
                    throw new InvalidDataException("Vérificateurs périmés ou divergents.");
                if (prior.ConfigurationRevision == material.ConfigurationRevision && material.Recovery is null)
                    material = material with { Recovery = prior.Recovery };
                if (prior.ConfigurationRevision == material.ConfigurationRevision &&
                    Same(prior.Password, material.Password) && Same(prior.Recovery, material.Recovery))
                    return;
            }

            byte[] plain = JsonSerializer.SerializeToUtf8Bytes(material, Json);
            try
            {
                byte[] data = ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);
                Save(data, prior is not null);
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
    }

    internal OverrideProof? Verify(OverridePolicy policy, string secret)
    {
        lock (gate)
        {
            var material = Read();
            if (material?.Password.Revision == policy.PasswordRevision && material.Password.Verify(secret) is { } password)
                return password;
            return material?.Recovery is { } recovery && recovery.Revision == policy.RecoveryCodeRevision
                ? recovery.Verify(secret) : null;
        }
    }

    private OverrideMaterial? Read()
    {
        checkDirectory(directory);
        if (!File.Exists(path))
            return null;
        checkFile(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > 16384)
            throw new InvalidDataException("Vérificateurs locaux invalides.");
        var data = new byte[(int)stream.Length];
        stream.ReadExactly(data);
        byte[] plain = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
        try
        {
            var material = JsonSerializer.Deserialize<OverrideMaterial>(plain, Json)
                ?? throw new InvalidDataException("Vérificateurs locaux absents.");
            if (material.Scope != scope || material.Version != ManagedValidation.Version || material.ConfigurationRevision <= 0 ||
                material.Password is not { Kind: OverrideCredentialKind.Password } password || !password.IsWellFormed() ||
                material.Recovery is { } recovery && (!recovery.IsWellFormed() || recovery.Kind != OverrideCredentialKind.RecoveryCode))
                throw new InvalidDataException("Vérificateurs locaux incohérents.");
            return material;
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private void Save(byte[] data, bool overwrite)
    {
        var temporary = Path.Combine(directory, ".override-verifiers-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 4096, FileOptions.WriteThrough))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }
            checkDirectory(directory);
            checkFile(temporary);
            if (overwrite)
                checkFile(path);
            File.Move(temporary, path, overwrite);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }

    private static bool Compatible(OverrideVerifier? prior, OverrideVerifier? next) =>
        prior is null || next is null || next.Revision > prior.Revision || Same(prior, next);

    private static bool Same(OverrideVerifier? left, OverrideVerifier? right) =>
        left is null ? right is null : right is not null && left.Kind == right.Kind && left.Revision == right.Revision &&
            left.Salt.AsSpan().SequenceEqual(right.Salt.AsSpan()) && left.Digest.AsSpan().SequenceEqual(right.Digest.AsSpan());
}
