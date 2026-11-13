using System.Collections.Immutable;
using System.Security.Cryptography;

namespace Kermaria.ManagedAdapters;

public enum OverrideCredentialKind { Password = 1, RecoveryCode }

public sealed record OverrideProof(OverrideCredentialKind Kind, long Revision);
public sealed record OverrideMaterial(int Version, MachineScope Scope, long ConfigurationRevision,
    OverrideVerifier Password, OverrideVerifier? Recovery);
public sealed record OverrideMaterialReceipt(MachineScope Scope, long ConfigurationRevision,
    long PasswordRevision, long? RecoveryRevision);
public sealed record OverrideClock(DateTimeOffset UtcNow, Guid ServiceEpoch, long ElapsedTicks);
public sealed record LocalOverrideGrant(Guid Id, OverrideAction Action, long ConfigurationRevision, string WindowsSid,
    string Reason, DateTimeOffset ExpiresAt, Guid ServiceEpoch, long DeadlineTicks, Guid? ProfileId = null, Guid? AdapterId = null, NetworkSettings? Network = null, TrafficMode? Mode = null);
public sealed record LocalOverrideState(LocalOverrideGrant? Grant, int FailedAttempts, DateTimeOffset? RetryAt,
    DateTimeOffset? LastAttemptAt, long UsedRecoveryRevision, long PasswordFloor, long RecoveryFloor);
public sealed record OverrideTransition(LocalOverrideGrant? Active, DesiredConfiguration? ConfigurationToRestore);
public sealed record OverrideAttempt(LocalOverrideGrant? Grant, DateTimeOffset? RetryAt);

public sealed record OverrideVerifier(OverrideCredentialKind Kind, long Revision,
    ImmutableArray<byte> Salt, ImmutableArray<byte> Digest)
{
    private const int Iterations = 600_000;
    private const int Bytes = 32;

    public static OverrideVerifier FromPassword(string password, long revision)
    {
        if (!ValidSecret(password, OverrideCredentialKind.Password))
            throw new InvalidDataException("Douze caractères alphanumériques au minimum sont requis.");
        return Derive(password, OverrideCredentialKind.Password, revision);
    }

    public static (string Code, OverrideVerifier Verifier) NewRecoveryCode(long revision)
    {
        string code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        return (code, Derive(code, OverrideCredentialKind.RecoveryCode, revision));
    }

    public bool IsWellFormed() => Enum.IsDefined(Kind) && Revision > 0 &&
        !Salt.IsDefault && Salt.Length == 16 && !Digest.IsDefault && Digest.Length == Bytes;

    public OverrideProof? Verify(string secret)
    {
        if (!IsWellFormed() || !ValidSecret(secret, Kind))
            return null;
        byte[] calculated = Rfc2898DeriveBytes.Pbkdf2(secret, Salt.AsSpan(), Iterations, HashAlgorithmName.SHA256, Bytes);
        try
        {
            return CryptographicOperations.FixedTimeEquals(calculated, Digest.AsSpan()) ? new(Kind, Revision) : null;
        }
        finally { CryptographicOperations.ZeroMemory(calculated); }
    }

    private static OverrideVerifier Derive(string secret, OverrideCredentialKind kind, long revision)
    {
        if (revision <= 0)
            throw new InvalidDataException("Révision de vérificateur invalide.");
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] calculated = Rfc2898DeriveBytes.Pbkdf2(secret, salt, Iterations, HashAlgorithmName.SHA256, Bytes);
        try { return new(kind, revision, [.. salt], [.. calculated]); }
        finally { CryptographicOperations.ZeroMemory(calculated); }
    }

    private static bool ValidSecret(string? value, OverrideCredentialKind kind) => kind switch
    {
        OverrideCredentialKind.Password => value is { Length: >= 12 and <= 128 } && value.All(char.IsAsciiLetterOrDigit),
        OverrideCredentialKind.RecoveryCode => value is { Length: 32 } &&
            value.All(c => c is >= 'A' and <= 'F' or >= '0' and <= '9'),
        _ => false
    };
}
