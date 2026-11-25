using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record HaExternalExclusionChallenge(string ClusterId, ulong Generation, HaExclusiveRole Role,
    string Candidate, string PreviousHolder, string ExcludedNode, ulong PreviousEpoch, Guid PreviousTransfer, ulong Epoch,
    string Nonce, string ResourceSha256);

public sealed record HaExternalExclusionEnvelope(string Payload, string Signature);

public sealed record HaExternalExclusionReceipt(string Schema, HaExternalExclusionChallenge Challenge,
    Guid OperationId, string Outcome, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);

/// <summary>
/// Offline verification only. Trust requires an independently provisioned signer that enforces a
/// persisted embargo until reconciliation; a signed receipt alone does not perform exclusion.
/// </summary>
public static class HaExternalExclusionVerifier
{
    private const string Schema = "kermaria-ha-external-exclusion-v1";
    private const string Outcome = "fenced-until-reconciled";
    private const int MaxPayloadBytes = 4096;
    private const int MaxSignatureBytes = 512;
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 4
    };

    public static void ValidateSigningKey(ReadOnlySpan<byte> signingKey)
    {
        using var rsa = RSA.Create();
        ImportKey(rsa, signingKey);
    }

    public static HaExternalExclusionReceipt Verify(HaExternalExclusionEnvelope envelope,
        HaExternalExclusionChallenge expected, ReadOnlySpan<byte> signingKey, DateTimeOffset now)
    {
        if (envelope is null || expected is null || !ValidChallenge(expected))
            throw new InvalidDataException("Invalid exclusion envelope or expected challenge.");
        byte[] payload = Decode(envelope.Payload, MaxPayloadBytes);
        byte[] signature = Decode(envelope.Signature, MaxSignatureBytes);
        using var rsa = RSA.Create();
        ImportKey(rsa, signingKey);
        if (signature.Length != rsa.KeySize / 8 ||
            !rsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new InvalidDataException("Invalid exclusion signature.");
        try
        {
            // Require explicit UTC offsets; DateTimeOffset parsing alone also accepts local times.
            using var document = JsonDocument.Parse(payload, new JsonDocumentOptions
                { AllowDuplicateProperties = false, MaxDepth = 4 });
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !UtcDate(document.RootElement, "issuedAt") || !UtcDate(document.RootElement, "expiresAt"))
                throw new InvalidDataException("Exclusion timestamps must explicitly specify UTC.");
            var receipt = JsonSerializer.Deserialize<HaExternalExclusionReceipt>(payload, Wire)
                ?? throw new InvalidDataException("Missing exclusion receipt.");
            if (receipt.Challenge != expected || !IsCurrent(receipt, now))
                throw new InvalidDataException("Exclusion receipt is invalid, stale or outside the expected scope.");
            return receipt;
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Invalid exclusion receipt JSON.", error);
        }
    }

    /// <summary>Checks receipt contents and time only; this does not authenticate a receipt.</summary>
    public static bool IsCurrent(HaExternalExclusionReceipt receipt, DateTimeOffset now) =>
        receipt is not null && receipt.Schema == Schema && receipt.Outcome == Outcome &&
        ValidChallenge(receipt.Challenge) && receipt.OperationId != Guid.Empty &&
        receipt.OperationId != receipt.Challenge.PreviousTransfer &&
        receipt.IssuedAt.Offset == TimeSpan.Zero && receipt.ExpiresAt.Offset == TimeSpan.Zero &&
        receipt.IssuedAt <= now && now < receipt.ExpiresAt &&
        receipt.ExpiresAt - receipt.IssuedAt <= TimeSpan.FromSeconds(60);

    private static void ImportKey(RSA rsa, ReadOnlySpan<byte> key)
    {
        if (key.Length is < 1 or > 1024) throw new InvalidDataException("Invalid signing key size.");
        rsa.ImportSubjectPublicKeyInfo(key, out int consumed);
        if (consumed != key.Length || rsa.KeySize is < 3072 or > 4096)
            throw new InvalidDataException("Invalid RSA signing key.");
    }

    private static byte[] Decode(string? encoded, int maximum)
    {
        if (encoded is null || encoded.Length == 0 || encoded.Length > ((maximum + 2) / 3) * 4)
            throw new InvalidDataException("Invalid base64 size.");
        try
        {
            byte[] bytes = Convert.FromBase64String(encoded);
            if (bytes.Length == 0 || bytes.Length > maximum || Convert.ToBase64String(bytes) != encoded)
                throw new InvalidDataException("Non-canonical base64.");
            return bytes;
        }
        catch (FormatException error) { throw new InvalidDataException("Invalid base64.", error); }
    }

    private static bool ValidChallenge(HaExternalExclusionChallenge? value) =>
        value is not null && Identifier(value.ClusterId) && Identifier(value.Candidate) &&
        Identifier(value.PreviousHolder) && Identifier(value.ExcludedNode) &&
        !string.Equals(value.Candidate, value.ExcludedNode, StringComparison.OrdinalIgnoreCase) &&
        value.Generation != 0 && value.Role is HaExclusiveRole.Configuration or HaExclusiveRole.IngressVip &&
        value.PreviousEpoch != 0 &&
        (value.PreviousHolder == value.Candidate ? value.Epoch == value.PreviousEpoch :
            value.PreviousHolder == value.ExcludedNode && value.PreviousEpoch < ulong.MaxValue && value.Epoch == value.PreviousEpoch + 1) &&
        Hex(value.Nonce, upper: true) &&
        Hex(value.ResourceSha256, upper: false);

    private static bool Identifier(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static bool Hex(string? value, bool upper) => value is { Length: 64 } &&
        value.All(c => c is >= '0' and <= '9' || (upper ? c is >= 'A' and <= 'F' : c is >= 'a' and <= 'f'));

    private static bool UtcDate(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var item) || item.ValueKind != JsonValueKind.String) return false;
        string? text = item.GetString();
        return text is not null && (text.EndsWith('Z') || text.EndsWith("+00:00", StringComparison.Ordinal));
    }
}
