using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed record ClientClaims(string Mode, string ProfileHash, string Organization, string Hub,
    Guid GuestSmbiosUuid, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt, string ControllerSha256);
internal static class Signer
{
    internal static void Run(string mode, string input, string output, X509Certificate2 cert)
    {
        byte[] payload = Policy.ReadBounded(input, 8192);
        if (mode == "--sign") _ = Policy.Parse(payload);
        else if (mode == "--sign-envelope") ValidateClaims(payload);
        else throw new ArgumentException("Mode de signature inconnu");
        using RSA? rsa = cert.GetRSAPrivateKey(); using ECDsa? ec = cert.GetECDsaPrivateKey();
        byte[] signature = rsa is not null ? rsa.SignData(payload, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) :
            ec is not null ? ec.SignData(payload, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation) :
            throw new AuthenticationException("Clé RSA ou ECDSA inaccessible");
        byte[] result = mode == "--sign" ? signature : JsonSerializer.SerializeToUtf8Bytes(new { Payload = Convert.ToBase64String(payload), Signature = Convert.ToBase64String(signature) });
        using var outputStream = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None); outputStream.Write(result); outputStream.Flush(true);
    }
    internal static void ValidateClaims(byte[] bytes)
    {
        var strict = new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true, AllowDuplicateProperties = false, MaxDepth = 4 };
        var c = JsonSerializer.Deserialize<ClientClaims>(bytes, strict) ?? throw new InvalidDataException();
        static bool Id(string? s) => s is { Length: > 0 and <= 64 } && s.All(x => char.IsAsciiLetterOrDigit(x) || x is '-' or '_');
        static bool Hash(string? s) => s is { Length: 64 } && s.All(Uri.IsHexDigit);
        var now = DateTimeOffset.UtcNow;
        if (c.Mode != "LAB_ONLY" || !Hash(c.ProfileHash) || !Id(c.Organization) || !Id(c.Hub) || c.GuestSmbiosUuid == Guid.Empty ||
            !StringComparer.OrdinalIgnoreCase.Equals(c.ControllerSha256, Policy.ControllerHash) || c.NotBefore > now || c.ExpiresAt <= now ||
            c.ExpiresAt <= c.NotBefore || c.ExpiresAt - c.NotBefore > TimeSpan.FromHours(24)) throw new AuthenticationException("Claims client LAB_ONLY refusés");
    }
}
