using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

// The envelope signs the original payload bytes; JSON text is never reserialized for verification.
internal sealed record LabL3Envelope(string Payload, string Signature);
internal sealed record LabL3Claims(string Mode, string ProfileHash, string Organization, string Hub,
    Guid GuestSmbiosUuid, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt, string ControllerSha256);
internal sealed record VerifiedLabL3Authorization(DateTimeOffset NotBefore, DateTimeOffset ExpiresAt)
{
    internal void CheckTime(DateTimeOffset now)
    {
        if (now < NotBefore || now >= ExpiresAt) throw new AuthenticationException("Autorisation LAB_ONLY expirée ou prématurée");
    }
}

internal static class SignedLabL3Authorization
{
    private static readonly JsonSerializerOptions Strict = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, RespectNullableAnnotations = true, AllowDuplicateProperties = false, MaxDepth = 8 };

    internal static VerifiedLabL3Authorization Validate(L3ActiveProfile profile)
    {
        string name = profile.LabAuthorization ?? throw new InvalidDataException("Autorisation absente");
        if (name.Length is < 6 or > 100 || !name.EndsWith(".json", StringComparison.Ordinal) ||
            name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) || name.Contains("..", StringComparison.Ordinal))
            throw new InvalidDataException("Nom d'autorisation invalide");
        string directory = L3ActiveProfiles.DirectoryPath;
        byte[] envelope = ReadProtected(Path.Combine(directory, name), 16384);
        byte[] config = ReadProtected(Path.Combine(directory, "ManagedAdapters", "managed-channel.json"), 8192);
        using var json = ParseManagedChannel(config);
        var settings = json.RootElement;
        if (settings.GetProperty("schema").GetString() != "kermaria-managed-adapters-v1" ||
            settings.GetProperty("scope").GetProperty("organization_id").GetString() != profile.Organization ||
            !settings.TryGetProperty("lab_guest_smbios_uuid", out var guestElement) ||
            !Guid.TryParse(guestElement.GetString(), out Guid guest) || guest == Guid.Empty)
            throw new InvalidDataException("Périmètre machine LAB_ONLY absent");
        string pin = settings.GetProperty("server_certificate_sha256").GetString() ?? "";
        byte[] pinBytes = ParseHash(pin);
        L3ServiceLab.ValidateCurrentGuest(guest);
        using var store = new X509Store(StoreName.TrustedPeople, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var matches = store.Certificates.Cast<X509Certificate2>().Where(c => CryptographicOperations.FixedTimeEquals(SHA256.HashData(c.RawData), pinBytes)).ToArray();
        try
        {
            if (matches.Length != 1) throw new AuthenticationException("Certificat contrôleur absent ou ambigu");
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(2);
            if (!chain.Build(matches[0]) || chain.ChainElements.Count < 2)
                throw new AuthenticationException("Chaîne ou révocation du contrôleur invalide");
            return ValidateSigned(envelope, profile, pin, guest, matches[0], DateTimeOffset.UtcNow);
        }
        finally { foreach (var cert in matches) cert.Dispose(); }
    }

    internal static JsonDocument ParseManagedChannel(byte[] bytes)
    {
        // Windows PowerShell 5 commonly writes UTF-8 JSON with a BOM. Strip only
        // the exact UTF-8 preamble; all other malformed encodings remain invalid.
        var jsonBytes = bytes.AsMemory();
        if (jsonBytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) jsonBytes = jsonBytes[3..];
        var json = JsonDocument.Parse(jsonBytes, new JsonDocumentOptions { MaxDepth = 8 });
        try { PilotProfilesLab.ValidateUnique(json.RootElement); return json; }
        catch { json.Dispose(); throw; }
    }

    internal static VerifiedLabL3Authorization ValidateSigned(byte[] bytes, L3ActiveProfile profile, string pin,
        Guid guest, X509Certificate2 signer, DateTimeOffset now)
    {
        var envelope = JsonSerializer.Deserialize<LabL3Envelope>(bytes, Strict) ?? throw new InvalidDataException();
        byte[] payload = Convert.FromBase64String(envelope.Payload);
        byte[] signature = Convert.FromBase64String(envelope.Signature);
        if (payload.Length is <= 0 or > 8192 || signature.Length is <= 0 or > 1024) throw new InvalidDataException("Signature LAB_ONLY invalide");
        byte[] expectedPin = ParseHash(pin);
        if (!CryptographicOperations.FixedTimeEquals(expectedPin, SHA256.HashData(signer.RawData))) throw new AuthenticationException("Pin du contrôleur différent");
        bool valid;
        using (RSA? rsa = signer.GetRSAPublicKey())
        using (ECDsa? ec = signer.GetECDsaPublicKey())
            valid = rsa is not null ? rsa.VerifyData(payload, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) :
                ec is not null && ec.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (!valid) throw new AuthenticationException("Signature LAB_ONLY refusée");
        var claims = JsonSerializer.Deserialize<LabL3Claims>(payload, Strict) ?? throw new InvalidDataException();
        if (claims.Mode != "LAB_ONLY" || claims.Organization != profile.Organization || claims.Hub != profile.Hub ||
            guest == Guid.Empty || claims.GuestSmbiosUuid != guest ||
            !CryptographicOperations.FixedTimeEquals(ParseHash(claims.ProfileHash), ParseHash(InstalledPolicy.Hash(profile))) ||
            !CryptographicOperations.FixedTimeEquals(ParseHash(claims.ControllerSha256), expectedPin) ||
            claims.ExpiresAt <= claims.NotBefore || claims.ExpiresAt - claims.NotBefore > TimeSpan.FromHours(24))
            throw new AuthenticationException("Périmètre LAB_ONLY refusé");
        var result = new VerifiedLabL3Authorization(claims.NotBefore, claims.ExpiresAt);
        result.CheckTime(now);
        return result;
    }

    private static byte[] ParseHash(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit)
        ? Convert.FromHexString(value) : throw new InvalidDataException("Empreinte invalide");

    private static byte[] ReadProtected(string path, int maximum)
    {
        var file = new FileInfo(path);
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed || !file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Fichier LAB_ONLY absent ou non local");
        PilotProfilesLab.CheckDirectory(file.Directory!);
        for (DirectoryInfo? d = file.Directory; d is not null; d = d.Parent) L3ServiceLab.RequireDacl(d.GetAccessControl());
        var acl = file.GetAccessControl(); L3ServiceLab.RequireDacl(acl); PilotProfilesLab.CheckAcl(acl);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length <= 0 || input.Length > maximum) throw new InvalidDataException("Taille de fichier LAB_ONLY invalide");
        using var output = new MemoryStream(); input.CopyTo(output); return output.ToArray();
    }
}
