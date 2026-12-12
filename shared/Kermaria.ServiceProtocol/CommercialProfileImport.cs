using System.Net;
using System.Text.Json.Serialization;

namespace Kermaria.ServiceProtocol;

public sealed record CommercialProfileImportInput(string? FilePath = null, string? CrlUrl = null, string? ReviewToken = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsEndpointPins = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsEndpointPinSets = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsHttpProxyReview = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsWssReview = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CommercialProfileHttpProxy? HttpProxy = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsPasswordGrantReview = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ConfirmPasswordGrantKeySha256 = null)
{
    public void Validate(string operation)
    {
        if (operation == "ReviewCommercialProfile")
        {
            if (ReviewToken is not null || ConfirmPasswordGrantKeySha256 is not null ||
                (SupportsEndpointPinSets && !SupportsEndpointPins) || FilePath is not { Length: > 0 and <= 1024 } ||
                !Path.IsPathFullyQualified(FilePath) || FilePath.StartsWith('\\') || FilePath.Any(char.IsControl) ||
                !string.Equals(Path.GetExtension(FilePath), ".json", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Fichier de connexion local requis.");
            if (CrlUrl is not null && !ValidCrlUrl(CrlUrl)) throw new InvalidDataException("Adresse de révocation invalide.");
            if (HttpProxy is { } proxy && (!SupportsHttpProxyReview || !proxy.IsValid()))
                throw new InvalidDataException("Proxy HTTP CONNECT IPv4 invalide.");
        }
        else if (operation != "ImportCommercialProfile" || FilePath is not null || CrlUrl is not null || SupportsEndpointPins || SupportsEndpointPinSets ||
            SupportsHttpProxyReview || SupportsWssReview || SupportsPasswordGrantReview || HttpProxy is not null ||
            ConfirmPasswordGrantKeySha256 is { } digest && !ValidFingerprint(digest) ||
            ReviewToken is not { Length: 64 } || !ReviewToken.All(Uri.IsHexDigit))
            throw new InvalidDataException("Confirmation de profil invalide.");
    }

    public static bool ValidCrlUrl(string? value) => value is { Length: > 0 and <= 2048 } &&
        !value.Any(char.IsControl) && Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttp && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0;

    public static bool ValidFingerprint(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);
}

public sealed record CommercialProfileImportReview(string Token, DateTimeOffset ExpiresAt, string ProfileId,
    string Name, string Server, string Organization, string Hub, string Authentication, bool EthernetDhcp,
    string RootSubject, string RootSha256, string ServerCertificateSha256, string ProfileHash, string CrlUrl,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CommercialProfileEndpointReview[]? Endpoints = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CommercialProfileClientAuthorityReview? ClientCertificateAuthority = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CommercialProfileHttpProxy? HttpProxy = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Uri? WssEndpoint = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? PasswordGrantKeySha256 = null);

public sealed record CommercialProfileHttpProxy(string Address, ushort Port)
{
    public bool IsValid()
    {
        if (Port == 0 || !IPAddress.TryParse(Address, out var address) || address.ToString() != Address)
            return false;
        var bytes = address.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] is > 0 and < 224 and not 127 &&
            !(bytes[0] == 169 && bytes[1] == 254) && !(bytes[0] == 198 && bytes[1] is 18 or 19);
    }

    public static CommercialProfileHttpProxy? Parse(string value)
    {
        if (!IPEndPoint.TryParse(value, out var endpoint) || endpoint.ToString() != value) return null;
        var proxy = new CommercialProfileHttpProxy(endpoint.Address.ToString(), (ushort)endpoint.Port);
        return proxy.IsValid() ? proxy : null;
    }
}

public sealed record CommercialProfileClientAuthorityReview(string Subject, string IssuerSha256, string CrlUrl);

public sealed record CommercialProfileEndpointReview(string Address, ushort Port, string ServerCertificateSha256,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? AdditionalServerCertificateSha256 = null);
