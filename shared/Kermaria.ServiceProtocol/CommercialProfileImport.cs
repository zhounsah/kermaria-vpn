using System.Text.Json.Serialization;

namespace Kermaria.ServiceProtocol;

public sealed record CommercialProfileImportInput(string? FilePath = null, string? CrlUrl = null, string? ReviewToken = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsEndpointPins = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsEndpointPinSets = false)
{
    public void Validate(string operation)
    {
        if (operation == "ReviewCommercialProfile")
        {
            if (ReviewToken is not null || (SupportsEndpointPinSets && !SupportsEndpointPins) || FilePath is not { Length: > 0 and <= 1024 } ||
                !Path.IsPathFullyQualified(FilePath) || FilePath.StartsWith('\\') || FilePath.Any(char.IsControl) ||
                !string.Equals(Path.GetExtension(FilePath), ".json", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Fichier de connexion local requis.");
            if (CrlUrl is not null && !ValidCrlUrl(CrlUrl)) throw new InvalidDataException("Adresse de révocation invalide.");
        }
        else if (operation != "ImportCommercialProfile" || FilePath is not null || CrlUrl is not null || SupportsEndpointPins || SupportsEndpointPinSets ||
            ReviewToken is not { Length: 64 } || !ReviewToken.All(Uri.IsHexDigit))
            throw new InvalidDataException("Confirmation de profil invalide.");
    }

    public static bool ValidCrlUrl(string? value) => value is { Length: > 0 and <= 2048 } &&
        !value.Any(char.IsControl) && Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttp && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0;
}

public sealed record CommercialProfileImportReview(string Token, DateTimeOffset ExpiresAt, string ProfileId,
    string Name, string Server, string Organization, string Hub, string Authentication, bool EthernetDhcp,
    string RootSubject, string RootSha256, string ServerCertificateSha256, string ProfileHash, string CrlUrl,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CommercialProfileEndpointReview[]? Endpoints = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CommercialProfileClientAuthorityReview? ClientCertificateAuthority = null);

public sealed record CommercialProfileClientAuthorityReview(string Subject, string IssuerSha256, string CrlUrl);

public sealed record CommercialProfileEndpointReview(string Address, ushort Port, string ServerCertificateSha256,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? AdditionalServerCertificateSha256 = null);
