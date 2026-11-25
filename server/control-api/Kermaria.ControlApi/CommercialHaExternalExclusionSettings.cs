using System.Security.Cryptography;
using Kermaria.Configuration;

internal sealed record CommercialHaExternalExclusionSettings(
    string ApiUrl, string ServerCertificateSha256, string ClientCertificateSha256,
    string SigningKeySpki, int TimeoutMs = 5000)
{
    internal void Validate()
    {
        if (string.IsNullOrEmpty(ApiUrl) || ApiUrl.Length > 2048 ||
            ApiUrl.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\') ||
            !ApiUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
            !Uri.TryCreate(ApiUrl, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || string.IsNullOrEmpty(uri.Host) ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            ApiUrl.Contains('?') || ApiUrl.Contains('#'))
            throw new InvalidDataException("Invalid external exclusion endpoint");
        string decoded = Uri.UnescapeDataString(ApiUrl);
        int authorityEnd = ApiUrl.IndexOf('/', 8);
        string authority = authorityEnd < 0 ? ApiUrl[8..] : ApiUrl[8..authorityEnd];
        if (authority.Contains('@') || decoded.Any(c => char.IsControl(c) || c == '\\'))
            throw new InvalidDataException("Invalid external exclusion endpoint");
        ParsePin(ServerCertificateSha256);
        ParsePin(ClientCertificateSha256);
        if (TimeoutMs is < 1 or > 30000)
            throw new InvalidDataException("Invalid external exclusion timeout");
        _ = GetSigningKey();
    }

    internal byte[] GetSigningKey()
    {
        if (string.IsNullOrEmpty(SigningKeySpki) || SigningKeySpki.Length > 1368 ||
            SigningKeySpki.Any(char.IsWhiteSpace))
            throw new InvalidDataException("Invalid external exclusion signing key");
        try
        {
            byte[] key = Convert.FromBase64String(SigningKeySpki);
            if (key.Length == 0 || Convert.ToBase64String(key) != SigningKeySpki)
                throw new InvalidDataException("Invalid external exclusion signing key");
            HaExternalExclusionVerifier.ValidateSigningKey(key);
            return key;
        }
        catch (FormatException e)
        {
            throw new InvalidDataException("Invalid external exclusion signing key", e);
        }
        catch (CryptographicException e)
        {
            throw new InvalidDataException("Invalid external exclusion signing key", e);
        }
    }

    internal static byte[] ParsePin(string pin)
    {
        if (pin is null || pin.Length != 64 || !pin.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid certificate SHA-256 pin");
        return Convert.FromHexString(pin);
    }
}
