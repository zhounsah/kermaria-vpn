using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal sealed record ClientCertificateDecision(bool PinMatches, bool ExpectedClientNameMatches,
    bool AllowedErrors, bool ChainValidated, bool Accepted)
{
    internal const string ExpectedClientDns = "KVP-SPEED8-CLI.lab.home.bzh";

    internal static ClientCertificateDecision Evaluate(X509Certificate2? cert, SslPolicyErrors errors,
        ReadOnlySpan<byte> expectedPin, Func<X509Certificate2, bool> validateChain)
    {
        if (cert is null) return new(false, false, false, false, false);
        bool pin = CryptographicOperations.FixedTimeEquals(SHA256.HashData(cert.RawData), expectedPin);
        bool name = false;
        try { name = cert.MatchesHostname(ExpectedClientDns, allowWildcards: false, allowCommonName: false); }
        catch (CryptographicException) { }
        bool allowed = (errors & ~SslPolicyErrors.RemoteCertificateNameMismatch) == SslPolicyErrors.None;
        bool chain = false;
        if (pin && name && allowed)
        {
            try { chain = validateChain(cert); } catch (Exception e) when (e is CryptographicException or System.Security.Authentication.AuthenticationException) { }
        }
        return new(pin, name, allowed, chain, pin && name && allowed && chain);
    }
}
