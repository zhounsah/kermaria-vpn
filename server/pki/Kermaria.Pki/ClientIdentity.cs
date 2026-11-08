using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Pki;

internal static class ClientIdentity
{
    private const string Prefix = "urn:kermaria:update:PREPRODUCTION_CANDIDATE:";

    internal static void ValidateUri(string value)
    {
        if (!value.StartsWith(Prefix, StringComparison.Ordinal)) throw new ArgumentException("URI client hors organisation ou profil candidat.");
        string[] parts = value[Prefix.Length..].Split(':');
        if (parts.Length != 2 || !IsValidId(parts[0]) || !IsValidId(parts[1]) || !Uri.TryCreate(value, UriKind.Absolute, out var parsed) || parsed.OriginalString != value)
            throw new ArgumentException("Organisation ou identifiant client URI invalide.");
    }

    private static bool IsValidId(string id) => id.Length is >= 1 and <= 64 && id[0] != '-' && id[^1] != '-' && id.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-');

    internal static CertificateRequest CreateRequest(string cn, ECDsa key, string? uri)
    {
        var request = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
        if (uri is not null)
        {
            ValidateUri(uri);
            var names = new SubjectAlternativeNameBuilder();
            names.AddUri(new Uri(uri, UriKind.Absolute));
            request.CertificateExtensions.Add(names.Build());
        }
        return request;
    }

    internal static void VerifyRequestedUri(CertificateRequest request, string approvedUri)
    {
        ValidateUri(approvedUri);
        if (request.CertificateExtensions.Count != 1 || request.CertificateExtensions[0].Oid?.Value != "2.5.29.17")
            throw new CryptographicException("CSR client : une unique extension SAN URI est requise.");
        try
        {
            var reader = new AsnReader(request.CertificateExtensions[0].RawData, AsnEncodingRules.DER);
            var names = reader.ReadSequence();
            string requested = names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6));
            names.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            if (!string.Equals(requested, approvedUri, StringComparison.Ordinal)) throw new CryptographicException("URI CSR différente de l'identité approuvée.");
        }
        catch (AsnContentException ex) { throw new CryptographicException("SAN CSR client invalide ou non unique.", ex); }
        // CSR extensions are untrusted; only the validated URI is reconstructed by the issuer.
        request.CertificateExtensions.Clear();
    }
}
