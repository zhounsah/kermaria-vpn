using System.Formats.Asn1;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Crl;

/// <summary>Vérifie une identité et une CRL récupérée à chaque appel ; échec fermé par exception.</summary>
public static class FreshCrlVerifier
{
    public static async Task VerifyLeafAsync(X509Certificate2 leaf, byte[] issuerDer, string pin, string url, string statePath, TimeSpan timeout, CancellationToken cancellationToken = default, string? SourceDistributionPoint = null)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(issuerDer);
        if (leaf.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority)) throw new CryptographicException("Un certificat terminal est requis.");
        if (issuerDer.Length is 0 or > 131072) throw new CryptographicException("Taille de certificat émetteur invalide.");
        if (string.IsNullOrWhiteSpace(statePath) || !Path.IsPathFullyQualified(statePath)) throw new ArgumentException("Chemin absolu de checkpoint requis.", nameof(statePath));
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(5)) throw new ArgumentOutOfRangeException(nameof(timeout));
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp || !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment)) throw new ArgumentException("URL HTTP CRL absolue requise.", nameof(url));
        ValidateDistributionPoint(leaf, SourceDistributionPoint ?? url);
        byte[] expected = Convert.FromHexString(pin);
        if (expected.Length != 32) throw new CryptographicException("Empreinte SHA-256 invalide.");
        using var issuer = X509CertificateLoader.LoadCertificate(issuerDer);
        if (!CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(issuer.RawData))) throw new CryptographicException("Épinglage émetteur invalide.");
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(issuer);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // CRL vérifiée explicitement ci-dessous.
        chain.ChainPolicy.DisableCertificateDownloads = true;
        if (!chain.Build(leaf) || chain.ChainElements.Count != 2 || !chain.ChainElements[1].Certificate.RawData.AsSpan().SequenceEqual(issuer.RawData)) throw new CryptographicException("Chaîne directe vers la CA épinglée invalide.");
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > 16777216) throw new CryptographicException("CRL trop volumineuse.");
        await using var input = await response.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] block = new byte[8192];
        int count;
        while ((count = await input.ReadAsync(block.AsMemory(), limit.Token).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + count > 16777216) throw new CryptographicException("CRL trop volumineuse.");
            buffer.Write(block, 0, count);
        }
        limit.Token.ThrowIfCancellationRequested();
        ValidateFetched(leaf, issuer.RawData, pin, buffer.ToArray(), statePath, DateTimeOffset.UtcNow);
    }

    internal static void ValidateDistributionPoint(X509Certificate2 leaf, string url)
    {
        if (string.IsNullOrEmpty(url) || url.Length > 4096 ||
            DistributionPointUrls(leaf).Count(point => string.Equals(point, url, StringComparison.Ordinal)) != 1)
            throw new CryptographicException("Point de distribution CRL absent ou ambigu dans le certificat.");
    }

    public static IReadOnlyList<string> DistributionPointUrls(X509Certificate2 leaf)
    {
        var extensions = leaf.Extensions.Cast<X509Extension>().Where(x => x.Oid?.Value == "2.5.29.31").ToArray();
        if (extensions.Length != 1) throw new CryptographicException("Point de distribution CRL absent ou ambigu.");
        try
        {
            if (extensions[0].RawData.Length > 32768)
                throw new CryptographicException("Point de distribution CRL invalide ou trop volumineux.");
            var reader = new AsnReader(extensions[0].RawData, AsnEncodingRules.DER);
            var points = reader.ReadSequence();
            int pointCount = 0;
            var urls = new List<string>();
            while (points.HasData)
            {
                if (++pointCount > 32) throw new CryptographicException("Trop de points de distribution CRL.");
                var point = points.ReadSequence();
                var distributionPoint = point.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                var fullName = distributionPoint.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
                if (!fullName.HasData) throw new CryptographicException("Point de distribution CRL vide.");
                while (fullName.HasData)
                {
                    if (urls.Count >= 32) throw new CryptographicException("Trop de noms de distribution CRL.");
                    string certificateUrl = fullName.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6));
                    if (certificateUrl.Length is 0 or > 4096) throw new CryptographicException("Nom de distribution CRL invalide.");
                    urls.Add(certificateUrl);
                }
                distributionPoint.ThrowIfNotEmpty(); point.ThrowIfNotEmpty();
            }
            reader.ThrowIfNotEmpty();
            return urls;
        }
        catch (AsnContentException ex) { throw new CryptographicException("Point de distribution CRL invalide ou non pris en charge.", ex); }
    }

    internal static void ValidateFetched(X509Certificate2 leaf, byte[] issuerDer, string pin, byte[] crl, string statePath, DateTimeOffset now)
    {
        CrlValidator.Validate(issuerDer, crl, pin, now);
        // Persist even on revocation so that the next call cannot fall back to an older CRL.
        new PublicationCheckpoint(statePath).Accept(crl, pin);
        if (ContainsSerial(crl, leaf.SerialNumber)) throw new CryptographicException("Certificat révoqué.");
    }

    internal static bool ContainsSerial(byte[] crl, string serial)
    {
        string expected = Normalize(serial);
        var outer = new AsnReader(crl, AsnEncodingRules.DER).ReadSequence();
        var body = outer.ReadSequence();
        if (body.PeekTag().HasSameClassAndValue(Asn1Tag.Integer)) body.ReadInteger();
        body.ReadEncodedValue(); body.ReadEncodedValue(); // algorithme, émetteur
        body.ReadEncodedValue(); body.ReadEncodedValue(); // thisUpdate, nextUpdate
        if (!body.HasData || !body.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence)) return false;
        var entries = body.ReadSequence();
        while (entries.HasData)
        {
            var entry = entries.ReadSequence();
            byte[] number = entry.ReadIntegerBytes().ToArray();
            if (number.Length == 0 || (number[0] & 0x80) != 0) throw new CryptographicException("Numéro révoqué invalide.");
            if (Normalize(Convert.ToHexString(number)) == expected) return true;
        }
        return false;
    }
    private static string Normalize(string serial)
    {
        if (string.IsNullOrEmpty(serial) || serial.Length % 2 != 0) throw new CryptographicException("Numéro de série invalide.");
        string hex = Convert.ToHexString(Convert.FromHexString(serial)).TrimStart('0');
        return hex.Length == 0 ? "0" : hex;
    }
}
