using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;

namespace Kermaria.Crl;

public sealed record CrlSettings(string CrlPath, string IssuerCertificatePath, string IssuerSha256, int RenewWarningHours);
public sealed record ValidCrl(byte[] Bytes, DateTimeOffset ThisUpdate, DateTimeOffset NextUpdate);

public static class CrlValidator
{
    public static ValidCrl Read(CrlSettings settings, DateTimeOffset now)
    {
        // Bound input sizes before decoding. No private keys are loaded.
        byte[] certBytes = ReadBounded(settings.IssuerCertificatePath, 128 * 1024);
        byte[] bytes = ReadBounded(settings.CrlPath, 16 * 1024 * 1024);
        return Validate(certBytes, bytes, settings.IssuerSha256, now);
    }

    public static ValidCrl Validate(byte[] certBytes, byte[] bytes, string issuerSha256, DateTimeOffset now)
    {
        if (certBytes.Length is 0 or > 131072 || bytes.Length is 0 or > 16777216) throw new CryptographicException("Taille de fichier invalide.");
        using var issuer = X509CertificateLoader.LoadCertificate(certBytes);
        byte[] expected = Convert.FromHexString(issuerSha256);
        if (expected.Length != 32 || !CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(issuer.RawData)))
            throw new CryptographicException("Empreinte du certificat émetteur incorrecte.");
        if (now < issuer.NotBefore.ToUniversalTime() || now >= issuer.NotAfter.ToUniversalTime())
            throw new CryptographicException("Certificat émetteur hors validité.");
        var usage = issuer.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
        if (usage is null || !usage.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign))
            throw new CryptographicException("Droit cRLSign absent.");
        // Load parses all revocation entries and rejects unsupported/malformed CRLs; it does not verify signatures.
        CertificateRevocationListBuilder.Load(bytes, out _);
        var reader = new AsnReader(bytes, AsnEncodingRules.DER);
        var outer = reader.ReadSequence();
        byte[] tbs = outer.ReadEncodedValue().ToArray();
        byte[] outerAlgorithm = outer.ReadEncodedValue().ToArray();
        byte[] signature = outer.ReadBitString(out int unused);
        if (unused != 0 || outer.HasData || reader.HasData) throw new CryptographicException("Structure CRL invalide.");
        var bodyReader = new AsnReader(tbs, AsnEncodingRules.DER);
        var body = bodyReader.ReadSequence();
        if (body.HasData && body.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            if (body.ReadInteger() != 1) throw new CryptographicException("Version CRL non prise en charge.");
        byte[] innerAlgorithm = body.ReadEncodedValue().ToArray();
        if (!innerAlgorithm.AsSpan().SequenceEqual(outerAlgorithm)) throw new CryptographicException("Algorithmes incohérents.");
        byte[] issuerName = body.ReadEncodedValue().ToArray();
        if (!issuerName.AsSpan().SequenceEqual(issuer.SubjectName.RawData)) throw new CryptographicException("Émetteur CRL incorrect.");
        DateTimeOffset thisUpdate = ReadTime(body);
        DateTimeOffset nextUpdate = ReadTime(body);
        if (thisUpdate > now || nextUpdate <= now || nextUpdate <= thisUpdate)
            throw new CryptographicException("CRL pas encore valide ou expirée.");
        // CRL-wide critical extensions (including delta CRL and issuing distribution point) need dedicated semantics.
        if (body.HasData && body.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var entries = body.ReadSequence();
            while (entries.HasData)
            {
                var entry = entries.ReadSequence();
                var serial = entry.ReadIntegerBytes();
                if (serial.IsEmpty || (serial.Span[0] & 0x80) != 0) throw new CryptographicException("Numéro de série invalide.");
                ReadTime(entry);
                if (entry.HasData)
                {
                    var entryExtensions = entry.ReadSequence();
                    while (entryExtensions.HasData)
                    {
                        var ext = entryExtensions.ReadSequence();
                        string oid = ext.ReadObjectIdentifier();
                        bool critical = ext.HasData && ext.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && ext.ReadBoolean();
                        byte[] value = ext.ReadOctetString();
                        ext.ThrowIfNotEmpty();
                        if (critical || (oid != "2.5.29.21" && oid != "2.5.29.24")) throw new CryptographicException("Extension d'entrée CRL non prise en charge.");
                        var valueReader = new AsnReader(value, AsnEncodingRules.DER);
                        if (oid == "2.5.29.21")
                        {
                            var reason = valueReader.ReadEnumeratedValue<X509RevocationReason>();
                            if (!Enum.IsDefined(reason) || reason == X509RevocationReason.RemoveFromCrl) throw new CryptographicException("Motif CRL non pris en charge.");
                        }
                        else valueReader.ReadGeneralizedTime();
                        valueReader.ThrowIfNotEmpty();
                    }
                }
                entry.ThrowIfNotEmpty();
            }
        }
        if (body.HasData)
        {
            var extensionsWrapper = body.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
            var extensions = extensionsWrapper.ReadSequence();
            while (extensions.HasData)
            {
                var ext = extensions.ReadSequence();
                string oid = ext.ReadObjectIdentifier();
                bool critical = ext.HasData && ext.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && ext.ReadBoolean();
                ext.ReadOctetString();
                if (ext.HasData || critical || oid == "2.5.29.27" || oid == "2.5.29.28")
                    throw new CryptographicException("Extension CRL non prise en charge.");
            }
            extensionsWrapper.ThrowIfNotEmpty();
        }
        body.ThrowIfNotEmpty(); bodyReader.ThrowIfNotEmpty();
        var algorithmReader = new AsnReader(outerAlgorithm, AsnEncodingRules.DER);
        var algorithm = algorithmReader.ReadSequence();
        string algorithmOid = algorithm.ReadObjectIdentifier();
        HashAlgorithmName hash = algorithmOid switch
        {
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
            _ => throw new CryptographicException("Algorithme de signature non pris en charge.")
        };
        bool valid;
        if (algorithmOid.StartsWith("1.2.840.113549.1.1.", StringComparison.Ordinal))
        {
            if (algorithm.HasData) algorithm.ReadNull();
            using RSA? rsa = issuer.GetRSAPublicKey();
            valid = rsa is not null && rsa.VerifyData(tbs, signature, hash, RSASignaturePadding.Pkcs1);
        }
        else
        {
            using ECDsa? ecdsa = issuer.GetECDsaPublicKey();
            valid = ecdsa is not null && ecdsa.VerifyData(tbs, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        }
        algorithm.ThrowIfNotEmpty(); algorithmReader.ThrowIfNotEmpty();
        if (!valid) throw new CryptographicException("Signature CRL invalide.");
        return new ValidCrl(bytes, thisUpdate, nextUpdate);
    }

    private static DateTimeOffset ReadTime(AsnReader reader) => reader.PeekTag().TagValue switch
    {
        (int)UniversalTagNumber.UtcTime => reader.ReadUtcTime(),
        (int)UniversalTagNumber.GeneralizedTime => reader.ReadGeneralizedTime(),
        _ => throw new CryptographicException("Date CRL absente ou invalide.")
    };
    private static byte[] ReadBounded(string path, int max)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (stream.Length <= 0 || stream.Length > max) throw new IOException("Taille de fichier invalide.");
        byte[] result = new byte[(int)stream.Length];
        stream.ReadExactly(result);
        return result;
    }
}
