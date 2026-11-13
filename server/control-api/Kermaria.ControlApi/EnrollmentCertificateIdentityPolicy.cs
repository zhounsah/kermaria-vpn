using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Explicit opt-in only. This policy does not validate the certificate chain or revocation.
public sealed class EnrollmentCertificateIdentityPolicy
{
    public string RequiredTemplateOid { get; }
    public string DomainDnsSuffix { get; }

    public EnrollmentCertificateIdentityPolicy(string requiredTemplateOid, string domainDnsSuffix)
    {
        try { var writer = new AsnWriter(AsnEncodingRules.DER); writer.WriteObjectIdentifier(requiredTemplateOid); }
        catch (Exception e) when (e is ArgumentException or CryptographicException) { throw new ArgumentException("OID de modèle invalide.", nameof(requiredTemplateOid), e); }
        if (string.IsNullOrWhiteSpace(domainDnsSuffix) || domainDnsSuffix.Length > 253 ||
            domainDnsSuffix.Split('.').Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new ArgumentException("Suffixe DNS invalide.", nameof(domainDnsSuffix));
        RequiredTemplateOid = requiredTemplateOid;
        DomainDnsSuffix = domainDnsSuffix;
    }

    private string Name(string clientId) => clientId + "." + DomainDnsSuffix;

    internal bool ValidateRequest(CertificateRequest request, string clientId, byte[] csr)
    {
        try
        {
            var csrReader = new AsnReader(csr, AsnEncodingRules.DER);
            var outer = csrReader.ReadSequence(); outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != "1.2.840.10045.4.3.2") return false;
            if(algorithm.HasData&&algorithm.PeekTag().HasSameClassAndValue(Asn1Tag.Null))algorithm.ReadNull(); // Windows certreq emits NULL parameters.
            algorithm.ThrowIfNotEmpty(); outer.ReadBitString(out _); outer.ThrowIfNotEmpty(); csrReader.ThrowIfNotEmpty();
            if (!ExactCommonName(request.SubjectName, Name(clientId))) return false;
            var extensions = request.CertificateExtensions.Cast<X509Extension>().ToArray();
            if (extensions.GroupBy(e => e.Oid?.Value).Any(g => g.Key is null || g.Count() != 1)) return false;
            foreach (var ext in extensions)
            {
                switch (ext.Oid!.Value)
                {
                    case "2.5.29.17": if (!ExactDns(ext, Name(clientId))) return false; break;
                    case "2.5.29.19": if (new X509BasicConstraintsExtension(ext, ext.Critical).CertificateAuthority) return false; break;
                    case "2.5.29.37": if (!ClientEku(ext)) return false; break;
                    case "2.5.29.15": if (!KeyUsage(ext)) return false; break;
                    case "1.3.6.1.4.1.311.21.7": if (!Template(ext)) return false; break;
                    case "1.3.6.1.4.1.311.21.10": if(ext.Critical||!ClientApplicationPolicy(ext))return false;break;
                    case "2.5.29.14":
                        if(ext.Critical||!string.Equals(new X509SubjectKeyIdentifierExtension(ext,false).SubjectKeyIdentifier,new X509SubjectKeyIdentifierExtension(request.PublicKey,false).SubjectKeyIdentifier,StringComparison.OrdinalIgnoreCase))return false;
                        break;
                    default: return false;
                }
            }
            return true;
        }
        catch (Exception e) when (e is AsnContentException or ArgumentException or CryptographicException or InvalidOperationException) { return false; }
    }

    internal bool ValidateCertificate(X509Certificate2 certificate, string clientId)
    {
        try
        {
            var extensions = certificate.Extensions.Cast<X509Extension>().ToArray();
            var san = extensions.Where(e => e.Oid?.Value == "2.5.29.17").ToArray();
            var template = extensions.Where(e => e.Oid?.Value == "1.3.6.1.4.1.311.21.7").ToArray();
            var eku = extensions.Where(e => e.Oid?.Value == "2.5.29.37").ToArray();
            var constraints = extensions.Where(e => e.Oid?.Value == "2.5.29.19").ToArray();
            var usage = extensions.Where(e => e.Oid?.Value == "2.5.29.15").ToArray();
            return san.Length == 1 && ExactDns(san[0], Name(clientId)) && template.Length == 1 && Template(template[0]) &&
                eku.Length == 1 && ClientEku(eku[0]) && constraints.Length <= 1 &&
                constraints.All(e => !new X509BasicConstraintsExtension(e, e.Critical).CertificateAuthority) &&
                usage.Length <= 1 && usage.All(KeyUsage);
        }
        catch (Exception e) when (e is AsnContentException or ArgumentException or CryptographicException or InvalidOperationException) { return false; }
    }

    private static bool ExactCommonName(X500DistinguishedName subject, string expected)
    {
        var reader = new AsnReader(subject.RawData, AsnEncodingRules.DER);
        var name = reader.ReadSequence(); int count = 0; string? cn = null;
        while (name.HasData)
        {
            var set = name.ReadSetOf();
            while (set.HasData)
            {
                var attr = set.ReadSequence(); var oid = attr.ReadObjectIdentifier();
                if (oid == "2.5.4.3")
                {
                    count++; var tag = attr.PeekTag();
                    if (tag.TagClass != TagClass.Universal || tag.TagValue is not (12 or 19 or 20 or 30)) return false;
                    cn = attr.ReadCharacterString((UniversalTagNumber)tag.TagValue);
                }
                else attr.ReadEncodedValue();
                attr.ThrowIfNotEmpty();
            }
        }
        reader.ThrowIfNotEmpty();
        return count == 1 && string.Equals(cn, expected, StringComparison.OrdinalIgnoreCase);
    }

    private static bool ExactDns(X509Extension extension, string expected)
    {
        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence(); var tag = new Asn1Tag(TagClass.ContextSpecific, 2); int count = 0;
        while (sequence.HasData)
        {
            if (!sequence.PeekTag().HasSameClassAndValue(tag)) return false;
            if (!string.Equals(sequence.ReadCharacterString(UniversalTagNumber.IA5String, tag), expected, StringComparison.OrdinalIgnoreCase)) return false;
            count++;
        }
        reader.ThrowIfNotEmpty(); return count == 1;
    }

    private bool Template(X509Extension extension)
    {
        var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER); var seq = reader.ReadSequence();
        if (seq.ReadObjectIdentifier() != RequiredTemplateOid) return false;
        if (seq.HasData && seq.ReadInteger() < 0) return false;
        if (seq.HasData && seq.ReadInteger() < 0) return false;
        seq.ThrowIfNotEmpty(); reader.ThrowIfNotEmpty(); return true;
    }
    private static bool ClientEku(X509Extension extension)
    {
        var usages = new X509EnhancedKeyUsageExtension(extension, extension.Critical).EnhancedKeyUsages;
        return usages.Count == 1 && usages[0].Value == "1.3.6.1.5.5.7.3.2";
    }
    private static bool ClientApplicationPolicy(X509Extension extension)
    {
        var reader=new AsnReader(extension.RawData,AsnEncodingRules.DER);var policies=reader.ReadSequence();
        var policy=policies.ReadSequence();if(policy.ReadObjectIdentifier()!="1.3.6.1.5.5.7.3.2")return false;
        policy.ThrowIfNotEmpty();policies.ThrowIfNotEmpty();reader.ThrowIfNotEmpty();return true;
    }
    private static bool KeyUsage(X509Extension extension)
    {
        var usage = new X509KeyUsageExtension(extension, extension.Critical).KeyUsages;
        return (usage & X509KeyUsageFlags.DigitalSignature) != 0 && (usage & (X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign)) == 0;
    }
}
