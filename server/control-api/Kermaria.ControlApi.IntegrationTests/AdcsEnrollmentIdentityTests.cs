using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class AdcsEnrollmentIdentityTests
{
    public static void Run()
    {
        const string oid = "1.2.3.4.5";
        var policy = new EnrollmentCertificateIdentityPolicy(oid, "example.test");
        var now = DateTimeOffset.UtcNow;
        var actor = new Principal("admin", "admin", "org-test");
        var path = Path.Combine(Path.GetTempPath(), "kvp-adcs-" + Guid.NewGuid().ToString("N"));
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        static void Reject(Action action) { try { action(); } catch (Exception e) when (e is InvalidDataException or CryptographicException) { return; } throw new Exception("Refus attendu"); }
        static CertificateRequest Request(ECDsa key, string cn = "pc-01.example.test", HashAlgorithmName? hash = null) =>
            new("CN=" + cn, key, hash ?? HashAlgorithmName.SHA256);
        static byte[] Cert(ECDsa key, DateTimeOffset now, string dns = "pc-01.example.test", string template = oid,
            bool upn = false, bool ca = false, bool eku = true, bool malformed = false)
        {
            var req = Request(key); var san = new SubjectAlternativeNameBuilder(); san.AddDnsName(dns);
            if (upn) san.AddUserPrincipalName("other@example.test");
            req.CertificateExtensions.Add(san.Build());
            var writer = new AsnWriter(AsnEncodingRules.DER); writer.PushSequence(); writer.WriteObjectIdentifier(template);
            writer.WriteInteger(1); writer.WriteInteger(0); writer.PopSequence();
            req.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.311.21.7", malformed ? [0x30, 0x01, 0x06] : writer.Encode(), false));
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
            if (eku) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false));
            using var cert = req.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(1)); return cert.RawData;
        }
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr = Request(key, "PC-01.EXAMPLE.TEST").CreateSigningRequest();
            var id = Guid.NewGuid(); var reqKey = Guid.NewGuid(); var approveKey = Guid.NewGuid(); var cert = Cert(key, now);
            using (var store = new UpdateEnrollmentStore(path, _ => true, identityPolicy: policy))
            {
                Reject(() => store.Request(actor, Guid.NewGuid(), "r", "pc-01", Guid.NewGuid(), Request(key, "pc-02.example.test").CreateSigningRequest(), now));
                Reject(() => store.Request(actor, Guid.NewGuid(), "r", "pc-01", Guid.NewGuid(), Request(key, hash: HashAlgorithmName.SHA384).CreateSigningRequest(), now));
                var withUpn = Request(key); var san = new SubjectAlternativeNameBuilder(); san.AddUserPrincipalName("bad@example.test"); withUpn.CertificateExtensions.Add(san.Build());
                Reject(() => store.Request(actor, Guid.NewGuid(), "r", "pc-01", Guid.NewGuid(), withUpn.CreateSigningRequest(), now));
                var damaged = (byte[])csr.Clone(); damaged[^1] ^= 1;
                Reject(() => store.Request(actor, Guid.NewGuid(), "r", "pc-01", Guid.NewGuid(), damaged, now));
                Check(store.Request(actor, reqKey, "r", "pc-01", id, csr, now).Created, "CSR refusé");
                foreach (var bad in new[] { Cert(other, now), Cert(key, now, dns: "pc-02.example.test"), Cert(key, now, template: "1.2.3.4.6"), Cert(key, now, upn: true), Cert(key, now, ca: true), Cert(key, now, eku: false), Cert(key, now, malformed: true) })
                    Reject(() => store.Approve(actor, Guid.NewGuid(), "r", id, bad, now));
                Check(store.Approve(actor, approveKey, "r", id, cert, now).Created, "Certificat refusé");
                using var parsed = X509CertificateLoader.LoadCertificate(cert);
                var entry = store.Read("org-test")[0];
                Check(UpdateMachineIdentity.Resolve(parsed, [entry], now, policy) == "pc-01", "Résolution refusée");
                Check(UpdateMachineIdentity.Resolve(parsed, [entry with { PublicKeySha256 = new string('0', 64) }], now, policy) is null, "Clé ignorée");
                Check(UpdateMachineIdentity.Resolve(parsed, [entry with { Organization = "org-other" }, entry], now, policy) is null, "Organisations ambiguës");
                Check(UpdateMachineIdentity.Resolve(parsed, [entry with { ClientId = "pc-02" }], now, policy) is null, "DNS ignoré");
                Check(!store.Approve(actor, approveKey, "r", id, cert, now).Created, "Rejeu approbation incorrect");
            }
            using (var reopened = new UpdateEnrollmentStore(path, _ => true, identityPolicy: policy))
                Check(!reopened.Approve(actor, approveKey, "r", id, cert, now).Created, "Rejeu après redémarrage incorrect");
            using (var legacy = new UpdateEnrollmentStore(path + ".legacy", _ => true))
                Reject(() => legacy.Request(actor, Guid.NewGuid(), "r", "pc-01", Guid.NewGuid(), csr, now));
            using (var denied = new UpdateEnrollmentStore(path + ".denied", _ => false, identityPolicy: policy))
            {
                var deniedId = Guid.NewGuid(); denied.Request(actor, Guid.NewGuid(), "r", "pc-01", deniedId, csr, now);
                Reject(() => denied.Approve(actor, Guid.NewGuid(), "r", deniedId, cert, now));
            }
            Console.WriteLine("Politique AD CS : tests locaux OK (fixtures uniquement).");
        }
        finally { foreach (var f in new[] { path, path + ".legacy", path + ".denied" }) File.Delete(f); }
    }
}
