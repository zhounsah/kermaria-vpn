using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

const string uri = "urn:kermaria:update:LAB_ONLY:org:client";
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
byte[] pub = key.ExportSubjectPublicKeyInfo();
CertificateRequest Request(string san, params string[] usages)
{
    var r = new CertificateRequest("CN=test ephemeral", key, HashAlgorithmName.SHA256);
    var b = new SubjectAlternativeNameBuilder(); b.AddUri(new Uri(san)); r.CertificateExtensions.Add(b.Build());
    var oids = new OidCollection(); foreach (var u in usages) oids.Add(new Oid(u));
    r.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, false));
    return r;
}
void Reject(string label, Action action)
{
    try { action(); } catch (Exception e) when (e is InvalidDataException or CryptographicException or System.Formats.Asn1.AsnContentException) { Console.WriteLine($"OK refus : {label}"); return; }
    throw new Exception($"Acceptation inattendue : {label}");
}
const string client = "1.3.6.1.5.5.7.3.2", signing = "1.3.6.1.5.5.7.3.3";
var req = Request(uri, client);
byte[] csr = req.CreateSigningRequest();
var parsed = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
Enrollment.ValidateExtensions(parsed.CertificateExtensions, uri);
if (!parsed.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(pub)) throw new Exception("Clé CSR incorrecte");
csr[^1] ^= 1;
Reject("signature CSR altérée", () => CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256));
using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
Enrollment.ValidateCertificate(cert, uri, pub);
Enrollment.ProvePossession(cert, key);
Reject("preuve de possession avec clé différente", () => Enrollment.ProvePossession(cert, other));
Reject("mauvaise clé", () => Enrollment.ValidateCertificate(cert, uri, other.ExportSubjectPublicKeyInfo()));
Reject("SAN incorrect", () => Enrollment.ValidateCertificate(cert, uri + "2", pub));
using var code = Request(uri, client, signing).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
Reject("EKU signature de code même combiné", () => Enrollment.ValidateCertificate(code, uri, pub));
using var noClient = Request(uri, signing).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
Reject("EKU client absent", () => Enrollment.ValidateCertificate(noClient, uri, pub));
using var chain = new X509Chain();
chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
if (chain.Build(cert)) throw new Exception("Certificat autosigné non approuvé accepté");
Console.WriteLine("OK chaîne non approuvée refusée ; tests éphémères en mémoire uniquement");
var caReq = Request(uri, client);
caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
using var ca = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
Reject("certificat CA", () => Enrollment.ValidateCertificate(ca, uri, pub));
var noSanReq = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
noSanReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(client) }, false));
using var noSan = noSanReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
Reject("SAN absent", () => Enrollment.ValidateCertificate(noSan, uri, pub));
var multipleReq = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256);
var multipleSan = new SubjectAlternativeNameBuilder(); multipleSan.AddUri(new Uri(uri)); multipleSan.AddUri(new Uri(uri));
multipleReq.CertificateExtensions.Add(multipleSan.Build());
multipleReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(client) }, false));
using var multiple = multipleReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
Reject("URI multiples", () => Enrollment.ValidateCertificate(multiple, uri, pub));
