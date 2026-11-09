using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Crl;

string dir = Path.Combine(AppContext.BaseDirectory, "fixtures");
Directory.CreateDirectory(dir);
using RSA key = RSA.Create(2048);
var request = new CertificateRequest("CN=Fixture CRL", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign, true));
using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
string certPath = Path.Combine(dir, "issuer.der");
string crlPath = Path.Combine(dir, "test.crl");
File.WriteAllBytes(certPath, cert.Export(X509ContentType.Cert));
var settings = new CrlSettings(crlPath, certPath, Convert.ToHexString(SHA256.HashData(cert.RawData)), 24);
var now = DateTimeOffset.UtcNow;
var builder = new CertificateRevocationListBuilder();
byte[] valid = builder.Build(cert, BigInteger.One, now.AddHours(3), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-2));
File.WriteAllBytes(crlPath, valid);
int count = 0;
void Check(string name, Action action, bool shouldPass)
{
    bool passed;
    try { action(); passed = true; } catch { passed = false; }
    if (passed != shouldPass) throw new Exception($"Échec : {name}");
    Console.WriteLine($"PASS {name}"); count++;
}
Check("CRL valide", () => CrlValidator.Read(settings, now), true);
string checkpointPath = Path.Combine(dir, "checkpoint.json");
if (File.Exists(checkpointPath)) File.Delete(checkpointPath);
var checkpoint = new PublicationCheckpoint(checkpointPath);
byte[] newer = builder.Build(cert, new BigInteger(2), now.AddHours(3), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-2));
Check("checkpoint initial", () => checkpoint.Accept(newer, settings.IssuerSha256), true);
Check("checkpoint idempotent", () => checkpoint.Accept(newer, settings.IssuerSha256), true);
Check("retour arrière CRL", () => checkpoint.Accept(valid, settings.IssuerSha256), false);
Check("checkpoint autre CA", () => checkpoint.Accept(newer, new string('0', 64)), false);
Check("expiration", () => CrlValidator.Read(settings, now.AddHours(4)), false);
Check("pas encore valide", () => CrlValidator.Read(settings, now.AddHours(-1)), false);
Check("empreinte incorrecte", () => CrlValidator.Read(settings with { IssuerSha256 = new string('0', 64) }, now), false);
byte[] tampered = (byte[])valid.Clone(); tampered[^1] ^= 1; File.WriteAllBytes(crlPath, tampered);
Check("signature altérée", () => CrlValidator.Read(settings, now), false);
File.WriteAllBytes(crlPath, valid[..(valid.Length / 2)]);
Check("CRL tronquée", () => CrlValidator.Read(settings, now), false);
File.Delete(crlPath);
Check("CRL absente", () => CrlValidator.Read(settings, now), false);
File.WriteAllBytes(crlPath, valid);
Console.WriteLine($"{count} contrôles réussis ; clés éphémères de test uniquement.");
await FreshCrlMirrorTests.RunAsync();

