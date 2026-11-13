using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class FreshCrlAdmissionTests
{
    internal static async Task RunAsync()
    {
        static void Check(bool value, string message) { if (!value) throw new Exception(message); }
        string dir = Path.Combine(Path.GetTempPath(), "kvp-crl-admission-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256);
        using var cert = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var config = new MachineEndpointSettings("PREPRODUCTION_CANDIDATE", "10.254.213.1", 5443, new string('a', 64), new string('b', 64), "http://example.invalid/crl", dir);
        int attempts = 0; bool offline = false;
        async Task Verify(X509Certificate2 leaf, byte[] issuer, string pin, Uri url, string state, CancellationToken token) {
            await Task.Yield(); attempts++;
            Check(ReferenceEquals(leaf, cert) && issuer.SequenceEqual(cert.RawData) && pin == config.RootCertificateSha256 && url.AbsoluteUri == config.FreshCrlUrl, "Liaison CRL incorrecte");
            if (offline) throw new HttpRequestException("indisponible");
            File.WriteAllText(state, "fixture"); File.WriteAllText(state + ".lock", "");
        }
        try {
            var gate = new FreshCrlAdmission(config, cert.RawData, _ => { }, _ => { }, Verify);
            await gate.VerifyAsync(cert, CancellationToken.None);
            offline = true;
            try { await gate.VerifyAsync(cert, CancellationToken.None); throw new Exception("Cache CRL accepté hors ligne"); }
            catch (HttpRequestException) { }
            Check(attempts == 2, "Contrôle frais non exécuté à chaque admission");
            var rejected = new FreshCrlAdmission(config, cert.RawData, _ => throw new InvalidDataException("ACL"), _ => { }, Verify);
            try { await rejected.VerifyAsync(cert, CancellationToken.None); throw new Exception("ACL invalide acceptée"); }
            catch (InvalidDataException) { }
            Check(attempts == 2, "Vérification appelée après refus ACL");
            try { await FreshCrlConsumer.VerifyEnrollmentAsync("PREPRODUCTION_CANDIDATE", cert, null, CancellationToken.None); throw new Exception("Approbation sans contrôle CRL acceptée"); }
            catch (InvalidDataException) { }
            try { await FreshCrlConsumer.VerifyEnrollmentAsync("PREPRODUCTION_CANDIDATE", cert, (_, _) => throw new HttpRequestException("offline"), CancellationToken.None); throw new Exception("Approbation hors ligne acceptée"); }
            catch (HttpRequestException) { }
            await FreshCrlConsumer.VerifyEnrollmentAsync("LAB_ONLY", cert, null, CancellationToken.None);
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("CRL admission : nouvel appel à chaque fois, indisponibilité et ACL refusées sur doubles.");
    }
}
