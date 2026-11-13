using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Crl;

internal static class FreshCrlMirrorTests
{
    internal static async Task RunAsync()
    {
        string directory = Path.Combine(Path.GetTempPath(), "kvp-crl-mirror-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string http = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/crl";
        const string ldap = "ldap:///CN=Fixture%20CA,CN=CDP?certificateRevocationList?base?objectClass=cRLDistributionPoint";
        using var key = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Fixture CRL CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        string pin = ca.GetCertHashString(HashAlgorithmName.SHA256);
        using var leafKey = RSA.Create(2048);
        X509Certificate2 Leaf(params string[] names)
        {
            var request = new CertificateRequest("CN=Fixture leaf", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(); writer.PushSequence();
            var dp = new Asn1Tag(TagClass.ContextSpecific, 0, true);
            writer.PushSequence(dp); writer.PushSequence(dp);
            foreach (string name in names) writer.WriteCharacterString(UniversalTagNumber.IA5String, name, new Asn1Tag(TagClass.ContextSpecific, 6));
            writer.PopSequence(dp); writer.PopSequence(dp); writer.PopSequence(); writer.PopSequence();
            request.CertificateExtensions.Add(new X509Extension("2.5.29.31", writer.Encode(), false));
            return request.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
        }
        using var leaf = Leaf(ldap, "http://other.invalid/crl");
        using var duplicate = Leaf(ldap, ldap);
        using var legacy = Leaf(http);
        var now = DateTimeOffset.UtcNow;
        var builder = new CertificateRevocationListBuilder();
        byte[] clean = builder.Build(ca, new BigInteger(2), now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        byte[] older = builder.Build(ca, BigInteger.One, now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        byte[] expired = builder.Build(ca, new BigInteger(3), now.AddMinutes(-1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddHours(-1));
        var revokedBuilder = new CertificateRevocationListBuilder(); revokedBuilder.AddEntry(leaf, now.AddMinutes(-1));
        byte[] revoked = revokedBuilder.Build(ca, new BigInteger(3), now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        byte[] altered = (byte[])clean.Clone(); altered[^1] ^= 1;
        int requests = 0; byte[] response = clean;
        using var stop = new CancellationTokenSource();
        var server = Task.Run(async () => {
            try { while (!stop.IsCancellationRequested) {
                using var socket = await listener.AcceptTcpClientAsync(stop.Token);
                using var stream = socket.GetStream(); byte[] input = new byte[1]; int matched = 0;
                while (matched < 4) { await stream.ReadExactlyAsync(input, stop.Token); matched = input[0] == "\r\n\r\n"[matched] ? matched + 1 : input[0] == '\r' ? 1 : 0; }
                Interlocked.Increment(ref requests); byte[] body = response;
                byte[] header = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(header, stop.Token); await stream.WriteAsync(body, stop.Token);
            }} catch (OperationCanceledException) { }
        });
        string state = Path.Combine(directory, "state.json");
        async Task Verify(X509Certificate2 cert, string? source = null, string? issuerPin = null) =>
            await FreshCrlVerifier.VerifyLeafAsync(cert, ca.RawData, issuerPin ?? pin, http, state, TimeSpan.FromSeconds(5), default, source);
        async Task Reject(Func<Task> action, string label) { try { await action(); } catch (CryptographicException) { return; } throw new Exception("Acceptation incorrecte : " + label); }
        try {
            await Reject(() => Verify(leaf), "miroir sans source");
            await Reject(() => Verify(leaf, ldap + "x"), "source différente");
            await Reject(() => Verify(duplicate, ldap), "source dupliquée");
            if (requests != 0) throw new Exception("Téléchargement avant validation CDP");
            await Verify(legacy); // appel historique avec CDP HTTP exacte
            await Verify(leaf, ldap); // liste fullName et source LDAP, téléchargement HTTP
            await Reject(() => Verify(leaf, ldap, new string('0', 64)), "pin");
            response = altered; await Reject(() => Verify(leaf, ldap), "signature");
            response = expired; await Reject(() => Verify(leaf, ldap), "fraîcheur");
            response = older; await Reject(() => Verify(leaf, ldap), "rejeu de numéro CRL");
            response = revoked; await Reject(() => Verify(leaf, ldap), "certificat révoqué");
            Console.WriteLine("CRL miroir : correspondance, contrôles et refus locaux validés.");
        } finally { stop.Cancel(); await server; listener.Stop(); Directory.Delete(directory, true); }
    }
}

