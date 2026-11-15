using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

internal static class Program
{
    const string ServerPin = "2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66";
    const string ClientPin = "9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED";
    const string CaPin = "FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319";
    const string ServerName = "KVP-MCTRL-LAB.lab.home.bzh";
    static readonly SslApplicationProtocol Alpn = new("kermaria/3");
    static byte[] Request()
    {
        byte[] nonce = new byte[16]; do { RandomNumberGenerator.Fill(nonce); } while (nonce.All(b => b == 0));
        return [.. "KVP3\0\x03\x07\x09"u8, .. nonce, .. "org-lab"u8, .. "speed8-l3"u8];
    }
    static (string Mode, string Pin, string? ClientPin) Parse(string[] args)
    {
        if (args.Length == 1 && args[0] is "positive" or "bad-alpn" or "tls12" or "no-client" or "management" or "management-no-client") return (args[0], ServerPin, args[0] is "no-client" or "management-no-client" ? null : ClientPin);
        if (args.Length == 2 && args[1].Length == 64 && args[1].All(Uri.IsHexDigit))
        {
            string pin = args[1].ToUpperInvariant();
            if (args[0] is "old-pin" or "management-wrong-server-pin" && pin != ServerPin) return (args[0], pin, ClientPin);
            if (args[0] == "management-old-client" && pin != ClientPin) return (args[0], ServerPin, pin);
        }
        throw new ArgumentException("Modes 443: positive | old-pin SHA256 | bad-alpn | tls12 | no-client; modes 5089: management | management-no-client | management-old-client SHA256 | management-wrong-server-pin SHA256");
    }
    static X509Certificate2 ClientCertificate(string pin)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine); store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Cast<X509Certificate2>().Where(c => c.GetCertHashString(HashAlgorithmName.SHA256) == pin).ToArray();
        if (found.Length != 1 || !found[0].HasPrivateKey) throw new AuthenticationException("Identité client demandée absente ou ambiguë");
        var certificate = found[0];
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online; chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5); chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        if (!chain.Build(certificate) || chain.ChainElements.Count != 2 || chain.ChainElements[^1].Certificate.GetCertHashString(HashAlgorithmName.SHA256) != CaPin)
            throw new AuthenticationException("Chaîne client ou révocation en ligne refusée");
        return certificate;
    }
    static byte[] ManagementRequest() => Encoding.ASCII.GetBytes($"GET /machine/v1/managed-adapters/channel HTTP/1.1\r\nHost: {ServerName}:5089\r\nConnection: close\r\n\r\n");
    static async Task<int> ReadHttpStatus(Stream stream, CancellationToken stop)
    {
        byte[] header = new byte[8192]; int n = 0;
        while (n < header.Length)
        {
            if (await stream.ReadAsync(header.AsMemory(n, 1), stop) == 0) throw new EndOfStreamException("Réponse HTTP incomplète");
            n++;
            if (n >= 4 && header.AsSpan(n - 4, 4).SequenceEqual("\r\n\r\n"u8)) break;
        }
        if (n < 4 || !header.AsSpan(n - 4, 4).SequenceEqual("\r\n\r\n"u8)) throw new InvalidDataException("En-têtes HTTP trop volumineux");
        int end = header.AsSpan(0, n).IndexOf("\r\n"u8);
        if (end < 12 || !header.AsSpan(0, 9).SequenceEqual("HTTP/1.1 "u8) || header[9] is < 48 or > 57 || header[10] is < 48 or > 57 || header[11] is < 48 or > 57 || (end > 12 && header[12] != 32)) throw new InvalidDataException("Statut HTTP invalide");
        return (header[9] - 48) * 100 + (header[10] - 48) * 10 + header[11] - 48;
    }
    static void Emit(object value) => Console.WriteLine(JsonSerializer.Serialize(value));
    static async Task<int> Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--contract-test")
        {
            var a = Request(); var b = Request();
            if (a.Length != 40 || !a.AsSpan(0, 8).SequenceEqual("KVP3\0\x03\x07\x09"u8) || a.AsSpan(8, 16).SequenceEqual(b.AsSpan(8, 16)) || !a.AsSpan(24).SequenceEqual("org-labspeed8-l3"u8)) throw new Exception("contrat KVP3 invalide");
            if (Parse(["positive"]).Pin != ServerPin || Parse(["old-pin", new string('A', 64)]).Mode != "old-pin") throw new Exception("contrat options");
            if (Parse(["management-old-client", new string('A', 64)]).ClientPin != new string('A', 64) || Parse(["management-no-client"]).ClientPin is not null || Encoding.ASCII.GetString(ManagementRequest()).Contains("Upgrade", StringComparison.OrdinalIgnoreCase)) throw new Exception("contrat 5089");
            using var http = new MemoryStream("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
            if (await ReadHttpStatus(http, CancellationToken.None) != 403) throw new Exception("statut HTTP");
            foreach (var invalid in new[] { new[] { "old-pin", ServerPin }, new[] { "other" }, new[] { "old-pin", "x" } }) { try { Parse(invalid); throw new Exception("option invalide acceptée"); } catch (ArgumentException) { } }
            Emit(new { test = "contracts", result = "pass", scope = "local_no_tls_no_vpn" }); return 0;
        }
        string stage = "setup"; bool callback = false, chainOk = false, pinOk = false, caOk = false; string? presented = null; bool tlsDone = false;
        try
        {
            var (mode, pin, selectedClientPin) = Parse(args);
            bool management = mode.StartsWith("management", StringComparison.Ordinal);
            if (!OperatingSystem.IsWindows() || WindowsIdentity.GetCurrent().User?.Value != "S-1-5-18") throw new UnauthorizedAccessException("LocalSystem Windows requis");
            using X509Certificate2? client = selectedClientPin is null ? null : ClientCertificate(selectedClientPin);
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Parse("198.18.10.2"), 0));
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            stage = "tcp"; await socket.ConnectAsync(new IPEndPoint(IPAddress.Parse("198.18.10.1"), management ? 5089 : 443), deadline.Token);
            using var tls = new SslStream(new NetworkStream(socket, ownsSocket: false), false, (_, certificate, chain, errors) => {
                callback = true; chainOk = errors == SslPolicyErrors.None; presented = certificate is null ? null : Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));
                pinOk = presented == pin; caOk = chain is not null && chain.ChainElements.Count == 2 && chain.ChainElements[^1].Certificate.GetCertHashString(HashAlgorithmName.SHA256) == CaPin;
                return chainOk && pinOk && caOk;
            });
            var policy = new X509ChainPolicy { RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot, UrlRetrievalTimeout = TimeSpan.FromSeconds(5), VerificationFlags = X509VerificationFlags.NoFlag };
            policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            var options = new SslClientAuthenticationOptions { TargetHost = ServerName, EnabledSslProtocols = mode == "tls12" ? SslProtocols.Tls12 : SslProtocols.Tls13,
                ApplicationProtocols = [management ? SslApplicationProtocol.Http11 : mode == "bad-alpn" ? new SslApplicationProtocol("kermaria/bad") : Alpn], CertificateChainPolicy = policy,
                AllowTlsResume = false, ClientCertificates = client is null ? new X509CertificateCollection() : new X509CertificateCollection { client } };
            stage = "tls"; await tls.AuthenticateAsClientAsync(options, deadline.Token); tlsDone = true;
            string negotiated = Encoding.ASCII.GetString(tls.NegotiatedApplicationProtocol.Protocol.Span);
            Emit(new { mode, stage = "tls_observed", protocol = tls.SslProtocol.ToString(), alpn = negotiated, callback, chainOk, pinOk, caOk, presented, localCertificate = tls.LocalCertificate is null ? null : Convert.ToHexString(SHA256.HashData(tls.LocalCertificate.GetRawCertData())) });
            if (management)
            {
                if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != SslApplicationProtocol.Http11 ||
                    (selectedClientPin is not null && (tls.LocalCertificate is null || Convert.ToHexString(SHA256.HashData(tls.LocalCertificate.GetRawCertData())) != selectedClientPin)))
                    throw new AuthenticationException("TLS ou identité cliente inattendue");
                stage = "management_http"; await tls.WriteAsync(ManagementRequest(), deadline.Token); await tls.FlushAsync(deadline.Token);
                int code = await ReadHttpStatus(tls, deadline.Token);
                int? expected = mode == "management" ? 400 : mode == "management-old-client" ? 403 : null;
                Emit(new { mode, stage, httpStatus = code, expected, matches = expected is not null && code == expected, websocketUpgrade = false, vpn = false });
                return code == expected ? 0 : 1;
            }
            if (mode == "no-client")
            {
                stage = "no_client_read";
                byte[] notice = new byte[1]; int n = await tls.ReadAsync(notice, deadline.Token);
                Emit(new { mode, stage, bytes = n, result = n == 0 ? "peer_closed" : "unexpected_data", proof = "correlate_server_crypto_refusal", vpn = false });
                return 1;
            }
            if (mode != "positive" || tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != Alpn || tls.LocalCertificate is null || !SHA256.HashData(tls.LocalCertificate.GetRawCertData()).AsSpan().SequenceEqual(Convert.FromHexString(ClientPin)))
                throw new AuthenticationException("Négociation inattendue : échec ou observation négative à corréler au serveur");
            stage = "admission"; await tls.WriteAsync(Request(), deadline.Token); await tls.FlushAsync(deadline.Token);
            byte[] response = new byte[1]; int read = await tls.ReadAsync(response, deadline.Token);
            if (read != 0) throw new InvalidDataException("Réponse KVP3 inattendue avec grants vides");
            Emit(new { mode, stage = "admission_eof", result = "refused_or_closed", proof = "correlate_server_unauthorized", vpn = false });
            return 0;
        }
        catch (Exception e)
        {
            Emit(new { stage, result = "failed_or_refused", type = e.GetType().Name, message = e.Message, callback, chainOk, pinOk, caOk, presented, tlsDone, vpn = false });
            return 1;
        }
    }
}
