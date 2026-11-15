using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Agent;

internal static class QuicTransportLabTests
{
    private sealed class Duplex(byte[] input, bool block = false) : Stream
    {
        private int position;
        internal readonly MemoryStream Written = new();
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            if (block) await Task.Delay(Timeout.Infinite, token);
            if (position == input.Length) return 0;
            buffer.Span[0] = input[position++]; return 1;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default)
        { token.ThrowIfCancellationRequested(); Written.Write(buffer.Span); return ValueTask.CompletedTask; }
        public override void Flush() { }
        public override int Read(byte[] b, int o, int n) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int n) => throw new NotSupportedException();
        public override long Seek(long o, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task; } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    internal static async Task RunAsync()
    {
        var wire = new Duplex([1, 1, 99]);
        await QuicAdmissionLab.AdmitAsync(wire, "org-a", "hub_1", CancellationToken.None);
        Check(wire.Written.ToArray().SequenceEqual("KVP2\0\u0002\u0005\u0005org-ahub_1"u8.ToArray()), "KVP2 wire request");
        var one = new byte[1]; await wire.ReadExactlyAsync(one); Check(one[0] == 99, "admission consumed frame byte");
        await Reject<AuthenticationException>(QuicAdmissionLab.AdmitAsync(new Duplex([0]), "org-a", "hub", CancellationToken.None));
        await Reject<AuthenticationException>(QuicAdmissionLab.AdmitAsync(new Duplex([1, 0]), "org-a", "hub", CancellationToken.None));
        await Reject<EndOfStreamException>(QuicAdmissionLab.AdmitAsync(new Duplex([1]), "org-a", "hub", CancellationToken.None));
        using (var cancel = new CancellationTokenSource())
        {
            var pending = QuicAdmissionLab.AdmitAsync(new Duplex([], true), "org-a", "hub", cancel.Token);
            cancel.Cancel(); await Reject<OperationCanceledException>(pending);
        }
        foreach (var id in new[] { "", "é", "a/b", new string('a', 65) })
        {
            try { _ = QuicAdmissionLab.Request(id, "hub"); throw new Exception("invalid identity accepted"); }
            catch (ArgumentException) { }
        }
        static IPEndPoint Ep(string address, int port) => new(IPAddress.Parse(address), port);
        Check(QuicTransportLab.IsLabPair(Ep("127.0.0.1", 0), Ep("127.0.0.1", 443)), "loopback rejected");
        Check(QuicTransportLab.IsLabPair(Ep("198.18.0.1", 0), Ep("198.19.0.2", 443)), "lab range rejected");
        Check(!QuicTransportLab.IsLabPair(Ep("198.18.0.1", 0), Ep("10.0.0.1", 443)), "non-lab remote accepted");
        Check(!QuicTransportLab.IsLabPair(Ep("0.0.0.0", 0), Ep("127.0.0.1", 443)), "wildcard local accepted");
        Check(!QuicTransportLab.IsLabPair(Ep("127.0.0.1", 0), Ep("198.18.0.2", 443)), "mixed loopback/bench pair accepted");
        // Périmètre de déploiement : le LAB reste fermé, la production exclut
        // les plages réservées. Le périmètre vient du manifeste signé.
        const string prod = TransportScopeLab.Production, lab = TransportScopeLab.Lab;
        Check(QuicTransportLab.IsAllowedPair(Ep("192.168.10.5", 0), Ep("203.0.112.9", 4433), prod), "routable pair rejected in production");
        Check(QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("172.16.4.8", 4433), prod), "private routable pair rejected in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("172.16.4.8", 4433), lab), "routable pair accepted in lab scope");
        Check(!QuicTransportLab.IsAllowedPair(Ep("127.0.0.1", 0), Ep("127.0.0.1", 443), prod), "loopback accepted in production");
        Check(QuicTransportLab.IsAllowedPair(Ep("198.18.0.1", 0), Ep("198.19.0.2", 443), prod), "explicit owner-selected isolated range rejected");
        Check(!QuicTransportLab.IsAllowedPair(Ep("169.254.1.2", 0), Ep("10.0.0.1", 4433), prod), "link-local accepted in production");
        // Transports par recouvrement : le perimetre PRODUCTION ne doit pas les exclure.
        Check(QuicTransportLab.IsAllowedPair(Ep("100.101.102.103", 0), Ep("100.64.0.1", 4433), prod), "Tailscale CGNAT rejected in production");
        Check(QuicTransportLab.IsAllowedPair(Ep("192.168.1.20", 0), Ep("100.127.255.254", 4433), prod), "CGNAT upper bound rejected in production");
        Check(QuicTransportLab.IsAllowedPair(Ep("fd7a:115c:a1e0::1", 0), Ep("fd7a:115c:a1e0::2", 4433), prod), "Tailscale IPv6 ULA rejected in production");
        Check(QuicTransportLab.IsAllowedPair(Ep("fc00::1", 0), Ep("fd00::2", 4433), prod), "IPv6 ULA rejected in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("fe80::1", 0), Ep("fd00::2", 4433), prod), "IPv6 link-local accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("100.64.0.1", 0), Ep("100.64.0.2", 4433), lab), "CGNAT accepted in lab scope");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("192.0.2.1", 4433), prod), "TEST-NET-1 accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("198.51.100.1", 4433), prod), "TEST-NET-2 accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("203.0.113.1", 4433), prod), "TEST-NET-3 accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("239.1.2.3", 4433), prod), "multicast accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("0.1.2.3", 0), Ep("10.0.0.1", 4433), prod), "this-network accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("10.0.0.6", 0), prod), "zero remote port accepted in production");
        Check(!QuicTransportLab.IsAllowedPair(Ep("10.0.0.5", 0), Ep("10.0.0.6", 4433), "AUTRE"), "unknown scope accepted");
        Check(!TransportScopeLab.Valid(null) && !TransportScopeLab.Valid("lab_only") &&
            TransportScopeLab.Valid(lab) && TransportScopeLab.Valid(prod), "scope validation");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=lab", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        var binding = new FrameBridgeBinding("instance", "org-a", "hub", "session", 1);
        var options = new QuicTransportOptionsLab(Ep("127.0.0.1", 0), Ep("127.0.0.1", 443), "lab.invalid", cert, cert, binding);
        var tls = QuicTransportLab.CreateOptions(options).ClientAuthenticationOptions;
        Check(tls.TargetHost == "lab.invalid" && tls.EnabledSslProtocols == SslProtocols.Tls13 &&
            tls.ApplicationProtocols!.SequenceEqual([new SslApplicationProtocol("kermaria-lab/2")]), "TLS/ALPN configuration");
        Check(tls.RemoteCertificateValidationCallback is not null && tls.CertificateChainPolicy!.TrustMode == X509ChainTrustMode.CustomRootTrust &&
            tls.CertificateChainPolicy.RevocationMode == X509RevocationMode.Online &&
            tls.CertificateChainPolicy.UrlRetrievalTimeout == TimeSpan.FromSeconds(3) &&
            tls.CertificateChainPolicy.VerificationFlags == X509VerificationFlags.NoFlag &&
            !tls.AllowTlsResume && tls.ClientCertificates!.Count == 1, "certificate policy");
        Check(!tls.RemoteCertificateValidationCallback!(new object(), cert, null, SslPolicyErrors.None) &&
            !tls.RemoteCertificateValidationCallback(new object(), cert, null, SslPolicyErrors.RemoteCertificateNameMismatch),
            "root as leaf or name mismatch accepted");
        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=lab.invalid", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        using var leaf = leafRequest.Create(cert, DateTimeOffset.UtcNow.AddSeconds(-30), DateTimeOffset.UtcNow.AddMinutes(5), [1, 2, 3, 4]);
        using var chain = new X509Chain { ChainPolicy = tls.CertificateChainPolicy! };
        Check(!chain.Build(leaf) && chain.ChainStatus.Any(s => (s.Status & X509ChainStatusFlags.RevocationStatusUnknown) != 0),
            "unknown server revocation was not rejected");
        Console.WriteLine("OK: KVP2 admission (mock stream), strict QUIC options and Windows chain unknown-revocation rejection; no handshake");
    }
}
