using System.Diagnostics;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Agent;

// QUIC/TLS natif sur loopback uniquement. Certificat éphémère épinglé en mémoire,
// sans magasin Windows, admission VPN, Wintun, serveur distant ou route modifiée.
internal static class NativeQuicThroughput
{
    internal static async Task Run()
    {
        if (!QuicConnection.IsSupported) throw new PlatformNotSupportedException("QUIC natif indisponible");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName("localhost"); request.CertificateExtensions.Add(names.Build());
        using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        // Conteneur de clé utilisateur temporaire réservé au banc Schannel Windows.
        // Aucun certificat n'est ajouté à un magasin et la clé est libérée avec l'objet.
        byte[] fixturePfx = issued.Export(X509ContentType.Pfx);
        using var certificate = X509CertificateLoader.LoadPkcs12(fixturePfx, null, X509KeyStorageFlags.UserKeySet);
        CryptographicOperations.ZeroMemory(fixturePfx);
        byte[] pin = SHA256.HashData(certificate.RawData);
        var alpn = new SslApplicationProtocol("kvp-perf-loopback-fixture");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        await using var listener = await QuicListener.ListenAsync(new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ApplicationProtocols = [alpn],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(new QuicServerConnectionOptions
            {
                DefaultStreamErrorCode = 1, DefaultCloseErrorCode = 1, MaxInboundBidirectionalStreams = 1,
                ServerAuthenticationOptions = new SslServerAuthenticationOptions { ServerCertificate = certificate, ApplicationProtocols = [alpn] }
            })
        }, deadline.Token);

        foreach (int batchSize in new[] { 1, 32 })
        {
            const int frames = 8192, payloadSize = 1400;
            byte[] payload = new byte[payloadSize]; Random.Shared.NextBytes(payload);
            var batch = Enumerable.Repeat<ReadOnlyMemory<byte>>(payload, batchSize).ToArray();
            var server = Receive();
            await using var connection = await QuicConnection.ConnectAsync(new QuicClientConnectionOptions
            {
                RemoteEndPoint = listener.LocalEndPoint, DefaultCloseErrorCode = 1, DefaultStreamErrorCode = 1,
                ClientAuthenticationOptions = new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost", ApplicationProtocols = [alpn],
                    RemoteCertificateValidationCallback = (_, leaf, _, _) => leaf is not null &&
                        CryptographicOperations.FixedTimeEquals(pin, SHA256.HashData(leaf.GetRawCertData()))
                }
            }, deadline.Token);
            await using var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, deadline.Token);
            using var codec = new QuicFrameCodecLab(stream, ownsStream: false);
            using var process = Process.GetCurrentProcess();
            var cpu = process.TotalProcessorTime;
            var timer = Stopwatch.StartNew();
            for (int sent = 0; sent < frames; sent += batchSize)
            {
                if (batchSize == 1) await codec.WriteAsync(payload, deadline.Token);
                else await codec.WriteBatchAsync(batch, deadline.Token);
            }
            byte[] acknowledgement = new byte[1];
            await stream.ReadExactlyAsync(acknowledgement, deadline.Token);
            if (acknowledgement[0] != 1) throw new InvalidDataException("Acquittement de mesure invalide");
            await stream.WriteAsync(acknowledgement, deadline.Token);
            await server;
            timer.Stop(); process.Refresh();
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                mode = "NATIVE_QUIC_LOOPBACK_FRAMING_ONLY_NOT_VPN_THROUGHPUT", batchSize, frames, payloadSize,
                seconds = timer.Elapsed.TotalSeconds, mbit = (double)frames * payloadSize * 8 / timer.Elapsed.TotalSeconds / 1_000_000,
                cpuMs = (process.TotalProcessorTime - cpu).TotalMilliseconds
            }));

            async Task Receive()
            {
                await using var peer = await listener.AcceptConnectionAsync(deadline.Token);
                await using var inbound = await peer.AcceptInboundStreamAsync(deadline.Token);
                using var read = new QuicFrameCodecLab(inbound, ownsStream: false);
                for (int i = 0; i < frames; i++)
                {
                    var received = await read.ReadAsync(deadline.Token);
                    if (!received.AsSpan().SequenceEqual(payload)) throw new InvalidDataException("Charge utile altérée");
                }
                // Confirmer la réception avant la fermeture du pair.
                await inbound.WriteAsync(new byte[] { 1 }, deadline.Token);
                byte[] done = new byte[1]; await inbound.ReadExactlyAsync(done, deadline.Token);
            }
        }
    }
}
