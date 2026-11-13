using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.ManagedAdapters;

public sealed class ManagedChannelClient(ManagedChannelWorker? worker)
{
    public static Task ProbeAsync(Uri endpoint, X509Certificate2 certificate, byte[] expectedServerSha256,
        MachineScope expectedScope, CancellationToken stop) =>
        new ManagedChannelClient(null).ConnectAsync(endpoint, certificate, expectedServerSha256, stop,
            probeOnly: true, expectedScope: expectedScope);
    public async Task ConnectAsync(Uri endpoint, X509Certificate2 certificate, byte[] expectedServerSha256,
        CancellationToken stop, Action? onEstablished = null, bool probeOnly = false, MachineScope? expectedScope = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(expectedServerSha256);
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != "wss" || endpoint.Host.Length == 0 ||
            endpoint.AbsolutePath != ManagementChannel.Path || endpoint.UserInfo.Length != 0 ||
            endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0)
            throw new InvalidDataException("Point de gestion WSS invalide.");
        if (!certificate.HasPrivateKey || expectedServerSha256.Length != 32)
            throw new InvalidDataException("Identité machine ou empreinte serveur invalide.");

        byte[] pin = expectedServerSha256.ToArray();
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                AllowTlsResume = false,
                CertificateRevocationCheckMode = X509RevocationMode.Online,
                ClientCertificates = new X509CertificateCollection { certificate },
                RemoteCertificateValidationCallback = (_, peer, _, errors) =>
                    errors == SslPolicyErrors.None && peer is not null &&
                    CryptographicOperations.FixedTimeEquals(peer.GetCertHash(HashAlgorithmName.SHA256), pin)
            }
        };
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(ManagementChannel.Subprotocol);
        socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        socket.Options.KeepAliveTimeout = TimeSpan.FromSeconds(10);
        // A stalled TCP/TLS/WebSocket handshake must not prevent the agent's retry loop forever.
        using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(stop))
        {
            handshake.CancelAfter(TimeSpan.FromSeconds(20));
            try
            {
                await socket.ConnectAsync(endpoint, invoker, handshake.Token);
            }
            catch (OperationCanceledException error) when (!stop.IsCancellationRequested && handshake.IsCancellationRequested)
            {
                throw new TimeoutException("Délai de connexion du canal de gestion dépassé.", error);
            }
        }
        if (socket.State != WebSocketState.Open || socket.SubProtocol != ManagementChannel.Subprotocol)
            throw new InvalidOperationException("Canal de gestion indisponible.");
        onEstablished?.Invoke();
        if (probeOnly)
        {
            if (expectedScope is null) throw new InvalidDataException("Périmètre d’enrôlement absent.");
            var request = await ManagementChannel.ReceiveRequestAsync(socket, stop);
            if (request?.Kind != ManagementRequestKind.Configuration || request.Configuration is null)
                throw new UnauthorizedAccessException("Configuration approuvée absente du contrôleur.");
            ManagedValidation.Validate(request.Configuration, expectedScope);
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", stop);
            return;
        }
        await (worker ?? throw new InvalidOperationException("Worker de gestion absent.")).RunAsync(socket, stop);
    }
}
