using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.ManagedAdapters;

public sealed class ManagedChannelClient(ManagedChannelWorker worker)
{
    public async Task ConnectAsync(Uri endpoint, X509Certificate2 certificate, byte[] expectedServerSha256,
        CancellationToken stop)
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
        await socket.ConnectAsync(endpoint, invoker, stop);
        await worker.RunAsync(socket, stop);
    }
}
