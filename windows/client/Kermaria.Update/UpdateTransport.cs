using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography;
using System.Net.Http;
using System.Text.Json;
using System.Net.Security;

namespace Kermaria.Update;

internal sealed class NoUpdateAvailableException : Exception;

// A transport building block, not a service or an installer.
public static class UpdateTransport
{
    public static HttpClient Create(X509Certificate2 clientCertificate)
    {
        string thumb = clientCertificate.GetCertHashString(HashAlgorithmName.SHA256);
        var context = UpdateServiceConfiguration.CurrentCandidate;
        if (context is { } current && string.Equals(current.CertificateSha256, thumb, StringComparison.OrdinalIgnoreCase)) {
            var config = UpdateServiceConfiguration.Load(current.Directory);
            if (config.DeploymentScope != "PREPRODUCTION_CANDIDATE" || !string.Equals(config.ClientCertificateSha256, thumb, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Confiance candidate modifiée");
            return Create(clientCertificate, current.Directory, config);
        }
        string activeDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "ActiveUpdate");
        if (File.Exists(Path.Combine(activeDirectory, "update-config.json"))) {
            var active = UpdateServiceConfiguration.Load(activeDirectory);
            if (active.DeploymentScope == "PREPRODUCTION_CANDIDATE" && string.Equals(active.ClientCertificateSha256, thumb, StringComparison.OrdinalIgnoreCase))
                return Create(clientCertificate, activeDirectory, active);
        }
        return CreateCore(clientCertificate, null);
    }

    internal static HttpClient Create(X509Certificate2 clientCertificate, string directory, UpdateServiceConfiguration config)
    {
        if (!string.Equals(clientCertificate.GetCertHashString(HashAlgorithmName.SHA256), config.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Certificat différent de la configuration");
        return CreateCore(clientCertificate, CandidateTrust.Load(directory, config));
    }

    private static HttpClient CreateCore(X509Certificate2 clientCertificate, CandidateTrust? trust)
    {
        if (!clientCertificate.HasPrivateKey) throw new ArgumentException("Certificat client sans clé privée");
        if (trust is null) {
            var handler = new HttpClientHandler { AllowAutoRedirect = false, CheckCertificateRevocationList = true, ClientCertificateOptions = ClientCertificateOption.Manual };
            handler.ClientCertificates.Add(clientCertificate);
            return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        }
        return new HttpClient(new FreshClientHandler(clientCertificate, trust) { InnerHandler = CreateCandidateHandler(clientCertificate, trust) }) { Timeout = TimeSpan.FromSeconds(45) };
    }

    internal static SocketsHttpHandler CreateCandidateHandler(X509Certificate2 clientCertificate, CandidateTrust trust) => new() {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            SslOptions = new SslClientAuthenticationOptions {
                AllowTlsResume = false,
                CertificateRevocationCheckMode = X509RevocationMode.Online,
                ClientCertificates = new X509CertificateCollection { clientCertificate },
                RemoteCertificateValidationCallback = (_, certificate, _, errors) => {
                    if (certificate is null) return false;
                    if (certificate is X509Certificate2 converted) return trust.VerifyServer(converted, errors);
                    using var copy = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                    return trust.VerifyServer(copy, errors);
                }
            }
    };

    internal sealed class FreshClientHandler : DelegatingHandler
    {
        private readonly X509Certificate2 certificate;
        private readonly CandidateTrust trust;
        private readonly Action<X509Certificate2> validateClient;
        internal FreshClientHandler(X509Certificate2 certificate, CandidateTrust trust, Action<X509Certificate2>? validateClient = null)
        { this.certificate = certificate; this.trust = trust; this.validateClient = validateClient ?? UpdateWorker.ValidateClientCertificate; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            try {
                validateClient(certificate);
                await trust.VerifyAsync(certificate, cancellationToken).ConfigureAwait(false);
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException or HttpRequestException or OperationCanceledException or System.Security.SecurityException or ArgumentException or FormatException or JsonException)
            { throw new HttpRequestException("Contrôle CRL fraîche du client indisponible ou refusé", e); }
            // Each request establishes a new TLS connection, so the native name/chain callback
            // and fresh remote-leaf validation are not skipped by connection reuse.
            request.Version = HttpVersion.Version11;
            request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            request.Headers.ConnectionClose = true;
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
    }

    public static async Task<byte[]> GetEnvelopeAsync(HttpClient client, Uri endpoint, CancellationToken cancellationToken)
        => await GetLimitedAsync(client, endpoint, UpdateMetadata.MaxEnvelopeBytes, cancellationToken, noContentIsIdle: true);

    internal static async Task<byte[]> GetLimitedAsync(HttpClient client, Uri endpoint, int maxBytes, CancellationToken cancellationToken,
        bool noContentIsIdle = false)
    {
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps ||
            !string.IsNullOrEmpty(endpoint.UserInfo) || !string.IsNullOrEmpty(endpoint.Fragment))
            throw new InvalidDataException("Point de consultation invalide");
        using var response = await client.GetAsync(endpoint, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (noContentIsIdle && response.StatusCode == HttpStatusCode.NoContent) throw new NoUpdateAvailableException();
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength > maxBytes)
            throw new InvalidDataException("Réponse de consultation refusée");
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var output = new MemoryStream();
        var buffer = new byte[4096];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken)) != 0)
        {
            if (output.Length + read > maxBytes) throw new InvalidDataException("Réponse trop volumineuse");
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }
}
