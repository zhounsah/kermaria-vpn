using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Update;

internal sealed class NoUpdateAvailableException : Exception;

// A transport building block, not a service or an installer.
public static class UpdateTransport
{
    public static HttpClient Create(X509Certificate2 clientCertificate)
    {
        if (!clientCertificate.HasPrivateKey) throw new ArgumentException("Certificat client sans clé privée");
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            CheckCertificateRevocationList = true,
            ClientCertificateOptions = ClientCertificateOption.Manual
        };
        handler.ClientCertificates.Add(clientCertificate);
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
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
