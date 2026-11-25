using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

// Queries an existing exclusion hold; this client does not issue fencing commands.
internal sealed class CommercialHaExternalExclusionClient : IDisposable
{
    private const int MaxMessageBytes = 65536;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 8
    };
    private readonly CommercialHaExternalExclusionSettings settings;
    private readonly HttpClient client;

    internal CommercialHaExternalExclusionClient(CommercialHaExternalExclusionSettings settings, X509Certificate2 clientIdentity)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(clientIdentity);
        settings.Validate();
        if (!clientIdentity.HasPrivateKey || !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(clientIdentity.RawData), CommercialHaExternalExclusionSettings.ParsePin(settings.ClientCertificateSha256)))
            throw new InvalidDataException("Invalid external exclusion client identity");
        byte[] serverPin = CommercialHaExternalExclusionSettings.ParsePin(settings.ServerCertificateSha256);
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            CheckCertificateRevocationList = true,
            SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ClientCertificateOptions = ClientCertificateOption.Manual,
            ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                errors == SslPolicyErrors.None && certificate is not null &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), serverPin)
        };
        handler.ClientCertificates.Add(clientIdentity);
        this.settings = settings;
        client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    // Used by isolated message-level fixtures. Runtime construction always uses the pinned handler above.
    internal CommercialHaExternalExclusionClient(CommercialHaExternalExclusionSettings settings, HttpMessageHandler handler)
    {
        settings.Validate();
        this.settings = settings;
        client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    internal async Task<HaExternalExclusionEnvelope?> QueryAsync(HaExternalExclusionChallenge challenge, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(challenge);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(settings.TimeoutMs);
        if (new[] { challenge.ClusterId, challenge.Candidate, challenge.PreviousHolder, challenge.ExcludedNode, challenge.Nonce, challenge.ResourceSha256 }
            .Any(value => value is null || value.Length > 64))
            throw new InvalidDataException("External exclusion request is too large or incomplete");
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(challenge, Json);
        if (body.Length > MaxMessageBytes) throw new InvalidDataException("External exclusion request is too large");
        using var request = new HttpRequestMessage(HttpMethod.Post, settings.ApiUrl);
        request.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoStore = true, NoCache = true };
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Conflict) return null;
        response.EnsureSuccessStatusCode();
        string? mediaType = response.Content.Headers.ContentType?.MediaType;
        if (mediaType is null || !(mediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase) ||
            (mediaType.StartsWith("application/", StringComparison.OrdinalIgnoreCase) && mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase))))
            throw new InvalidDataException("Invalid external exclusion content type");
        if (response.Content.Headers.ContentLength > MaxMessageBytes)
            throw new InvalidDataException("External exclusion response is too large");
        using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
        byte[] buffer = new byte[MaxMessageBytes + 1];
        int length = 0;
        while (length < buffer.Length)
        {
            int count = await stream.ReadAsync(buffer.AsMemory(length), deadline.Token);
            if (count == 0) break;
            length += count;
        }
        if (length > MaxMessageBytes) throw new InvalidDataException("External exclusion response is too large");
        try
        {
            using var document = JsonDocument.Parse(buffer.AsMemory(0, length), new JsonDocumentOptions { MaxDepth = 8 });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Invalid external exclusion response");
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
                if (!names.Add(property.Name)) throw new InvalidDataException("Duplicate external exclusion response property");
            var envelope = root.Deserialize<HaExternalExclusionEnvelope>(Json);
            if (envelope is null || string.IsNullOrEmpty(envelope.Payload) || string.IsNullOrEmpty(envelope.Signature))
                throw new InvalidDataException("Invalid external exclusion response");
            return envelope;
        }
        catch (JsonException e)
        {
            throw new InvalidDataException("Invalid external exclusion response", e);
        }
    }

    public void Dispose() => client.Dispose();
}
