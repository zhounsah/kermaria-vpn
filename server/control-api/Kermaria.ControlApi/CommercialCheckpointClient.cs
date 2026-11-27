using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed record IndexedCheckpoint(ulong Revision, [property: JsonPropertyName("publication_sha256")] string PublicationSha256)
{
    internal bool Valid => Revision != 0 && CommercialCheckpointClient.Digest(PublicationSha256);
}

internal sealed record CommercialCheckpointSettings(string OrganizationId, string AuthorityId, string Endpoint,
    string ServerCertificateSha256, string ClientCertificateSha256, string CheckpointPath)
{
    internal Uri Validate()
    {
        if (!Kermaria.Configuration.ProductConfiguration.Id(OrganizationId) ||
            !Kermaria.Configuration.ProductConfiguration.Id(AuthorityId) ||
            !Uri.TryCreate(Endpoint, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            uri.AbsolutePath != "/v1/checkpoint" || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            uri.HostNameType is UriHostNameType.Unknown or UriHostNameType.Basic ||
            !CommercialCheckpointClient.Digest(ServerCertificateSha256) || !CommercialCheckpointClient.Digest(ClientCertificateSha256) ||
            ServerCertificateSha256 == ClientCertificateSha256 ||
            !Path.IsPathFullyQualified(CheckpointPath) || CheckpointPath.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidDataException("Invalid independent checkpoint configuration");
        return uri;
    }
}

/// <summary>Contacts one independently configured checkpoint holder over mutual TLS.</summary>
internal sealed class CommercialCheckpointClient : IDisposable
{
    private const int MaxRequestBytes = 16 * 1024 * 1024 - 1024;
    private const int MaxResponseBytes = 4096;
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 16
    };
    private sealed record Request(string Action, string Nonce, IndexedCheckpoint? Expected, JsonElement? History);
    private sealed record Reply(string Nonce, IndexedCheckpoint Checkpoint, bool? Advanced = null);

    private readonly Uri endpoint;
    private readonly HttpClient client;

    internal CommercialCheckpointClient(CommercialCheckpointSettings settings, X509Certificate2 clientIdentity)
        : this(settings, PinnedHandler(settings, clientIdentity)) { }

    internal CommercialCheckpointClient(CommercialCheckpointSettings settings, HttpMessageHandler handler)
    {
        endpoint = settings.Validate();
        client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    static HttpMessageHandler PinnedHandler(CommercialCheckpointSettings settings, X509Certificate2 identity)
    {
        _ = settings.Validate();
        if (!identity.HasPrivateKey ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(identity.RawData), Convert.FromHexString(settings.ClientCertificateSha256)) ||
            !identity.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(extension =>
                extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2")))
            throw new InvalidDataException("Invalid checkpoint client certificate");

        byte[] serverPin = Convert.FromHexString(settings.ServerCertificateSha256);
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            CheckCertificateRevocationList = true, SslProtocols = SslProtocols.Tls13,
            ClientCertificateOptions = ClientCertificateOption.Manual,
            ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                errors == SslPolicyErrors.None && certificate is not null &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), serverPin)
        };
        handler.ClientCertificates.Add(identity);
        return handler;
    }

    internal static bool Digest(string? value) => value is { Length: 64 } &&
        value.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');

    internal async Task<IndexedCheckpoint> ReadAsync(CancellationToken stop)
    {
        var reply = await SendAsync("read", null, null, stop);
        if (reply.Advanced is not null) throw new InvalidDataException("Unexpected checkpoint advancement result");
        return reply.Checkpoint;
    }

    internal async Task AdvanceAsync(IndexedCheckpoint expected, IndexedCheckpoint candidate, byte[] signedHistory, CancellationToken stop)
    {
        if (!expected.Valid || !candidate.Valid || expected.Revision == ulong.MaxValue ||
            candidate.Revision != expected.Revision + 1 || signedHistory.Length is < 1 or > MaxRequestBytes)
            throw new InvalidDataException("Invalid checkpoint successor");
        using var history = JsonDocument.Parse(signedHistory, new JsonDocumentOptions { MaxDepth = 16 });
        if (history.RootElement.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Signed checkpoint history required");
        var reply = await SendAsync("advance", expected, history.RootElement, stop);
        if (reply.Advanced is null || reply.Checkpoint != candidate)
            throw new InvalidDataException("Independent checkpoint successor was not confirmed");
    }

    private async Task<Reply> SendAsync(string action, IndexedCheckpoint? expected, JsonElement? history, CancellationToken stop)
    {
        string nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new Request(action, nonce, expected, history), Json);
        if (payload.Length > MaxRequestBytes) throw new InvalidDataException("Checkpoint request exceeds limit");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(35));
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new ByteArrayContent(payload)
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true, NoCache = true };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        response.EnsureSuccessStatusCode();
        if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentLength > MaxResponseBytes)
            throw new InvalidDataException("Invalid checkpoint response format");
        using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
        byte[] buffer = new byte[MaxResponseBytes + 1];
        int count = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, deadline.Token);
        if (count > MaxResponseBytes) throw new InvalidDataException("Checkpoint response exceeds limit");
        var reply = JsonSerializer.Deserialize<Reply>(buffer.AsSpan(0, count), Json);
        if (reply is null || reply.Nonce != nonce || reply.Checkpoint is not { Valid: true })
            throw new InvalidDataException("Invalid independent checkpoint observation");
        return reply;
    }

    public void Dispose() => client.Dispose();
}
