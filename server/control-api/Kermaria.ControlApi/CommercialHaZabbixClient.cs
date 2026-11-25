using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal sealed class CommercialHaZabbixClient : IDisposable
{
    internal const string CredentialName = "configuration-ha-zabbix.token";
    private readonly CommercialHaZabbixObservation settings;
    private readonly HttpClient client;

    internal CommercialHaZabbixClient(CommercialHaZabbixObservation settings)
    {
        settings.Validate();
        this.settings = settings;
        byte[] pin = Convert.FromHexString(settings.CertificateSha256);
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false, UseProxy = false, CheckCertificateRevocationList = true,
            SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
        };
        handler.ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
            errors == SslPolicyErrors.None && certificate is not null &&
            CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), pin);
        client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    // Injection is internal and used only by isolated transport fixtures.
    internal CommercialHaZabbixClient(CommercialHaZabbixObservation settings, HttpMessageHandler handler)
    {
        settings.Validate();
        this.settings = settings;
        client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    internal async Task<bool> ReadProblemAsync(string root, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(settings.TimeoutMs);
        string id = Guid.NewGuid().ToString("N");
        using var request = new HttpRequestMessage(HttpMethod.Post, settings.ApiUrl)
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0", id, method = "trigger.get",
                @params = new { triggerids = new[] { settings.TriggerId }, output = new[] { "triggerid", "value", "status", "state" } }
            })
        };
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true, NoCache = true };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", WindowsHaObservations.Credential(root, CredentialName));
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        response.EnsureSuccessStatusCode();
        using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
        byte[] bytes = new byte[8193];
        int length = 0, read;
        while (length < bytes.Length && (read = await stream.ReadAsync(bytes.AsMemory(length), deadline.Token)) != 0)
            length += read;
        if (length == bytes.Length) throw new InvalidDataException("Zabbix observation is too large");
        using var document = JsonDocument.Parse(bytes.AsMemory(0, length));
        var json = document.RootElement;
        ConfigurationStore.Unique(json);
        if (json.ValueKind != JsonValueKind.Object || json.TryGetProperty("error", out _) ||
            !json.TryGetProperty("jsonrpc", out var version) || version.ValueKind != JsonValueKind.String || version.GetString() != "2.0" ||
            !json.TryGetProperty("id", out var responseId) || responseId.ValueKind != JsonValueKind.String || responseId.GetString() != id ||
            !json.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Array || result.GetArrayLength() != 1)
            throw new InvalidDataException("Zabbix trigger is unverified");
        return WindowsHaObservations.ReadTriggerValue(result[0], settings.TriggerId);
    }

    public void Dispose() => client.Dispose();
}
