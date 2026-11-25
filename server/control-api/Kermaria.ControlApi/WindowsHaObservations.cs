using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal static class WindowsHaObservations
{
    internal const string PeerToken = "windows-ha-peer.token";
    internal const string ZabbixToken = "windows-ha-zabbix.token";
    internal sealed record Release(Guid PairId, string Address, int PrefixLength, string Nonce, Guid Operation, string VpnGeneration);

    internal static string Credential(string root, string name)
    {
        string path = Path.Combine(root, name);
        StorageSecurity.Verify(path, true);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 32 or > 256) throw new InvalidDataException("Invalid HA credential length");
        using var reader = new StreamReader(stream);
        string credential = reader.ReadToEnd();
        if (!ValidCredential(credential))
            throw new InvalidDataException("Invalid HA credential format");
        return credential;
    }

    internal static bool ValidCredential(string? credential) =>
        credential is { Length: >= 32 and <= 256 } && credential.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static async Task<bool> ZabbixProblem(string root, WindowsHaPeer peer, CancellationToken stop)
    {
        using var client = Client();
        using var request = new HttpRequestMessage(HttpMethod.Post, peer.ZabbixUrl)
        {
            Content = JsonContent.Create(new
            {
                jsonrpc = "2.0", id = 1, method = "trigger.get",
                @params = new { triggerids = new[] { peer.TriggerId }, output = new[] { "triggerid", "value", "status", "state" } }
            })
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Credential(root, ZabbixToken));
        using var document = await Read(client, request, stop);
        return ReadTrigger(document.RootElement, peer.TriggerId);
    }

    internal static bool ReadTrigger(JsonElement json, string triggerId)
    {
        ConfigurationStore.Unique(json);
        if (json.TryGetProperty("error", out _) || json.GetProperty("jsonrpc").GetString() != "2.0" ||
            json.GetProperty("id").GetInt32() != 1 || json.GetProperty("result").GetArrayLength() != 1)
            throw new InvalidDataException("Zabbix trigger is unverified");
        return ReadTriggerValue(json.GetProperty("result")[0], triggerId);
    }

    internal static bool ReadTriggerValue(JsonElement trigger, string triggerId)
    {
        if (trigger.GetProperty("triggerid").GetString() != triggerId ||
            trigger.GetProperty("status").GetString() != "0" || trigger.GetProperty("state").GetString() != "0")
            throw new InvalidDataException("Zabbix trigger is disabled or uncertain");
        return trigger.GetProperty("value").GetString() switch
        {
            "1" => true,
            "0" => false,
            _ => throw new InvalidDataException("Zabbix trigger state is unknown")
        };
    }

    internal static async Task<Guid> PeerRelease(string root, WindowsHaSettings settings, string vpnGeneration, CancellationToken stop)
    {
        var peer = settings.Peer ?? throw new InvalidDataException("HA peer required");
        using var client = Client(peer.CertificateSha256);
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var request = new HttpRequestMessage(HttpMethod.Post, peer.ProofUrl);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Credential(root, PeerToken));
        request.Headers.Add("X-Kermaria-Ha-Nonce", nonce);
        request.Headers.Add("X-Kermaria-Ha-Pair", settings.PairId.ToString("D"));
        request.Headers.Add("X-Kermaria-Ha-Generation", vpnGeneration);
        using var result = await Read(client, request, stop);
        ConfigurationStore.Unique(result.RootElement);
        var proof = result.RootElement.Deserialize<Release>(WindowsHaStorage.Json);
        if (!MatchesRelease(proof, settings, nonce, vpnGeneration))
            throw new InvalidDataException("Primary release is unverified");
        return proof!.Operation;
    }

    internal static bool MatchesRelease(Release? proof, WindowsHaSettings settings, string nonce, string vpnGeneration) =>
        proof is not null && proof.PairId == settings.PairId && proof.Address == settings.ServiceAddress &&
        proof.PrefixLength == settings.PrefixLength && proof.Nonce == nonce && proof.Operation != Guid.Empty &&
        proof.VpnGeneration == vpnGeneration;

    private static HttpClient Client(string? certificatePin = null)
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false };
        if (certificatePin is not null)
            handler.ServerCertificateCustomValidationCallback = (_, certificate, _, errors) =>
                errors == SslPolicyErrors.None && certificate is not null &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), Convert.FromHexString(certificatePin));
        return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private static async Task<JsonDocument> Read(HttpClient client, HttpRequestMessage request, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(25));
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        response.EnsureSuccessStatusCode();
        using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
        byte[] buffer = new byte[8193];
        int length = 0, read;
        while (length < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(length), deadline.Token)) != 0)
            length += read;
        if (length == buffer.Length) throw new InvalidDataException("HA observation is too large");
        return JsonDocument.Parse(buffer.AsMemory(0, length));
    }
}
