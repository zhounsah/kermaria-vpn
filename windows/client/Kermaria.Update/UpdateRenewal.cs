using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Update;

internal sealed record RenewalConfig(string Schema, string Mode, string Organization);
internal sealed record RenewalRequest(Guid RequestId, string Challenge);
internal sealed record RenewalReply(Guid RequestId, string Challenge, DateTimeOffset ExpiresAt);
internal sealed record RenewalState(string Binding, RenewalRequest? Pending, DateTimeOffset PendingSince, DateTimeOffset NextAttempt, int Failures, DateTimeOffset ExpiresAt);

// Le répertoire et chaque fichier sont protégés par les mêmes ACL que les journaux updater.
internal sealed class UpdateRenewal
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 5 };
    private readonly string directory, statePath, binding;
    private readonly Uri endpoint;
    private readonly Action<string> checkDir, checkFile;
    private RenewalState state;

    private UpdateRenewal(string directory, string binding, Uri endpoint, Action<string> checkDir, Action<string> checkFile)
    {
        this.directory = directory; this.binding = binding; this.endpoint = endpoint; this.checkDir = checkDir; this.checkFile = checkFile;
        statePath = Path.Combine(directory, "update-renewal.v1.json");
        state = File.Exists(statePath) ? Read() : new(binding, null, DateTimeOffset.MinValue, DateTimeOffset.MinValue, 0, DateTimeOffset.MinValue);
    }

    internal static UpdateRenewal? Load(string directory, UpdateServiceConfiguration config, string organization, string expectedMode)
        => Load(directory, config, organization, expectedMode, ProtectedDirectory.Check, ProtectedDirectory.CheckFile);

    internal static UpdateRenewal? Load(string directory, UpdateServiceConfiguration config, string organization, string expectedMode, Action<string> checkDir, Action<string> checkFile)
    {
        checkDir(directory); var path = Path.Combine(directory, "renewal-config.v1.json");
        if (!File.Exists(path)) return null;
        checkFile(path);
        var value = ReadJson<RenewalConfig>(path);
        if (value.Schema != "kermaria-update-renewal-v1" || value.Mode is not ("LAB_ONLY" or "PREPRODUCTION_CANDIDATE") ||
            value.Mode != expectedMode || value.Organization != organization) throw new InvalidDataException("Configuration de renouvellement invalide");
        var origin = new Uri(config.Origin);
        var binding = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"KVPN-RENEWAL-1\n{value.Mode}\n{organization}\n{config.ClientId}\n{config.ClientCertificateSha256.ToUpperInvariant()}\n{origin.GetLeftPart(UriPartial.Authority)}\n{config.MetadataPublicKey}")));
        return new(directory, binding, new Uri(origin, "/machine/v1/updates/renew"), checkDir, checkFile);
    }

    internal async Task EnsureAsync(HttpClient http, DateTimeOffset now, CancellationToken token)
    {
        checkDir(directory);
        if (File.Exists(statePath)) state = Read();
        if (state.ExpiresAt > now.AddMinutes(5)) return;
        if (state.NextAttempt > now) throw new InvalidDataException("Renouvellement en attente de reprise");
        if (state.Pending is null || state.PendingSince.AddMinutes(15) <= now) {
            state = state with { Pending = new(Guid.NewGuid(), Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))), PendingSince = now };
            Write();
        }
        try {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = JsonContent.Create(state.Pending, options: Json) };
            request.Headers.Add("Idempotency-Key", state.Pending.RequestId.ToString("D"));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > 2048) throw new HttpRequestException("Renouvellement refusé", null, response.StatusCode);
            await using var stream = await response.Content.ReadAsStreamAsync(token);
            using var output = new MemoryStream(); var buffer = new byte[512]; int count;
            while ((count = await stream.ReadAsync(buffer, token)) != 0) { if (output.Length + count > 2048) throw new InvalidDataException("Réponse trop volumineuse"); output.Write(buffer, 0, count); }
            using var doc = JsonDocument.Parse(output.ToArray()); UpdateMetadata.NoDuplicates(doc.RootElement);
            var result = doc.Deserialize<RenewalReply>(Json) ?? throw new InvalidDataException("Réponse absente");
            if (result.RequestId != state.Pending.RequestId || result.Challenge != state.Pending.Challenge || result.ExpiresAt <= now || result.ExpiresAt > now.AddMinutes(15))
                throw new InvalidDataException("Réponse de renouvellement incohérente");
            state = new(binding, null, DateTimeOffset.MinValue, DateTimeOffset.MinValue, 0, result.ExpiresAt); Write();
        } catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is IOException or HttpRequestException or InvalidDataException or JsonException or OperationCanceledException) {
            int failures = Math.Min(state.Failures + 1, 6);
            state = state with { Failures = failures, NextAttempt = now.AddSeconds(Math.Min(300, 15 * (1 << (failures - 1)))) };
            Write(); throw;
        }
    }

    private RenewalState Read()
    {
        checkDir(directory); checkFile(statePath); var s = ReadJson<RenewalState>(statePath);
        if (s.Binding != binding || s.Failures is < 0 or > 6 || s.Pending is null && s.PendingSince != DateTimeOffset.MinValue ||
            s.Pending is not null && (s.Pending.RequestId == Guid.Empty || !ValidChallenge(s.Pending.Challenge) || s.PendingSince == DateTimeOffset.MinValue))
            throw new InvalidDataException("État de renouvellement invalide");
        return s;
    }
    private static bool ValidChallenge(string value) { try { var bytes = Convert.FromBase64String(value); return bytes.Length == 32 && Convert.ToBase64String(bytes) == value; } catch (Exception e) when (e is FormatException or ArgumentNullException) { return false; } }
    private static T ReadJson<T>(string path) {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 8192) throw new InvalidDataException("Fichier renouvellement invalide");
        using var doc = JsonDocument.Parse(input); UpdateMetadata.NoDuplicates(doc.RootElement);
        return doc.Deserialize<T>(Json) ?? throw new InvalidDataException("Fichier renouvellement vide");
    }
    private void Write() {
        checkDir(directory); if (File.Exists(statePath)) checkFile(statePath);
        string temp = Path.Combine(directory, ".renewal-" + Guid.NewGuid().ToString("N"));
        try {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { JsonSerializer.Serialize(file, state, Json); file.Flush(true); }
            checkFile(temp); checkDir(directory); if (File.Exists(statePath)) checkFile(statePath); File.Move(temp, statePath, true); checkFile(statePath);
        } finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
