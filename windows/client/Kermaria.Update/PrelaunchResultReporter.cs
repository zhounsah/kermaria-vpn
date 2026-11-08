using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Kermaria.Update;

// Called only after the native recovery has verified the archived failed attempt.
internal static class PrelaunchResultReporter
{
    internal static async Task<string> ReportAsync(string directory, Deployment order, Uri origin,
        HttpClient http, Action<string> checkFile, CancellationToken token)
    {
        string resultPath = Path.Combine(directory, "prelaunch-result.v1.json");
        string ackPath = Path.Combine(directory, "prelaunch-result-acked.v1");
        if (!File.Exists(resultPath))
        {
            var result = new MachineResult(order.DeploymentId, order.Sequence, Guid.NewGuid().ToString("D"), "failed", order.Version);
            using var output = new FileStream(resultPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            JsonSerializer.Serialize(output, result, new JsonSerializerOptions(JsonSerializerDefaults.Web)); output.Flush(true);
        }
        checkFile(resultPath);
        byte[] body;
        using (var input = new FileStream(resultPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (input.Length is <= 0 or > 4096) throw new InvalidDataException("Résultat préinstallation invalide");
            body = new byte[(int)input.Length]; input.ReadExactly(body);
        }
        using var document = JsonDocument.Parse(body); UpdateMetadata.NoDuplicates(document.RootElement);
        var item = document.Deserialize<MachineResult>(new JsonSerializerOptions(JsonSerializerDefaults.Web)
        { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true })
            ?? throw new InvalidDataException("Résultat préinstallation absent");
        if (item.DeploymentId != order.DeploymentId || item.Sequence != order.Sequence || item.Version != order.Version ||
            item.State != "failed" || !Guid.TryParseExact(item.EventId,"D",out var id) || id == Guid.Empty)
            throw new InvalidDataException("Résultat préinstallation non lié à l'ordre");
        string digest = Convert.ToHexString(SHA256.HashData(body));
        if (File.Exists(ackPath))
        {
            checkFile(ackPath);
            using var input = new FileStream(ackPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (input.Length != 64) throw new InvalidDataException("Accusé préinstallation invalide");
            using var reader = new StreamReader(input, new UTF8Encoding(false,true));
            if (reader.ReadToEnd() != digest) throw new InvalidDataException("Accusé préinstallation incohérent");
            return "prelaunch_failure_acknowledged";
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/machine/v1/updates/results"));
        request.Headers.Add("Idempotency-Key", item.EventId);
        request.Content = new ByteArrayContent(body); request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK) throw new InvalidDataException("Résultat préinstallation non acquitté");
        using (var output = new FileStream(ackPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { output.Write(Encoding.UTF8.GetBytes(digest)); output.Flush(true); }
        checkFile(ackPath);
        return "prelaunch_failure_acknowledged";
    }
}
