using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record UpdateMachineResult(string DeploymentId, long Sequence, string EventId, string State, string Version);

public static class UpdateMachineResultContract
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 4
    };
    public static UpdateMachineResult Parse(ReadOnlySpan<byte> bytes, string idempotencyKey)
    {
        if (bytes.Length is 0 or > 4096) throw new InvalidDataException("Résultat machine invalide.");
        try {
            using var document = JsonDocument.Parse(bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 4 });
            UpdateStore.NoDuplicates(document.RootElement);
            var value = document.Deserialize<UpdateMachineResult>(Json) ?? throw new InvalidDataException("Résultat absent.");
            if (!Guid.TryParseExact(value.DeploymentId, "D", out var deployment) || deployment == Guid.Empty ||
                !Guid.TryParseExact(value.EventId, "D", out var eventId) || eventId == Guid.Empty || value.EventId != idempotencyKey ||
                value.Sequence <= 0 || value.State is not ("installed" or "failed" or "rollback_succeeded" or "rollback_failed") ||
                value.Version is not { Length: > 0 and <= 64 } || value.Version.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-')))
                throw new InvalidDataException("Résultat machine invalide.");
            return value;
        } catch (JsonException e) { throw new InvalidDataException("Résultat machine invalide.", e); }
    }
}
