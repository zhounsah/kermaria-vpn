using System.IO;
using System.Text;
using System.Text.Json;

namespace Kermaria.Client.Services;

// Future read-only response contract, deliberately not connected to IPC or UI.
// This validator only checks bytes, it cannot authenticate their origin.
// Before it may be used, the transport must independently establish all of:
// - the current named-pipe SCM/LocalSystem server verification, interactive
//   client token, authorized SID and authorization for the exact profile;
// - a fresh, unique requestId and a connection-bound challenge with the existing
//   pipe ACL, without exposing tokens or introducing any mutation operation;
// - an authenticated, encrypted machine-to-server path, verified certificate,
//   revocation, and an independently established profile/organization binding;
// - a server-side authorized read of the actual organization-scoped engine
//   snapshot, including its own freshness, not a cached or caller-supplied claim.
// Source="engine" and a valid timestamp are not proofs of any of the above.
// Absence, unsupported versions, ambiguity, failures or stale state mean no
// inventory and no connection, fallback, route, DNS or profile operation.
// The existing v1 IPC remains unchanged and rejects a "providers" operation.
internal static class ProviderInventoryContract
{
    private const int MaxBytes = 8192;
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly string[] ProviderIds = ["quic", "ikev2", "openvpn", "sstp", "wireguard"];

    // `expectedProfile` and `expectedOrganization` must come from independently
    // verified service configuration/authorization, never from this response.
    // A positive result is structural only and MUST NOT authorize display alone.
    internal static void Validate(string json, Guid expectedRequestId, string expectedProfile, string expectedOrganization, DateTimeOffset now)
    {
        if (json is null || expectedRequestId == Guid.Empty || !ValidId(expectedProfile, 64) || !ValidId(expectedOrganization, 128) ||
            now.Offset != TimeSpan.Zero || Utf8.GetByteCount(json) >= MaxBytes)
            throw new InvalidDataException("Contexte d'inventaire invalide");
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 5 });
        var root = document.RootElement;
        ExactFields(root, "version", "requestId", "profileId", "organization", "mode", "source", "observedAtUtc", "fallback", "providers");
        if (root.GetProperty("version").ValueKind != JsonValueKind.Number || !root.GetProperty("version").TryGetInt32(out var version) || version != 2 ||
            !Guid.TryParse(RequiredString(root, "requestId"), out var requestId) || requestId != expectedRequestId ||
            RequiredString(root, "profileId") != expectedProfile || RequiredString(root, "organization") != expectedOrganization ||
            RequiredString(root, "mode") != "LAB_ONLY" || RequiredString(root, "source") != "engine" ||
            root.GetProperty("fallback").ValueKind != JsonValueKind.False)
            throw new InvalidDataException("Enveloppe d'inventaire invalide");
        if (root.GetProperty("observedAtUtc").ValueKind != JsonValueKind.String || !root.GetProperty("observedAtUtc").TryGetDateTimeOffset(out var observed) || observed.Offset != TimeSpan.Zero ||
            observed < now.AddSeconds(-30) || observed > now.AddSeconds(5))
            throw new InvalidDataException("Inventaire périmé ou horloge incohérente");
        var providers = root.GetProperty("providers");
        if (providers.ValueKind != JsonValueKind.Array || providers.GetArrayLength() != ProviderIds.Length)
            throw new InvalidDataException("Inventaire incomplet");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var provider in providers.EnumerateArray())
        {
            ExactFields(provider, "id", "state", "l2", "l3");
            var id = RequiredString(provider, "id");
            if (!ProviderIds.Contains(id, StringComparer.Ordinal) || !seen.Add(id)) throw new InvalidDataException("Provider inconnu ou dupliqué");
            bool quic = id == "quic";
            if (RequiredString(provider, "state") != (quic ? "unavailable" : "unsupported") ||
                provider.GetProperty("l2").ValueKind != (quic ? JsonValueKind.True : JsonValueKind.False) ||
                provider.GetProperty("l3").ValueKind != (quic ? JsonValueKind.True : JsonValueKind.False))
                throw new InvalidDataException("État provider incohérent");
        }
    }

    private static bool ValidId(string? value, int max) => value is { Length: > 0 } && value.Length <= max &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
    private static string RequiredString(JsonElement element, string name) =>
        element.GetProperty(name).ValueKind == JsonValueKind.String ? element.GetProperty(name).GetString() ?? "" : throw new InvalidDataException("Champ invalide");
    private static void ExactFields(JsonElement value, params string[] fields)
    {
        if (value.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Objet invalide");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in value.EnumerateObject())
            if (!fields.Contains(item.Name, StringComparer.Ordinal) || !seen.Add(item.Name))
                throw new InvalidDataException("Champ inconnu ou dupliqué");
        if (seen.Count != fields.Length) throw new InvalidDataException("Champ absent");
    }
}
