using System.IO;
using System.Text.Json;
namespace Kermaria.L3Active.Client;
internal sealed record Profile(string Id, string DisplayName);
internal sealed record Response(int Version, string Mode, string State, string Result, Profile[]? Profiles);
internal static class ActiveProtocol
{
    internal static string Request(string operation, string challenge, string? profileId)
    {
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit) || operation is not ("ListProfiles" or "Status" or "Connect" or "Disconnect")) throw new InvalidDataException("Requête invalide");
        if (operation == "Connect")
        {
            if (!ValidId(profileId)) throw new InvalidDataException("Profil invalide");
            return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation, ProfileId = profileId });
        }
        return JsonSerializer.Serialize(new { Version = 1, Challenge = challenge, Operation = operation });
    }
    static bool ValidId(string? id) => id is { Length: > 0 and <= 64 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    internal static Response Parse(string json, string operation)
    {
        var result = JsonSerializer.Deserialize<Response>(json);
        if (result is null || result.Version != 1 || result.Mode != "ACTIVE_CANDIDATE" || result.State is not ("Idle" or "Connecting" or "Connected" or "Disconnecting" or "Faulted") || result.Result is not ("accepted" or "conflict")) throw new InvalidDataException("Réponse invalide");
        if (operation == "ListProfiles" && (result.Profiles is null || result.Profiles.Length > 128 || result.Profiles.Any(p => p is null || !ValidId(p.Id) || string.IsNullOrWhiteSpace(p.DisplayName) || p.DisplayName.Length > 100 || p.DisplayName.Any(char.IsControl)) || result.Profiles.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != result.Profiles.Length)) throw new InvalidDataException("Liste de profils invalide");
        return result;
    }
    internal static string StateLabel(string state) => state switch { "Idle" => "Déconnecté", "Connecting" => "Connexion en cours", "Connected" => "Connecté", "Disconnecting" => "Déconnexion en cours", "Faulted" => "Échec de la session", _ => throw new InvalidDataException("État inconnu") };
}
