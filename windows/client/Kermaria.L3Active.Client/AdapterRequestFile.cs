using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Kermaria.L3Active.Client;

// Public declarative request, never a signed admission, machine identity proof,
// authorization to install a driver, or a centrally approved configuration.
internal sealed record AdapterRequestDocument(
    int Version, string Schema, string Mode, string OrganizationId,
    string MachineId, Guid RequestId, string Kind, string Name,
    DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, string Attestation);

internal static class AdapterRequestFile
{
    internal const string Schema = "kermaria-adapter-request-v1";
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };

    internal static AdapterRequestDocument Create(ClientInfo? info, string? inventoryState,
        string kind, string name, DateTimeOffset now)
    {
        if (info?.EnrollmentState != "configured" || inventoryState != "available" ||
            !ValidIdentifier(info.DeviceName) || info.Profiles is not { Length: > 0 })
            throw new UnauthorizedAccessException("Poste non enrôlé ou service de gestion indisponible.");

        string[] organizations = info.Profiles.Select(profile => profile.Organization)
            .Where(ValidIdentifier).Distinct(StringComparer.Ordinal).Select(s => s!).ToArray();
        if (organizations.Length != 1)
            throw new UnauthorizedAccessException("Organisation du poste absente ou ambiguë.");

        var request = new AdapterRequestDocument(1, Schema, "LAB_ONLY", organizations[0],
            info.DeviceName!, Guid.NewGuid(), kind, name.Trim(), now, now.AddHours(1),
            "untrusted_request_only");
        Validate(request, now);
        return request;
    }

    internal static void Validate(AdapterRequestDocument doc, DateTimeOffset now)
    {
        if (doc.Version != 1 || doc.Schema != Schema || doc.Mode != "LAB_ONLY" ||
            !ValidIdentifier(doc.OrganizationId) || !ValidIdentifier(doc.MachineId) ||
            doc.RequestId == Guid.Empty || doc.Kind is not ("l2" or "l3") ||
            doc.Name.Length is < 3 or > 80 || doc.Name.Any(char.IsControl) ||
            !Regex.IsMatch(doc.Name, @"^[\p{L}\p{N} _.-]+$", RegexOptions.CultureInvariant) ||
            doc.Attestation != "untrusted_request_only" ||
            doc.CreatedAt > now.AddMinutes(2) || doc.CreatedAt < now.AddHours(-1) ||
            doc.ExpiresAt <= now || doc.ExpiresAt > doc.CreatedAt.AddHours(1))
            throw new InvalidDataException("Demande d'adaptateur invalide ou expirée.");
    }

    private static bool ValidIdentifier(string? value) =>
        value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    internal static string Serialize(AdapterRequestDocument request, DateTimeOffset now)
    {
        Validate(request, now);
        return JsonSerializer.Serialize(request, Options);
    }

    internal static AdapterRequestDocument Parse(string json, DateTimeOffset now)
    {
        if (json.Length is < 20 or > 4096) throw new InvalidDataException("Demande trop volumineuse.");
        var request = JsonSerializer.Deserialize<AdapterRequestDocument>(json, Options)
            ?? throw new InvalidDataException("Demande manquante.");
        Validate(request, now);
        return request;
    }
}