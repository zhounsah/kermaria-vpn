using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.ManagedAdapters;

public static class ManagedJson
{
    public const int MaxDocumentBytes = 1024 * 1024;

    internal static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        AllowDuplicateProperties = false,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false) }
    };

    public static DesiredConfiguration ReadConfiguration(ReadOnlySpan<byte> json, MachineScope expectedScope)
    {
        if (json.IsEmpty || json.Length > MaxDocumentBytes)
            throw new InvalidDataException("Taille de configuration administrée invalide.");

        var configuration = JsonSerializer.Deserialize<DesiredConfiguration>(json, Options)
            ?? throw new InvalidDataException("Configuration administrée manquante.");
        ManagedValidation.Validate(configuration, expectedScope);
        return configuration;
    }

    public static ManagedOperation ReadOperation(ReadOnlySpan<byte> json)
    {
        if (json.IsEmpty || json.Length > 8192)
            throw new InvalidDataException("Taille d’ordre administré invalide.");
        return JsonSerializer.Deserialize<ManagedOperation>(json, Options)
            ?? throw new InvalidDataException("Ordre administré manquant.");
    }

    public static byte[] WriteConfiguration(DesiredConfiguration configuration, MachineScope expectedScope)
    {
        ManagedValidation.Validate(configuration, expectedScope);
        var json = JsonSerializer.SerializeToUtf8Bytes(configuration, Options);
        if (json.Length > MaxDocumentBytes)
            throw new InvalidDataException("Taille de configuration administrée invalide.");
        return json;
    }
}
