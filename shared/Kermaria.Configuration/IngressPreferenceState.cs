using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

/// <summary>The administrative preference for one exact relay configuration, independent of backend readiness.</summary>
public sealed record IngressPreferenceState(
    [property: JsonPropertyName("schema")] string SchemaVersion,
    string ConfigSha256, ulong Revision, string PreferredBackendId, Guid OperationId, string RequestSha256)
{
    public const string Schema = "kermaria-ingress-preference-v1";
    public const int MaxBytes = 4096;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 2
    };

    public static string PathFor(string configPath, string configSha256)
    {
        if (!Path.IsPathFullyQualified(configPath) || configPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            (OperatingSystem.IsWindows() && configPath.AsSpan(2).Contains(':')) ||
            Path.GetFullPath(configPath) != configPath || Path.GetFileName(configPath).Length == 0)
            throw new InvalidDataException("A canonical local relay configuration path is required.");
        string digest = NormalizeDigest(configSha256);
        return Path.Combine(Path.GetDirectoryName(configPath)!, $"preference-{digest}.json");
    }

    public static IngressPreferenceState Parse(byte[] bytes, string configSha256, IReadOnlyCollection<string> backendIds)
    {
        if (bytes.Length is < 1 or > MaxBytes)
            throw new InvalidDataException("Invalid ingress preference size.");
        string digest = NormalizeDigest(configSha256);
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 2, AllowDuplicateProperties = false });
        var state = document.Deserialize<IngressPreferenceState>(Json)
            ?? throw new InvalidDataException("Invalid ingress preference.");
        state.Validate();
        if (state.ConfigSha256 != digest || !backendIds.Contains(state.PreferredBackendId, StringComparer.Ordinal) ||
            document.RootElement.GetProperty("operationId").GetString() != state.OperationId.ToString("D"))
            throw new InvalidDataException("Ingress preference does not match the configured relay.");
        return state;
    }

    public byte[] Serialize()
    {
        Validate();
        return JsonSerializer.SerializeToUtf8Bytes(this, Json);
    }

    private void Validate()
    {
        if (SchemaVersion != Schema || !LowerDigest(ConfigSha256) || Revision == 0 ||
            PreferredBackendId is not { Length: > 0 and <= 128 } || string.IsNullOrWhiteSpace(PreferredBackendId) ||
            PreferredBackendId.Any(char.IsControl) || OperationId == Guid.Empty || !LowerDigest(RequestSha256))
            throw new InvalidDataException("Invalid ingress preference.");
    }

    private static bool LowerDigest(string? value) => value is { Length: 64 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static string NormalizeDigest(string value)
    {
        if (value is not { Length: 64 } || !value.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid relay configuration digest.");
        return value.ToLowerInvariant();
    }
}
