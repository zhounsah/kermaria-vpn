using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record RadiusHubProvider(string Host, int Port, string NasIdentifier, string ClientCertificateId)
{
    public static bool ValidEndpoint(string? host, int port, string? nasIdentifier) =>
        host is { Length: >= 1 and <= 253 } &&
        Uri.CheckHostName(host) is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6 &&
        host.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '.' or ':') &&
        port is >= 1 and <= 65535 && nasIdentifier is { Length: >= 1 and <= 253 } &&
        nasIdentifier.All(character => character is >= '!' and <= '~');

    [JsonIgnore]
    public bool Valid => ValidEndpoint(Host, Port, NasIdentifier) &&
        ClientCertificateId is { Length: 64 } && ClientCertificateId.All(char.IsAsciiHexDigitLower);
}

public sealed record HubRadiusConfiguration(string Organization, string Hub, ulong Revision, RadiusHubProvider? Settings,
    string Actor, string Reason, DateTimeOffset At);

public sealed class RadiusHubSettingsStore(string root)
{
    public const int MaximumBytes = 8192;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false, RespectRequiredConstructorParameters = true, MaxDepth = 8
    };

    private string PathFor(string organization, string hub)
    {
        if (!Path.IsPathFullyQualified(root) || !ProductConfiguration.Id(organization) || !ProductConfiguration.Id(hub))
            throw new InvalidDataException("Invalid RADIUS settings scope");
        string scope = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(organization + "\0" + hub)));
        return Path.Combine(root, "radius-" + scope + ".json");
    }

    public HubRadiusConfiguration? Read(string organization, string hub)
    {
        string path = PathFor(organization, hub);
        try { _ = File.GetAttributes(path); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        StorageSecurity.Verify(path, true);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length is < 2 or > MaximumBytes) throw new InvalidDataException("Invalid RADIUS settings size");
        byte[] data = new byte[checked((int)file.Length)];
        file.ReadExactly(data);
        var saved = JsonSerializer.Deserialize<HubRadiusConfiguration>(data, Json);
        if (saved is null || saved.Organization != organization || saved.Hub != hub || saved.Revision == 0 ||
            saved.Settings is { Valid: false })
            throw new InvalidDataException("Invalid RADIUS settings scope");
        return saved;
    }

    public HubRadiusConfiguration? Commit(ConfigurationStore product, string organization, string hub, ulong expected,
        RadiusHubProvider? settings, string actor, string reason)
    {
        if (settings is { Valid: false } || string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || actor.Any(char.IsControl) ||
            string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(char.IsControl))
            throw new InvalidDataException("Invalid RADIUS settings or change details");
        var accounts = new LocalHubAccounts(root);
        using var gate = accounts.LockForRevision(organization, hub, accounts.Read(organization, hub).Revision, product);
        var prior = Read(organization, hub);
        if ((prior?.Revision ?? 0) != expected) throw new InvalidOperationException("RADIUS provider revision changed");
        if (prior?.Settings == settings) return prior;
        var next = new HubRadiusConfiguration(organization, hub, checked(expected + 1), settings, actor, reason, DateTimeOffset.UtcNow);
        byte[] record = JsonSerializer.SerializeToUtf8Bytes(next, Json);
        if (record.Length > MaximumBytes) throw new InvalidDataException("Invalid RADIUS settings size");
        string path = PathFor(organization, hub), temporary = path + "." + Guid.NewGuid().ToString("N") + ".pending";
        try
        {
            using (var file = DirectoryAuthenticationStore.PrivateFile(temporary))
            {
                file.Write(record);
                file.Flush(true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
        return next;
    }
}
