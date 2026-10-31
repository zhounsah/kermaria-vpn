using System.IO;
using System.Text.Json;

namespace Kermaria.Client;

// User-scoped, non-secret configuration only; never interpreted as authorization to connect.
public record VpnProfile(string Name, string PrimaryEndpoint, string SecondaryEndpoint, bool AutoConnect);
public sealed class ProfileStore(string path)
{
    static readonly JsonSerializerOptions Options = new() { WriteIndented = true };
    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Kermaria VPN", "LAB_ONLY", "profiles.json");
    public IReadOnlyList<VpnProfile> Load()
    {
        if (!File.Exists(path)) return Array.Empty<VpnProfile>();
        var info = new FileInfo(path);
        if (info.Length > 65536) throw new InvalidDataException("Fichier de profils trop volumineux.");
        var profiles = JsonSerializer.Deserialize<List<VpnProfile>>(File.ReadAllText(path)) ?? throw new InvalidDataException("Profils invalides.");
        Validate(profiles);
        return profiles;
    }
    public void Save(IEnumerable<VpnProfile> values)
    {
        var profiles = values.ToList();
        Validate(profiles);
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        Directory.CreateDirectory(directory);
        var temporary = Path.Combine(directory, $".{Guid.NewGuid():N}.tmp");
        try { File.WriteAllText(temporary, JsonSerializer.Serialize(profiles, Options)); File.Move(temporary, path, true); }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
    static void Validate(List<VpnProfile> profiles)
    {
        if (profiles.Count > 32 || profiles.Any(p => p is null || string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 80 ||
            !ValidEndpoint(p.PrimaryEndpoint, false) || !ValidEndpoint(p.SecondaryEndpoint, true)) ||
            profiles.Select(p => p.Name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).Count() != profiles.Count)
            throw new InvalidDataException("Profils invalides : nom unique et noms d’hôtes valides requis (32 profils maximum).");
    }
    static bool ValidEndpoint(string? value, bool optional) => optional && string.IsNullOrWhiteSpace(value) ||
        value is not null && value.Length <= 253 && value == value.Trim() && Uri.CheckHostName(value) == UriHostNameType.Dns;
}
