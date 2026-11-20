using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ServiceProtocol;
using Microsoft.Win32;

namespace Kermaria.L3Active.Client;

internal sealed record SavedEthernetConnection(Guid Id, string Name, DirectEthernetConnection Endpoint, string Username)
{
    internal void Validate()
    {
        if (Id == Guid.Empty || Name is not { Length: > 0 and <= 100 } || Name.Any(char.IsControl) ||
            Username is not { Length: > 0 } || Encoding.UTF8.GetByteCount(Username) > 512 || Username.Any(char.IsControl))
            throw new InvalidDataException("Connexion enregistrée invalide.");
        Endpoint.Validate(connecting: true);
    }
}

internal static class SavedEthernetConnections
{
    const string RegistryPath = @"Software\Kermaria\VPN\EthernetConnections";
    static readonly JsonSerializerOptions Json = new()
    {
        MaxDepth = 3,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    internal static SavedEthernetConnection[] Load()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegistryPath);
        if (key is null) return [];
        var profiles = new List<SavedEthernetConnection>();
        foreach (var name in key.GetValueNames().Take(64))
        {
            if (!Guid.TryParseExact(name, "N", out var id) || key.GetValue(name) is not string { Length: > 0 and <= 8192 } value)
                continue;
            try
            {
                var profile = JsonSerializer.Deserialize<SavedEthernetConnection>(value, Json);
                if (profile?.Endpoint is null || profile.Id != id) continue;
                profile.Validate();
                profiles.Add(profile);
            }
            catch (Exception error) when (error is JsonException or InvalidDataException) { }
        }
        return profiles.OrderBy(profile => profile.Name, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }

    internal static void Save(SavedEthernetConnection profile)
    {
        profile.Validate();
        using var key = Registry.CurrentUser.CreateSubKey(RegistryPath);
        string name = profile.Id.ToString("N");
        if (key.ValueCount >= 64 && key.GetValue(name) is null)
            throw new InvalidDataException("La liste des connexions enregistrées est pleine.");
        key.SetValue(name, JsonSerializer.Serialize(profile, Json), RegistryValueKind.String);
    }
}
