using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

// Windows firewall rules resolve interface aliases to GUIDs. Keep the same
// interface identity when Wintun is recreated after disconnect, update or reboot.
internal static class L3ActiveAdapterIdentity
{
    internal static Guid ForProfile(string organization, string hub, string profileId)
    {
        if (!L3ActiveProfiles.ValidId(organization) || !L3ActiveProfiles.ValidId(hub) || !L3ActiveProfiles.ValidId(profileId))
            throw new InvalidDataException("Identité d'adaptateur invalide");
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("Kermaria VPN ACTIVE adapter v1\n" + organization + "\n" + hub + "\n" + profileId));
        var id = new Guid(hash.AsSpan(0,16));
        return id != Guid.Empty ? id : throw new InvalidDataException("Identité d'adaptateur vide");
    }
}
