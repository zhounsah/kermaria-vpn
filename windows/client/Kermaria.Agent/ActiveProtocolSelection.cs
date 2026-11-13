using Kermaria.ServiceProtocol;

namespace Kermaria.Agent;

internal static class ActiveProtocolSelection
{
    // The machine profile is authoritative. Omitted protocol means the legacy Kermaria
    // request, never permission to choose any future provider on behalf of an old client.
    internal static string Decide(string? configured, string? requested)
    {
        if (!VpnProtocols.Known(configured) || (requested is not null && !VpnProtocols.Known(requested)))
            return "invalid_protocol";
        if (configured != (requested ?? VpnProtocols.Kermaria)) return "protocol_mismatch";
        return VpnProtocols.ImplementedInActiveClient(configured!) ? "accepted" : "unsupported_protocol";
    }

    internal static void RequireImplemented(string protocol)
    {
        if (protocol != VpnProtocols.Kermaria)
            throw new InvalidDataException("Fournisseur VPN non disponible dans le client actif");
    }

    // Re-reading a profile must not select a different provider for an already
    // accepted intent, including an automatic retry of that same intent.
    internal static void RequireSelected(string configured, string selected)
    {
        if (Decide(configured, selected) != "accepted")
            throw new InvalidDataException("Le protocole du profil a changé ; nouvelle demande de connexion requise");
    }
}
