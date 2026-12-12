namespace Kermaria.ServiceProtocol;

// Protocol identity is separate from the transport actually observed on a session.
// A catalog entry never grants access or attests a working native tunnel.
public sealed record VpnProtocolInfo(string Id, string Label, string State, string Detail);

public static class VpnProtocols
{
    public const string Kermaria = "kermaria", Ikev2 = "ikev2", L2tpIpsec = "l2tp_ipsec", WireGuard = "wireguard";
    public const string OpenVpn = "openvpn";
    public static bool Known(string? protocol) => protocol is Kermaria or Ikev2 or L2tpIpsec or WireGuard
#if KVP_OPENVPN_CANDIDATE
        || protocol == OpenVpn
#endif
        ;
    public static bool ImplementedInActiveClient(string protocol) => Known(protocol);
    public static string Label(string protocol) => protocol switch
    {
        Kermaria => "Kermaria (QUIC / TLS)", Ikev2 => "IKEv2", L2tpIpsec => "L2TP/IPsec", WireGuard => "WireGuard", OpenVpn => "OpenVPN",
        _ => throw new ArgumentException("Protocole VPN inconnu", nameof(protocol))
    };
    public static VpnProtocolInfo[] Catalog() =>
    [
        new(Kermaria, Label(Kermaria), "implemented", "Connexion Kermaria disponible selon les profils et les autorisations de votre organisation."),
        new(Ikev2, Label(Ikev2), "implemented", "Connexion IKEv2 selon le profil du hub, l'identité Kerberos et l'autorisation du serveur."),
        new(L2tpIpsec, Label(L2tpIpsec), "implemented", "Connexion L2TP protégée par IPsec selon le profil du hub, l'identité Kerberos et l'autorisation du serveur."),
        new(WireGuard, Label(WireGuard), "implemented", "Connexion WireGuard selon le profil du hub, l'identité Kerberos et l'autorisation du serveur."),
#if KVP_OPENVPN_CANDIDATE
        new(OpenVpn, Label(OpenVpn), "implemented", "Recette Community sur un profil provisionné, avec Kerberos et certificat machine.")
#endif
    ];
    public static bool TransportMatches(string protocol, string transport) => protocol switch
    {
        Kermaria => transport is "quic_udp" or "tls_tcp" or "wss_data",
        Ikev2 => transport == Ikev2,
        L2tpIpsec => transport == L2tpIpsec,
        WireGuard => transport == WireGuard,
        OpenVpn => Known(OpenVpn) && transport == OpenVpn,
        _ => false
    };
}
