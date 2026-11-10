namespace Kermaria.ServiceProtocol;

// Protocol identity is separate from the transport actually observed on a session.
// A catalog entry never grants access or attests a working native tunnel.
public sealed record VpnProtocolInfo(string Id, string Label, string State, string Detail);

public static class VpnProtocols
{
    public const string Kermaria = "kermaria", Ikev2 = "ikev2", L2tpIpsec = "l2tp_ipsec", WireGuard = "wireguard";
    public static bool Known(string? protocol) => protocol is Kermaria or Ikev2 or L2tpIpsec or WireGuard;
    public static bool ImplementedInActiveClient(string protocol) => protocol == Kermaria;
    public static string Label(string protocol) => protocol switch
    {
        Kermaria => "Kermaria (QUIC / TLS)", Ikev2 => "IKEv2", L2tpIpsec => "L2TP/IPsec", WireGuard => "WireGuard",
        _ => throw new ArgumentException("Protocole VPN inconnu", nameof(protocol))
    };
    public static VpnProtocolInfo[] Catalog() =>
    [
        new(Kermaria, Label(Kermaria), "implemented", "Connexion Kermaria disponible selon les profils et les autorisations de votre organisation."),
        new(Ikev2, Label(Ikev2), "unavailable", "La connexion IKEv2 n’est pas encore disponible dans cette version du client."),
        new(L2tpIpsec, Label(L2tpIpsec), "unavailable", "La connexion L2TP/IPsec n’est pas encore disponible dans cette version du client. La protection IPsec est obligatoire."),
        new(WireGuard, Label(WireGuard), "unavailable", "La connexion WireGuard n’est pas encore disponible dans cette version du client.")
    ];
    public static bool TransportMatches(string protocol, string transport) => protocol switch
    {
        Kermaria => transport is "quic_udp" or "tls_tcp",
        Ikev2 => transport == Ikev2,
        L2tpIpsec => transport == L2tpIpsec,
        WireGuard => transport == WireGuard,
        _ => false
    };
}
