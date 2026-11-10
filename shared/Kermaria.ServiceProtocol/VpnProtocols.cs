namespace Kermaria.ServiceProtocol;

// Protocol identity is separate from the transport actually observed on a session.
// A catalog entry never grants access or attests a working native tunnel.
public sealed record VpnProtocolInfo(string Id, string Label, string State, string Detail);

public static class VpnProtocols
{
    public const string Kermaria = "kermaria", Ikev2 = "ikev2", L2tpIpsec = "l2tp_ipsec", WireGuard = "wireguard";
    public static bool Known(string? protocol) => protocol is Kermaria or Ikev2 or L2tpIpsec or WireGuard;
    public static bool ImplementedInActiveClient(string protocol) => Known(protocol);
    public static string Label(string protocol) => protocol switch
    {
        Kermaria => "Kermaria (QUIC / TLS)", Ikev2 => "IKEv2", L2tpIpsec => "L2TP/IPsec", WireGuard => "WireGuard",
        _ => throw new ArgumentException("Protocole VPN inconnu", nameof(protocol))
    };
    public static VpnProtocolInfo[] Catalog() =>
    [
        new(Kermaria, Label(Kermaria), "implemented", "Connexion Kermaria disponible selon les profils et les autorisations de votre organisation."),
        new(Ikev2, Label(Ikev2), "native_lab", "IKEv2 disponible uniquement avec un profil de laboratoire signé et une identité autorisée."),
        new(L2tpIpsec, Label(L2tpIpsec), "native_lab", "L2TP/IPsec disponible uniquement avec un profil de laboratoire signé et une identité autorisée."),
        new(WireGuard, Label(WireGuard), "native_lab", "WireGuard disponible uniquement avec un profil de laboratoire signé et une identité autorisée.")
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
