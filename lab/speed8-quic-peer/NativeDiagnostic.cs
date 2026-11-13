internal static class NativeDiagnostic
{
    internal static string? Reason(Exception error) => error is PeerFailure failure ? failure.Code : error.Message switch
    {
        "MTU IPv4 Wintun initial invalide" => "mtu_initial_invalid",
        "MTU IPv4 Wintun indisponible" => "mtu_unavailable",
        "MTU IPv4 Wintun non confirmé" => "mtu_apply_unconfirmed",
        "Interface Wintun non vierge ou dotée d'une passerelle/DNS" => "interface_not_empty",
        "Adresse Wintun Preferred ou absence de route/DNS non confirmée" => "address_unconfirmed",
        "Identité de l'interface Wintun modifiée ; nettoyage refusé" => "interface_identity_changed",
        _ => null
    };
}
