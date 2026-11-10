namespace Kermaria.NativeVpn;

// Only the trusted service supplies this lease after authenticating the user,
// verifying the signed native grant and acquiring exclusive resource ownership.
// The backend rechecks it before every effect and every observation.
public interface INativeAuthorization
{
    void Check();
}

public static class NativeProtocolIds
{
    public const string WireGuard = "wireguard", Ikev2 = "ikev2", L2tpIpsec = "l2tp_ipsec";
}

public sealed record NativeObservation(string Protocol, bool Negotiated, uint InterfaceIndex,
    string? LocalAddress, ulong TxBytes, ulong RxBytes, DateTimeOffset? LastHandshake, string Stage);

public interface INativeSession : IAsyncDisposable
{
    Task<NativeObservation> ObserveAsync(CancellationToken cancellationToken);
}
