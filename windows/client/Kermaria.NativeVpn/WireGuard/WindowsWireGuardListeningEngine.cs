namespace Kermaria.NativeVpn.WireGuard;

/// <summary>
/// Explicit single-peer WireGuardNT listener. The service must supply its own verified authorization.
/// The established client entry points retain their automatically allocated local port.
/// </summary>
public static class WindowsWireGuardListeningEngine
{
    public static Task<INativeSession> StartWithManagedNetworkAsync(WireGuardManagedConfiguration configuration,
        ushort listenPort, INativeAuthorization authorization, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(authorization);
        if (listenPort == 0) throw new ArgumentOutOfRangeException(nameof(listenPort), "Port d'ecoute explicite requis.");
        return WindowsWireGuardManagedEngine.StartCoreAsync(configuration, authorization, listenPort, cancellationToken);
    }
}
