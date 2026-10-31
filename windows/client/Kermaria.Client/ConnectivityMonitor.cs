using System.Net;
using System.Net.NetworkInformation;

namespace Kermaria.Client;

// Availability is an OS indication, not proof of Internet or VPN reachability.
public sealed class ConnectivityMonitor : IDisposable
{
    bool current;
    bool disposed;
    public bool Current => current;
    public event Action<bool>? Changed;
    public ConnectivityMonitor() { current = NetworkInterface.GetIsNetworkAvailable(); NetworkChange.NetworkAvailabilityChanged += OnAvailability; }
    void OnAvailability(object? sender, NetworkAvailabilityEventArgs e) => Observe(e.IsAvailable);
    internal void Observe(bool available)
    {
        if (disposed || current == available) return;
        current = available;
        Changed?.Invoke(available);
    }
    public void Dispose() { if (disposed) return; disposed = true; NetworkChange.NetworkAvailabilityChanged -= OnAvailability; }
}

// Resolves only a caller-supplied hostname. Results are untrusted until authenticated by a future VPN engine.
public static class EndpointResolver
{
    public static async Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253 || Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new ArgumentException("Invalid host", nameof(host));
        return (await Dns.GetHostAddressesAsync(host, cancellationToken)).Distinct().Take(16).ToArray();
    }
}
