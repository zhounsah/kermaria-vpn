using System.Net;
using System.Net.Sockets;

namespace Kermaria.NativeGateway.Host;

/// <summary>In-process claims for resources owned by L2TP leases. The broker's global limit still applies.</summary>
/// <remarks>A failed operation retains its claim until its owner confirms cleanup; this is not a durable recovery journal.</remarks>
internal sealed class WindowsL2tpResourceClaims
{
    private readonly object gate = new();
    private readonly Dictionary<Guid, Claim> claims = new();

    internal sealed class Claim(Guid leaseId, string adapterName, Guid adapterId, string localAddress, string peerAddress)
    {
        internal Guid LeaseId { get; } = leaseId;
        internal string AdapterName { get; } = adapterName;
        internal Guid AdapterId { get; } = adapterId;
        internal string LocalAddress { get; } = localAddress;
        internal string PeerAddress { get; } = peerAddress;
    }

    internal Claim Reserve(Guid leaseId, string adapterName, Guid adapterId, IPAddress localAddress, IPAddress peerAddress)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(adapterName);
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(peerAddress);
        if (leaseId == Guid.Empty || adapterId == Guid.Empty || adapterName.Any(char.IsControl) ||
            localAddress.AddressFamily != AddressFamily.InterNetwork || peerAddress.AddressFamily != AddressFamily.InterNetwork ||
            localAddress.Equals(peerAddress))
            throw new ArgumentException("Exact lease, adapter and distinct IPv4 addresses are required.");
        string local = localAddress.ToString(), peer = peerAddress.ToString();
        lock (gate)
        {
            if (claims.ContainsKey(leaseId) || claims.Values.Any(c => c.AdapterId == adapterId ||
                string.Equals(c.AdapterName, adapterName, StringComparison.OrdinalIgnoreCase) ||
                c.LocalAddress == local || c.LocalAddress == peer || c.PeerAddress == local || c.PeerAddress == peer))
                throw new UnauthorizedAccessException("L2TP lease resources are already reserved.");
            var claim = new Claim(leaseId, adapterName, adapterId, local, peer);
            claims.Add(leaseId, claim);
            return claim;
        }
    }

    internal void ReleaseAfterVerification(Claim claim, Action verify)
    {
        ArgumentNullException.ThrowIfNull(claim);
        ArgumentNullException.ThrowIfNull(verify);
        lock (gate)
        {
            if (!claims.TryGetValue(claim.LeaseId, out var owned) || !ReferenceEquals(owned, claim))
                throw new UnauthorizedAccessException("L2TP resource claim is not owned.");
            verify(); // If verification fails, the reservation remains held.
            if (!claims.Remove(claim.LeaseId)) throw new InvalidOperationException("L2TP claim disappeared.");
        }
    }
}
