using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Kermaria.Agent;
using Kermaria.NativeGateway.Transport.L2tp;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;

namespace Kermaria.NativeGateway.Host;

/// <summary>Owns one Wintun packet session and one protected L2TP lease.</summary>
internal sealed class WindowsL2tpDataPath : IAsyncDisposable
{
    private static readonly TimeSpan ShutdownLimit = TimeSpan.FromSeconds(5);
    private readonly CancellationTokenSource stop = new();
    private readonly WindowsL2tpIngressLease lease;
    private readonly L2tpPppCoordinator coordinator;
    private readonly IPAddress? routedPeer;
    private readonly uint interfaceIndex;
    private readonly object disposeGate = new();
    private Task? shutdown;
    private int disposing;

    private WindowsL2tpDataPath(WintunDevice device, IDisposable? network, WindowsL2tpIngressLease lease,
        L2tpPppCoordinator coordinator, Guid guid, ulong luid, uint index, IPAddress? peer, byte lcpIdentifier)
    {
        this.lease = lease;
        this.coordinator = coordinator;
        InterfaceGuid = guid;
        InterfaceLuid = luid;
        interfaceIndex = index;
        routedPeer = peer;
        Completion = Task.Run(() => RunAsync(device, network, lcpIdentifier));
    }

    internal Guid InterfaceGuid { get; }
    internal ulong InterfaceLuid { get; }
    internal bool DataOpen => Volatile.Read(ref disposing) == 0 && !Completion.IsCompleted && lease.IsOpen && coordinator.DataOpen;
    internal Task Completion { get; }

    internal void VerifyBinding()
    {
        if (!DataOpen) throw new UnauthorizedAccessException("The PPP data path is no longer established.");
        lease.VerifyAssociation();
        HostInterfaceIdentity.Ensure(InterfaceLuid, InterfaceGuid);
        if (routedPeer is not null) HostInterfaceIdentity.EnsurePeerRoute(routedPeer, interfaceIndex);
    }

    internal void UpdateDeadline(DateTimeOffset deadline)
    {
        VerifyBinding();
        try
        {
            coordinator.UpdateDeadline(deadline);
            lease.UpdateDeadline(deadline);
        }
        catch
        {
            coordinator.Dispose();
            lease.Dispose();
            throw;
        }
    }

    internal static async Task<WindowsL2tpDataPath> OpenAsync(WindowsIpsecRegistration registration,
        IPAddress localAddress, IPAddress peerAddress, WindowsL2tpIngressLease lease,
        L2tpPppCoordinator coordinator, byte lcpIdentifier, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(localAddress);
        string expectedAdapterName = registration.WintunName;
        Guid expectedInterfaceGuid = registration.WintunInterfaceId;
        bool create = registration.CreateWintunPerLease;
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedAdapterName);
        if (expectedInterfaceGuid == Guid.Empty || lease.LeaseId != coordinator.LeaseId ||
            localAddress.AddressFamily != AddressFamily.InterNetwork ||
            localAddress.GetAddressBytes()[0] is 0 or 127 or >= 224)
            throw new UnauthorizedAccessException("An exact adapter identity, local IPv4 and matching lease are required.");

        if (create) EnsureNewAdapterScope(expectedAdapterName, expectedInterfaceGuid, localAddress, peerAddress);
        var device = WintunDevice.Load(registration.WintunLibrary, registration.WintunSha256);
        IDisposable? network = null;
        try
        {
            token.ThrowIfCancellationRequested();
            device.Open(expectedAdapterName, create, create ? "Kermaria L2TP" : null, create ? expectedInterfaceGuid : null);
            Guid guid = device.GetInterfaceGuid();
            uint index = device.GetInterfaceIndex();
            if (guid != expectedInterfaceGuid) throw new UnauthorizedAccessException("Wintun interface GUID mismatch.");
            ulong luid = HostInterfaceIdentity.ReadLuid(guid);
            device.Start();
            if (create)
                network = await PrepareOwnedRouteAsync(index, guid, expectedAdapterName, localAddress,
                    peerAddress, new SystemHostAuthorization(), token).ConfigureAwait(false);
            else if (FindAdapter(index, guid, expectedAdapterName)?.GetIPProperties().UnicastAddresses
                .Any(a => a.Address.Equals(localAddress)) != true)
                throw new UnauthorizedAccessException("Wintun name, index or local IPv4 does not match the provisioned interface.");
            token.ThrowIfCancellationRequested();
            return new WindowsL2tpDataPath(device, network, lease, coordinator, guid, luid, index,
                create ? peerAddress : null, lcpIdentifier);
        }
        catch
        {
            await ReleaseAdapterAsync(device, network).ConfigureAwait(false);
            throw;
        }
    }

    internal static void EnsureNewAdapterScope(string name, Guid guid, IPAddress local, IPAddress peer)
    {
        if (NetworkInterface.GetAllNetworkInterfaces().Any(n =>
                string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase) ||
                Guid.TryParse(n.Id, out Guid id) && id == guid ||
                n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local) || a.Address.Equals(peer))))
            throw new UnauthorizedAccessException("A registered Wintun identity or a lease address already exists.");
        HostInterfaceIdentity.EnsurePeerRoute(peer);
    }

    internal static async Task WaitForAdapterRemovalAsync(string name, Guid guid, IPAddress local, IPAddress peer)
    {
        for (int attempt = 0; ; attempt++)
        {
            try { EnsureNewAdapterScope(name, guid, local, peer); return; }
            catch (UnauthorizedAccessException) when (attempt < 29) { await Task.Delay(100).ConfigureAwait(false); }
        }
    }

    internal static async Task<IDisposable> PrepareOwnedRouteAsync(uint index, Guid guid, string name,
        IPAddress local, IPAddress peer, INativeAuthorization authorization, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var network = WindowsVirtualPointToPoint.Configure(index, guid, name, local, peer, authorization);
        try
        {
            for (int attempt = 0; attempt < 30; attempt++)
            {
                token.ThrowIfCancellationRequested();
                var address = FindAdapter(index, guid, name)?.GetIPProperties().UnicastAddresses
                    .SingleOrDefault(a => a.Address.Equals(local) && a.PrefixLength == 32);
                if (address?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Duplicate)
                    throw new UnauthorizedAccessException("Wintun returned a duplicate address.");
                if (address?.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)
                {
                    HostInterfaceIdentity.EnsurePeerRoute(peer, index);
                    return network;
                }
                await Task.Delay(100, token).ConfigureAwait(false);
            }
            throw new IOException("Wintun address readiness was not confirmed.");
        }
        catch
        {
            try { network.Dispose(); }
            catch (Exception failure) { throw new WindowsL2tpCleanupException(failure); }
            throw;
        }
    }

    private static NetworkInterface? FindAdapter(uint index, Guid guid, string name) =>
        NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n => Guid.TryParse(n.Id, out var actual) &&
            actual == guid && string.Equals(n.Name, name, StringComparison.Ordinal) &&
            n.GetIPProperties().GetIPv4Properties()?.Index == index);

    private static async Task ReleaseAdapterAsync(WintunDevice device, IDisposable? network)
    {
        Exception? networkFailure = null;
        try { network?.Dispose(); }
        catch (Exception failure) { networkFailure = failure; }
        try { await device.DisposeAsync().ConfigureAwait(false); }
        catch (Exception failure)
        {
            throw new WindowsL2tpCleanupException(networkFailure is null ? failure : new AggregateException(networkFailure, failure));
        }
        if (networkFailure is not null) throw new WindowsL2tpCleanupException(networkFailure);
    }

    private async Task RunAsync(WintunDevice device, IDisposable? network, byte lcpIdentifier)
    {
        try
        {
            Task inbound = PumpInboundAsync(device, lcpIdentifier, stop.Token);
            Task outbound = PumpOutboundAsync(device, stop.Token);
            Task first = await Task.WhenAny(inbound, outbound).ConfigureAwait(false);
            try { await first.ConfigureAwait(false); }
            finally
            {
                stop.Cancel();
                lease.Dispose();
                try { await Task.WhenAll(inbound, outbound).ConfigureAwait(false); }
                catch when (first.IsFaulted || first.IsCanceled) { }
            }
        }
        finally
        {
            try { coordinator.Dispose(); }
            finally
            {
                try { lease.Dispose(); }
                finally { await ReleaseAdapterAsync(device, network).ConfigureAwait(false); }
            }
        }
    }

    private async Task PumpInboundAsync(WintunDevice device, byte lcpIdentifier, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[4096];
        while (true)
        {
            byte[]? packet = await lease.ReceiveAndProcessAsync(buffer, coordinator, lcpIdentifier, cancellationToken).ConfigureAwait(false);
            if (packet is not null && !device.TryWritePacket(packet))
                throw new IOException("Wintun receive ring is full; packet delivery cannot be confirmed.");
        }
    }

    private async Task PumpOutboundAsync(WintunDevice device, CancellationToken cancellationToken)
    {
        while (true)
        {
            byte[] packet = await device.ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            if (coordinator.DataOpen)
                _ = await lease.SendIpv4Async(coordinator, packet, cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        Task teardown;
        lock (disposeGate)
        {
            Volatile.Write(ref disposing, 1);
            teardown = shutdown ??= Task.Run(() => { try { stop.Cancel(); } finally { lease.Dispose(); } });
        }
        try { await Task.WhenAll(teardown, Completion).WaitAsync(ShutdownLimit).ConfigureAwait(false); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        // A timeout deliberately leaves the still-running owner responsible for its resources.
    }

}

internal sealed class WindowsL2tpCleanupException(Exception inner)
    : IOException("Windows L2TP resource cleanup was not confirmed.", inner);
