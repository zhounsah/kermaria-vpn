using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Kermaria.Agent;
using Kermaria.NativeGateway.Transport.L2tp;

namespace Kermaria.NativeGateway.Host;

/// <summary>Owns one existing Wintun packet session and one protected L2TP lease.</summary>
/// <remarks>WFP admission and interface provisioning are the caller's responsibility. Completion faults on loss of scope or pump failure.</remarks>
internal sealed class WindowsL2tpDataPath : IAsyncDisposable
{
    private static readonly TimeSpan ShutdownLimit = TimeSpan.FromSeconds(5);
    private readonly CancellationTokenSource stop = new();
    private readonly WindowsL2tpIngressLease lease;
    private readonly L2tpPppCoordinator coordinator;
    private readonly object disposeGate = new();
    private Task? shutdown;
    private int disposing;

    private WindowsL2tpDataPath(WintunDevice device, WindowsL2tpIngressLease lease,
        L2tpPppCoordinator coordinator, Guid guid, ulong luid, byte lcpIdentifier)
    {
        this.lease = lease;
        this.coordinator = coordinator;
        InterfaceGuid = guid;
        InterfaceLuid = luid;
        Completion = Task.Run(() => RunAsync(device, lcpIdentifier));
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

    internal static WindowsL2tpDataPath Open(string wintunDllPath, string expectedSha256,
        string expectedAdapterName, Guid expectedInterfaceGuid, IPAddress localAddress,
        WindowsL2tpIngressLease lease, L2tpPppCoordinator coordinator, byte lcpIdentifier)
    {
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(coordinator);
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedAdapterName);
        if (expectedInterfaceGuid == Guid.Empty || lease.LeaseId != coordinator.LeaseId ||
            localAddress.AddressFamily != AddressFamily.InterNetwork ||
            localAddress.GetAddressBytes()[0] is 0 or 127 or >= 224)
            throw new UnauthorizedAccessException("An exact adapter identity, local IPv4 and matching lease are required.");

        var device = WintunDevice.Load(wintunDllPath, expectedSha256);
        try
        {
            device.Open(expectedAdapterName, create: false);
            Guid guid = device.GetInterfaceGuid();
            uint index = device.GetInterfaceIndex();
            if (guid != expectedInterfaceGuid) throw new UnauthorizedAccessException("Wintun interface GUID mismatch.");
            ulong luid = HostInterfaceIdentity.ReadLuid(guid);
            var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
                Guid.TryParse(n.Id, out var id) && id == guid).ToArray();
            if (matches.Length != 1 || !string.Equals(matches[0].Name, expectedAdapterName, StringComparison.Ordinal) ||
                matches[0].GetIPProperties().GetIPv4Properties()?.Index != index ||
                !matches[0].GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(localAddress)))
                throw new UnauthorizedAccessException("Wintun name, index or local IPv4 does not match the provisioned interface.");
            device.Start();
            return new WindowsL2tpDataPath(device, lease, coordinator, guid, luid, lcpIdentifier);
        }
        catch { device.Dispose(); throw; }
    }

    private async Task RunAsync(WintunDevice device, byte lcpIdentifier)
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
            coordinator.Dispose();
            lease.Dispose();
            await device.DisposeAsync().ConfigureAwait(false);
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
