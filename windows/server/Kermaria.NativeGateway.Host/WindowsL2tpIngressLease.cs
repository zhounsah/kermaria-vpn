using System.Buffers.Binary;
using System.Net;
using Kermaria.NativeGateway.Policy;
using Kermaria.NativeGateway.Transport;
using Kermaria.NativeGateway.Transport.L2tp;

namespace Kermaria.NativeGateway.Host;

/// <summary>Receive L2TP for one daemon-attested lease and its matching Windows IPsec transport.</summary>
/// <remarks>Expected transport must be tied to a broker lease and read from protected VICI, not a packet.</remarks>
internal sealed class WindowsL2tpIngressLease : IDisposable
{
    private readonly ProtectedIpsecUdp ingress;
    private readonly WindowsL2tpIpsecEvidenceSource evidence;
    private readonly L2tpWfpTransportBinding binding;
    private readonly IServerAuthorization authorization;
    private readonly TimeProvider clock;
    private long expiryUtcTicks;
    private readonly byte[] clientAddress;
    private int closed;
    private int processing;
    private int sampledIpsec2;

    private WindowsL2tpIngressLease(Guid leaseId, ProtectedIpsecUdp ingress,
        WindowsL2tpIpsecEvidenceSource evidence, L2tpWfpTransportBinding binding,
        IServerAuthorization authorization, TimeProvider clock, DateTimeOffset expiresAt, byte[] clientAddress)
    {
        LeaseId = leaseId;
        this.ingress = ingress;
        this.evidence = evidence;
        this.binding = binding;
        this.authorization = authorization;
        this.clock = clock;
        expiryUtcTicks = expiresAt.UtcTicks;
        this.clientAddress = clientAddress;
    }

    internal Guid LeaseId { get; }
    internal bool IsOpen => Volatile.Read(ref closed) == 0 && clock.GetUtcNow().UtcTicks < Volatile.Read(ref expiryUtcTicks);
    internal ulong SaContextId => binding.SaContextId;
    internal string PeerToken => FormattableString.Invariant($"ipsec:{LeaseId:D}:{SaContextId}");

    internal static WindowsL2tpIngressLease Open(Guid leaseId, L2tpStrongSwanTransport expected,
        IPAddress assignedClientAddress, DateTimeOffset expiresAt, IServerAuthorization authorization,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        var time = timeProvider ?? TimeProvider.System;
        if (leaseId == Guid.Empty || expiresAt <= time.GetUtcNow())
            throw new UnauthorizedAccessException("An active L2TP lease is required.");
        ArgumentNullException.ThrowIfNull(assignedClientAddress);
        var assigned = assignedClientAddress.GetAddressBytes();
        if (assigned.Length != 4 || assigned[0] is 0 or 127 or >= 224)
            throw new ArgumentException("A usable assigned client IPv4 address is required.", nameof(assignedClientAddress));
        authorization.Check();
        var source = new WindowsL2tpIpsecEvidenceSource();
        var assessment = source.AssessStrongSwanTransport(expected);
        var match = assessment.Binding
            ?? throw CorrelationFailure(leaseId, assessment.Status.ToString());
        var socket = WindowsWfpBackend.OpenL2tpIngress(IPAddress.Parse(expected.LocalIp),
            IPAddress.Parse(expected.RemoteIp), authorization);
        var lease = new WindowsL2tpIngressLease(leaseId, socket, source, match, authorization, time, expiresAt, assigned);
        try
        {
            lease.VerifyAssociation();
            return lease;
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    /// <summary>Process one protected datagram and emit only encrypted protocol replies.</summary>
    /// <remarks>A returned IPv4 packet still requires the caller's forwarding authorization and interface binding.</remarks>
    internal async ValueTask<byte[]?> ReceiveAndProcessAsync(Memory<byte> buffer,
        L2tpPppCoordinator coordinator, byte lcpIdentifier, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        if (coordinator.LeaseId != LeaseId) throw new UnauthorizedAccessException("The PPP coordinator belongs to another lease.");
        if (Interlocked.Exchange(ref processing, 1) != 0)
            throw new InvalidOperationException("This L2TP lease already has a datagram consumer.");
        try
        {
            int length = await ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (length == 0) return null;
            var packet = buffer[..length];
            if ((packet.Span[0] & 0x80) != 0)
            {
                var control = coordinator.ProcessControl(PeerToken, packet.Span);
                if (control.Disposition == L2tpControlDisposition.Closed)
                {
                    Dispose();
                    return null;
                }
                if (control.Reply is not null)
                    await SendReplyAsync(control.Reply, cancellationToken).ConfigureAwait(false);
                if (control.Disposition == L2tpControlDisposition.Accepted &&
                    coordinator.TryStartLcp(PeerToken, lcpIdentifier, out var lcp))
                    await SendReplyAsync(lcp, cancellationToken).ConfigureAwait(false);
                return null;
            }

            var data = coordinator.ProcessData(PeerToken, packet.Span);
            foreach (var reply in data.Replies)
                await SendReplyAsync(reply, cancellationToken).ConfigureAwait(false);
            if (data.Ipv4Packet is not null && !HasAssignedSource(data.Ipv4Packet))
                throw new UnauthorizedAccessException("PPP IPv4 source differs from the assigned lease address.");
            return data.Ipv4Packet;
        }
        catch
        {
            coordinator.Dispose();
            Dispose();
            throw;
        }
        finally { Volatile.Write(ref processing, 0); }
    }

    private async ValueTask SendReplyAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        VerifyAssociation();
        await ingress.SendAsync(packet, cancellationToken).ConfigureAwait(false);
        VerifyAssociation();
    }

    /// <summary>Send only a well-formed IPv4 packet addressed to this lease over its attested socket.</summary>
    internal async ValueTask<bool> SendIpv4Async(L2tpPppCoordinator coordinator, ReadOnlyMemory<byte> packet,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(coordinator);
        if (coordinator.LeaseId != LeaseId)
            throw new UnauthorizedAccessException("The PPP coordinator belongs to another lease.");
        if (!HasAssignedAddress(packet.Span, 16)) return false;
        try
        {
            VerifyAssociation();
            if (!coordinator.TrySendIpv4(PeerToken, packet.Span, out var wire))
                throw new UnauthorizedAccessException("PPP IPv4 data is not open for this lease.");
            await SendReplyAsync(wire, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch { coordinator.Dispose(); Dispose(); throw; }
    }

    private bool HasAssignedSource(ReadOnlySpan<byte> packet)
    {
        return HasAssignedAddress(packet, 12);
    }

    private bool HasAssignedAddress(ReadOnlySpan<byte> packet, int addressOffset)
    {
        if (packet.Length is < 20 or > 1500 || packet[0] >> 4 != 4) return false;
        int headerLength = (packet[0] & 0x0f) * 4;
        return headerLength >= 20 && headerLength <= packet.Length &&
            BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) == packet.Length && packet.Slice(addressOffset, 4).SequenceEqual(clientAddress);
    }

    internal async ValueTask<int> ReceiveAsync(Memory<byte> packet, CancellationToken cancellationToken)
    {
        try
        {
            VerifyAssociation();
            int received = await ingress.ReceiveAsync(packet, cancellationToken).ConfigureAwait(false);
            VerifyAssociation();
            if (received > 0 && HostAudit.Log.IsEnabled(System.Diagnostics.Tracing.EventLevel.Verbose,
                    System.Diagnostics.Tracing.EventKeywords.None) &&
                Interlocked.Exchange(ref sampledIpsec2, 1) == 0)
            {
                var socket = ingress.ObserveSocketSecurity();
                HostAudit.Log.L2tpSocketIpsec2Observed(LeaseId.ToString("D"), socket.Error, socket.Secured, socket.Encrypted,
                    socket.MainModeSaId ?? 0, socket.QuickModeSaId ?? 0, socket.NegotiationError ?? 0,
                    socket.LookupContext?.ToString("D") ?? "");
            }
            return received;
        }
        catch
        {
            // A receiver must not resume after an interrupted or unconfirmed
            // association check without establishing a fresh lease.
            Dispose();
            throw;
        }
    }

    internal void UpdateDeadline(DateTimeOffset deadline)
    {
        VerifyAssociation();
        if (deadline <= clock.GetUtcNow()) throw new UnauthorizedAccessException("The renewed L2TP lease is expired.");
        Volatile.Write(ref expiryUtcTicks, deadline.UtcTicks);
    }

    internal void VerifyAssociation()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref closed) != 0, this);
        if (!IsOpen) throw new UnauthorizedAccessException("L2TP lease expired.");
        authorization.Check();
        var assessment = evidence.AssessStrongSwanTransport(binding.Transport);
        var current = assessment.Binding;
        if (current is null)
            throw CorrelationFailure(LeaseId, assessment.Status.ToString());
        if (current.SaContextId != binding.SaContextId || current.Cipher != binding.Cipher)
            throw CorrelationFailure(LeaseId, "BindingChanged");
    }

    private static UnauthorizedAccessException CorrelationFailure(Guid leaseId, string reason)
    {
        // The broker returns a generic error; retain the bounded, non-secret reason in its audit stream.
        HostAudit.Log.Resource("l2tp.ipsec.correlation." + reason, leaseId.ToString("D"), 0);
        return new UnauthorizedAccessException($"Windows IPsec does not confirm the L2TP lease: {reason}.");
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0)
            ingress.Dispose();
    }
}
