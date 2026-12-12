using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Kermaria.NativeGateway.Policy;

public sealed partial class WindowsWfpBackend
{
    private const ushort L2tpPort = 1701;
    private const uint MaximumQueuedDatagrams = 512;

    /// <summary>Open a private Windows L2TP ingress socket protected by WFP.</summary>
    /// <remarks>IPsec association ownership and PPP admission are checked by the caller.</remarks>
    public static ProtectedIpsecUdp OpenL2tpIngress(IPAddress local, IPAddress peer, IServerAuthorization authorization)
    {
        if (!PrivateIpv4(local) || !PrivateIpv4(peer) || local.Equals(peer))
            throw new ArgumentException("A distinct private IPv4 endpoint and peer are required.");
        return OpenProtectedUdp(local, L2tpPort, new IPEndPoint(peer, L2tpPort), authorization, protectEgress: true);
    }

    internal static ProtectedIpsecUdp OpenLoopbackIpsecIngressProbe(ushort senderPort, IServerAuthorization authorization)
    {
        if (senderPort == 0) throw new ArgumentOutOfRangeException(nameof(senderPort));
        return OpenProtectedUdp(IPAddress.Loopback, 0, new IPEndPoint(IPAddress.Loopback, senderPort), authorization, protectEgress: false);
    }

    private static ProtectedIpsecUdp OpenProtectedUdp(IPAddress local, ushort localPort, IPEndPoint peer,
        IServerAuthorization authorization, bool protectEgress)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        authorization.Check();
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        Engine? engine = null;
        try
        {
            // Reserve the port exclusively before adding filters. A conflict
            // must not change the policy of the service that owns it.
            socket.ExclusiveAddressUse = true;
            if (protectEgress) RequireEncryptedUdp(socket);
            socket.Bind(new IPEndPoint(local, localPort));
            socket.Connect(peer);
            var endpoint = (IPEndPoint)socket.LocalEndPoint!;
            engine = new Engine(true);
            var ownedEngine = engine;
            var receipts = ownedEngine.Transaction(() => InstallIpsecIngress(ownedEngine.Handle, endpoint, peer, authorization));
            DiscardBeforeGuard(socket);
            void Verify()
            {
                authorization.Check();
                ownedEngine.Transaction(() =>
                {
                    if (receipts.Any(receipt => !FilterStatus(ownedEngine.Handle, receipt).Matches))
                        throw new UnauthorizedAccessException("The IPsec ingress filter changed.");
                    return true;
                }, readOnly: true);
            }
            Verify();
            return new ProtectedIpsecUdp(socket, ownedEngine, Verify, endpoint, receipts, protectEgress);
        }
        catch
        {
            socket.Dispose();
            engine?.Dispose();
            throw;
        }
    }

    private static WfpFilterReceipt[] InstallIpsecIngress(IntPtr handle, IPEndPoint local, IPEndPoint peer, IServerAuthorization authorization)
    {
        authorization.Check();
        using var arena = new Arena();
        var sublayer = new WfpNative.Sublayer
        {
            SublayerKey = Guid.NewGuid(), DisplayData = arena.Display("Kermaria IPsec UDP ingress"),
            Weight = ushort.MaxValue
        };
        Check(WfpNative.FwpmSubLayerAdd0(handle, in sublayer, arena.SecurityDescriptor()), "IpsecIngressSublayerAdd");

        var protocol = Condition(WfpNative.ConditionIpProtocol, WfpNative.DataType.UInt8, new() { UInt8 = 17 });
        var localAddress = Condition(WfpNative.ConditionIpLocalAddress, WfpNative.DataType.UInt32,
            new() { UInt32 = BinaryPrimitives.ReadUInt32BigEndian(local.Address.GetAddressBytes()) });
        var localPort = Condition(WfpNative.ConditionIpLocalPort, WfpNative.DataType.UInt16,
            new() { UInt16 = (ushort)local.Port });
        var cleartext = Condition(WfpNative.ConditionFlags, WfpNative.DataType.UInt32,
            new() { UInt32 = WfpNative.ConditionFlagIpsecSecured });
        cleartext.MatchType = WfpNative.MatchType.FlagsNoneSet;
        var otherAddress = Condition(WfpNative.ConditionIpRemoteAddress, WfpNative.DataType.UInt32,
            new() { UInt32 = BinaryPrimitives.ReadUInt32BigEndian(peer.Address.GetAddressBytes()) });
        otherAddress.MatchType = WfpNative.MatchType.NotEqual;
        var otherPort = Condition(WfpNative.ConditionIpRemotePort, WfpNative.DataType.UInt16,
            new() { UInt16 = (ushort)peer.Port });
        otherPort.MatchType = WfpNative.MatchType.NotEqual;

        var receipts = new List<WfpFilterReceipt>(3);
        foreach (var denied in new[] { cleartext, otherAddress, otherPort })
        {
            WfpNative.FilterCondition[] conditions = [protocol, localAddress, localPort, denied];
            var rule = new WfpNative.Filter
            {
                FilterKey = Guid.NewGuid(), DisplayData = arena.Display("Kermaria IPsec UDP deny"),
                LayerKey = WfpNative.LayerInboundTransportV4, SublayerKey = sublayer.SublayerKey,
                Weight = new() { Type = WfpNative.DataType.UInt64, Data = new() { Pointer = arena.Struct(ulong.MaxValue) } },
                NumFilterConditions = (uint)conditions.Length, FilterConditions = arena.Array(conditions),
                Action = new() { Type = WfpNative.ActionBlock }
            };
            authorization.Check();
            Check(WfpNative.FwpmFilterAdd0(handle, in rule, arena.SecurityDescriptor(), out var id), "IpsecIngressFilterAdd");
            Check(WfpNative.FwpmFilterGetById0(handle, id, out var memory), "IpsecIngressReadBack");
            try
            {
                var actual = Marshal.PtrToStructure<WfpNative.Filter>(memory);
                if (actual.FilterId != id || !EffectiveWeightMatches(actual) ||
                    FingerprintFilter(actual) != FingerprintFilter(rule) || (actual.Flags & 0x20) != 0)
                    throw new InvalidOperationException("The Windows IPsec ingress rule does not match its request.");
                receipts.Add(new(rule.FilterKey, id, FingerprintFilter(actual),
                    SecurityFingerprint(handle, rule.FilterKey, WfpNative.FwpmFilterGetSecurityInfoByKey0)));
            }
            finally { WfpNative.FwpmFreeMemory0(ref memory); }
        }
        return receipts.ToArray();
    }

    private static void DiscardBeforeGuard(Socket socket)
    {
        // Packets that arrived after bind and before the transaction committed
        // must not be delivered to the caller.
        socket.Blocking = false;
        Span<byte> buffer = stackalloc byte[ProtectedIpsecUdp.MaximumPayload];
        try
        {
            for (uint i = 0; i < MaximumQueuedDatagrams; i++)
            {
                try { _ = socket.Receive(buffer, SocketFlags.None); }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.WouldBlock) { return; }
                catch (SocketException error) when (error.SocketErrorCode == SocketError.MessageSize) { }
            }
            throw new IOException("Unable to discard pre-filter UDP datagrams within the startup bound.");
        }
        finally { socket.Blocking = true; }
    }

    private static bool PrivateIpv4(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        return address.GetAddressBytes() is [10, _, _, _] or [172, >= 16 and <= 31, _, _] or [192, 168, _, _];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IpsecSocketSettings
    {
        public int Protocol;
        public uint SecurityFlags;
        public uint IpsecFlags;
        public Guid MainModePolicy;
        public Guid QuickModePolicy;
        public Guid Reserved;
        public ulong Reserved2;
        public uint UserLength;
        public uint DomainLength;
        public uint PasswordLength;
    }

    [DllImport("fwpuclnt.dll", ExactSpelling = true)]
    private static extern int WSASetSocketSecurity(SafeSocketHandle socket, in IpsecSocketSettings settings,
        uint length, IntPtr overlapped, IntPtr completion);

    [DllImport("ws2_32.dll", ExactSpelling = true)]
    private static extern int WSAGetLastError();

    // Use the existing provider's filters. Winsock refuses unencrypted egress;
    // do not request an insecure fallback or instantiate a separate IKE policy.
    internal static void RequireEncryptedUdp(Socket socket)
    {
        var settings = new IpsecSocketSettings
        {
            Protocol = 1,      // SOCKET_SECURITY_PROTOCOL_IPSEC
            SecurityFlags = 1, // SOCKET_SETTINGS_GUARANTEE_ENCRYPTION
            IpsecFlags = 1     // SOCKET_SETTINGS_IPSEC_SKIP_FILTER_INSTANTIATION
        };
        if (WSASetSocketSecurity(socket.SafeHandle, settings, (uint)Marshal.SizeOf<IpsecSocketSettings>(), IntPtr.Zero, IntPtr.Zero) != 0)
            throw new Win32Exception(WSAGetLastError(), "Windows did not configure encrypted UDP egress.");
    }
}

public sealed class ProtectedIpsecUdp : IDisposable
{
    internal const int MaximumPayload = 4096;
    private readonly Socket socket;
    private readonly IDisposable filters;
    private readonly Action verify;
    private readonly object gate = new();
    private readonly bool protectEgress;
    private bool disposed;

    internal ProtectedIpsecUdp(Socket socket, IDisposable filters, Action verify,
        IPEndPoint endpoint, WfpFilterReceipt[] receipts, bool protectEgress)
    {
        this.socket = socket;
        this.filters = filters;
        this.verify = verify;
        this.protectEgress = protectEgress;
        LocalPort = (ushort)endpoint.Port;
        Receipts = Array.AsReadOnly(receipts);
    }

    public ushort LocalPort { get; }
    internal IReadOnlyList<WfpFilterReceipt> Receipts { get; }

    public SocketIpsec2Observation ObserveSocketSecurity()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            verify();
            var observation = SocketIpsec2.Read(socket);
            verify();
            return observation;
        }
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (destination.Length is < 1 or > MaximumPayload) throw new ArgumentOutOfRangeException(nameof(destination));
        lock (gate) { ObjectDisposedException.ThrowIf(disposed, this); verify(); }
        int length = await socket.ReceiveAsync(destination, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        lock (gate) { ObjectDisposedException.ThrowIf(disposed, this); verify(); }
        return length;
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        if (!protectEgress) throw new InvalidOperationException("Encrypted egress is unavailable on this socket.");
        if (packet.Length is < 1 or > MaximumPayload) throw new ArgumentOutOfRangeException(nameof(packet));
        lock (gate) { ObjectDisposedException.ThrowIf(disposed, this); verify(); }
        if (await socket.SendAsync(packet, SocketFlags.None, cancellationToken).ConfigureAwait(false) != packet.Length)
            throw new IOException("The full protected UDP datagram was not accepted by Windows.");
        lock (gate) { ObjectDisposedException.ThrowIf(disposed, this); verify(); }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            disposed = true;
            socket.Dispose();
            filters.Dispose();
        }
    }
}
