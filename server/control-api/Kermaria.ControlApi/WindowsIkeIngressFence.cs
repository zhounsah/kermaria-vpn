using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using Kermaria.NativeGateway.Policy;
using Microsoft.Win32.SafeHandles;

// Dynamic denies, owned by the management process. This never grants access
// through Windows Firewall and does not change WAN/NAT configuration.
internal sealed class WindowsIkeIngressFence : SafeHandleZeroOrMinusOneIsInvalid
{
    internal readonly record struct BlockedIpv4Range(uint First, uint Last);

    // Review only: these ranges are not installed as WFP rules by this method.
    // Their union is the complement of the exact authorized peer set.
    internal static BlockedIpv4Range[] PreviewBlockedRanges(IEnumerable<IPAddress> peers)
    {
        ArgumentNullException.ThrowIfNull(peers);
        var addresses = new SortedSet<uint>();
        foreach (var peer in peers)
        {
            if (peer is null || peer.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                peer.Equals(IPAddress.Any) || IPAddress.IsLoopback(peer) || peer.GetAddressBytes()[0] >= 224)
                throw new InvalidDataException("Invalid IKE peer address.");
            if (!addresses.Add(BinaryPrimitives.ReadUInt32BigEndian(peer.GetAddressBytes())))
                throw new InvalidDataException("Duplicate IKE peer address.");
            if (addresses.Count > 64) throw new InvalidDataException("Too many IKE peer addresses.");
        }
        var blocked = new List<BlockedIpv4Range>();
        ulong next = 0;
        foreach (uint address in addresses)
        {
            if (next < address) blocked.Add(new((uint)next, address - 1));
            next = (ulong)address + 1;
        }
        if (next <= uint.MaxValue) blocked.Add(new((uint)next, uint.MaxValue));
        return blocked.ToArray();
    }

    private WindowsIkeIngressFence(IntPtr engine) : base(ownsHandle: true) => SetHandle(engine);
    protected override bool ReleaseHandle() => WfpNative.FwpmEngineClose0(handle) == 0;

    internal static WindowsIkeIngressFence Open(IPAddress local, IPAddress peer, ushort first, ushort second)
    {
        var session = new WfpNative.Session { SessionKey = Guid.NewGuid(), Flags = WfpNative.SessionFlagDynamic };
        IntPtr settings = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.Session>());
        WindowsIkeIngressFence? fence = null;
        bool transaction = false;
        try
        {
            Marshal.StructureToPtr(session, settings, false);
            Check(WfpNative.FwpmEngineOpen0(null, WfpNative.RpcCAuthnWinnt, IntPtr.Zero, settings, out var engine));
            fence = new(engine);
            Check(WfpNative.FwpmTransactionBegin0(engine, 0));
            transaction = true;
            IntPtr name = Marshal.StringToHGlobalUni("Kermaria managed IKE peer deny fence");
            try
            {
                var layer = new WfpNative.Sublayer { SublayerKey = Guid.NewGuid(), DisplayData = new() { Name = name }, Weight = ushort.MaxValue };
                Check(WfpNative.FwpmSubLayerAdd0(engine, in layer, IntPtr.Zero));
                AddDeny(engine, layer.SublayerKey, name, local, peer, first);
                AddDeny(engine, layer.SublayerKey, name, local, peer, second);
            }
            finally { Marshal.FreeHGlobal(name); }
            Check(WfpNative.FwpmTransactionCommit0(engine));
            return fence;
        }
        catch
        {
            if (fence is not null)
            {
                if (transaction) WfpNative.FwpmTransactionAbort0(fence.DangerousGetHandle());
                fence.Dispose();
            }
            throw;
        }
        finally { Marshal.FreeHGlobal(settings); }
    }

    private static void AddDeny(IntPtr engine, Guid layer, IntPtr name, IPAddress local, IPAddress peer, ushort port)
    {
        WfpNative.FilterCondition[] conditions =
        [
            new() { FieldKey = WfpNative.ConditionIpProtocol, ConditionValue = new() { Type = WfpNative.DataType.UInt8, Data = new() { UInt8 = 17 } } },
            Address(WfpNative.ConditionIpLocalAddress, local, WfpNative.MatchType.Equal),
            Address(WfpNative.ConditionIpRemoteAddress, peer, WfpNative.MatchType.NotEqual),
            new() { FieldKey = WfpNative.ConditionIpLocalPort, ConditionValue = new() { Type = WfpNative.DataType.UInt16, Data = new() { UInt16 = port } } },
        ];
        int size = Marshal.SizeOf<WfpNative.FilterCondition>();
        IntPtr memory = Marshal.AllocHGlobal(size * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++) Marshal.StructureToPtr(conditions[i], memory + i * size, false);
            var filter = new WfpNative.Filter
            {
                FilterKey = Guid.NewGuid(), DisplayData = new() { Name = name }, LayerKey = WfpNative.LayerInboundTransportV4,
                SublayerKey = layer, Flags = 8, NumFilterConditions = (uint)conditions.Length, FilterConditions = memory,
                Action = new() { Type = WfpNative.ActionBlock }
            };
            Check(WfpNative.FwpmFilterAdd0(engine, in filter, IntPtr.Zero, out _));
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    private static WfpNative.FilterCondition Address(Guid key, IPAddress address, WfpNative.MatchType match) => new()
    {
        FieldKey = key, MatchType = match,
        ConditionValue = new() { Type = WfpNative.DataType.UInt32, Data = new() { UInt32 = BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes()) } }
    };

    private static void Check(uint error)
    {
        if (error != 0) throw new Win32Exception(unchecked((int)error), $"Unable to enforce the IKE peer WFP fence (0x{error:X8}).");
    }
}
