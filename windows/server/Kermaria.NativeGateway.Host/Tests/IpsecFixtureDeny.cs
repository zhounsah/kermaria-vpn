using System.ComponentModel;
using System.Runtime.InteropServices;
using Kermaria.NativeGateway.Policy;

// These narrow fixture-only denies survive the test process, so its termination cannot expose the candidate.
internal sealed class IpsecFixtureDeny : IDisposable
{
    private const uint ClearActionRight = 0x00000008;
    private static readonly Guid InboundTransportV6 = new("634a869f-fc23-4b90-b0c1-bf620a36ae6f");
    private readonly IntPtr engine;
    private readonly Guid sublayer = Guid.NewGuid();
    private readonly List<(Guid Key, Guid Layer, ushort Port)> filters = [];
    private bool candidateMayRun;

    private IpsecFixtureDeny(IntPtr engine) => this.engine = engine;

    internal static IpsecFixtureDeny Open()
    {
        Check(WfpNative.FwpmEngineOpen0(null, WfpNative.RpcCAuthnWinnt, IntPtr.Zero, IntPtr.Zero, out IntPtr handle));
        var guard = new IpsecFixtureDeny(handle);
        try
        {
            guard.Transaction(() =>
            {
                IntPtr name = Marshal.StringToHGlobalUni("Kermaria private-listener fixture deny");
                try
                {
                    var layer = new WfpNative.Sublayer { SublayerKey = guard.sublayer, DisplayData = new() { Name = name },
                        Flags = WfpNative.SublayerFlagPersistent, Weight = ushort.MaxValue };
                    Check(WfpNative.FwpmSubLayerAdd0(handle, in layer, IntPtr.Zero));
                    foreach (var key in new[] { WfpNative.LayerInboundTransportV4, InboundTransportV6 })
                    {
                        guard.Block(key, IpsecPrivateListenerProof.Ike, name);
                        guard.Block(key, IpsecPrivateListenerProof.Nat, name);
                    }
                }
                finally { Marshal.FreeHGlobal(name); }
            });
            Console.WriteLine($"Fixture WFP cleanup receipt {guard.sublayer:D} {string.Join(' ', guard.filters.Select(f => f.Key))}");
            guard.Verify();
            return guard;
        }
        catch { guard.Dispose(); throw; }
    }

    internal void KeepUntilStopped() => candidateMayRun = true;
    internal void ConfirmStopped() => candidateMayRun = false;

    private static WfpNative.FilterCondition[] Conditions(ushort port) =>
    [
        new() { FieldKey = WfpNative.ConditionIpProtocol, ConditionValue = new() { Type = WfpNative.DataType.UInt8, Data = new() { UInt8 = 17 } } },
        new() { FieldKey = WfpNative.ConditionIpLocalPort, ConditionValue = new() { Type = WfpNative.DataType.UInt16, Data = new() { UInt16 = port } } }
    ];

    private void Block(Guid layer, ushort port, IntPtr name)
    {
        var conditions = Conditions(port);
        int size = Marshal.SizeOf<WfpNative.FilterCondition>();
        IntPtr memory = Marshal.AllocHGlobal(size * conditions.Length);
        try
        {
            for (int i = 0; i < conditions.Length; i++) Marshal.StructureToPtr(conditions[i], memory + i * size, false);
            var filter = new WfpNative.Filter
            {
                FilterKey = Guid.NewGuid(), DisplayData = new() { Name = name }, LayerKey = layer, SublayerKey = sublayer,
                Flags = WfpNative.FilterFlagPersistent | ClearActionRight,
                NumFilterConditions = (uint)conditions.Length, FilterConditions = memory, Action = new() { Type = WfpNative.ActionBlock }
            };
            Check(WfpNative.FwpmFilterAdd0(engine, in filter, IntPtr.Zero, out _));
            filters.Add((filter.FilterKey, layer, port));
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    internal void Verify()
    {
        foreach (var entry in filters)
        {
            Check(WfpNative.FwpmFilterGetByKey0(engine, in entry.Key, out IntPtr observed));
            try
            {
                var live = Marshal.PtrToStructure<WfpNative.Filter>(observed);
                var expected = Conditions(entry.Port);
                uint requiredFlags = WfpNative.FilterFlagPersistent | ClearActionRight;
                if (live.LayerKey != entry.Layer || live.SublayerKey != sublayer || live.Action.Type != WfpNative.ActionBlock ||
                    live.NumFilterConditions != expected.Length || (live.Flags & (requiredFlags | 0x20)) != requiredFlags)
                    throw new IOException("The WFP fixture deny did not read back as an enabled hard block.");
                int size = Marshal.SizeOf<WfpNative.FilterCondition>();
                var actual = Enumerable.Range(0, expected.Length).Select(i =>
                    Marshal.PtrToStructure<WfpNative.FilterCondition>(live.FilterConditions + i * size)).ToArray();
                if (expected.Any(test => !actual.Any(value => value.FieldKey == test.FieldKey && value.MatchType == test.MatchType &&
                    value.ConditionValue.Type == test.ConditionValue.Type && value.ConditionValue.Data.UInt32 == test.ConditionValue.Data.UInt32)))
                    throw new IOException("The WFP fixture deny does not cover the requested port.");
            }
            finally { WfpNative.FwpmFreeMemory0(ref observed); }
        }
        if (filters.Count != 4) throw new IOException("The fixture requires both IPv4 and IPv6 denies for each port.");
    }

    private void Transaction(Action body)
    {
        Check(WfpNative.FwpmTransactionBegin0(engine, 0));
        try { body(); Check(WfpNative.FwpmTransactionCommit0(engine)); }
        catch { WfpNative.FwpmTransactionAbort0(engine); throw; }
    }

    private static void Check(uint error)
    {
        if (error != 0) throw new Win32Exception(unchecked((int)error), $"WFP fixture error 0x{error:X8}");
    }

    public void Dispose()
    {
        try
        {
            if (candidateMayRun) throw new IOException("Fixture WFP denies retained because candidate exit was not confirmed.");
            // The add transaction can fail before the new objects exist.
            uint existing = WfpNative.FwpmSubLayerGetByKey0(engine, in sublayer, out IntPtr memory);
            if (existing != 0x80320007)
            {
                Check(existing);
                WfpNative.FwpmFreeMemory0(ref memory);
                Transaction(() =>
                {
                    foreach (var entry in filters) Check(WfpNative.FwpmFilterDeleteByKey0(engine, in entry.Key));
                    Check(WfpNative.FwpmSubLayerDeleteByKey0(engine, in sublayer));
                });
                uint check = WfpNative.FwpmSubLayerGetByKey0(engine, in sublayer, out memory);
                if (check == 0) WfpNative.FwpmFreeMemory0(ref memory);
                if (check != 0x80320007) throw new IOException("Fixture WFP sublayer removal was not confirmed.");
                Console.WriteLine("PASS WFP fixture denies removed after the candidate stopped.");
            }
        }
        finally { Check(WfpNative.FwpmEngineClose0(engine)); }
    }
}
