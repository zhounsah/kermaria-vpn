using System.Runtime.InteropServices;
using Kermaria.NativeGateway.Policy;

internal static class SiteTransitGuardTests
{
    internal static void Run()
    {
        var binding = new WindowsSiteTransitGuard.Intent("fixture", "tunnel", new string('a', 64),
            "10.8.1.0/24", "10.8.2.0/24", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var rules = WindowsSiteTransitGuard.Plan(binding);
        if (rules.Length != 2 || rules[0].Key != binding.Outbound || rules[1].Key != binding.Inbound ||
            rules[0].Source != rules[1].Destination || rules[0].Destination != rules[1].Source ||
            rules[0].Sublayer == rules[1].Sublayer || rules[0].SourceMask != 0xFFFFFF00)
            throw new Exception("Transit closure requires both directions without widening signed selectors.");
        Refused(binding with { RemoteSelector = "10.8.1.128/25" });
        Refused(binding with { RemoteSelector = "0.0.0.0/0" });
        Refused(binding with { LocalSelector = "8.8.8.0/24" });
        Refused(binding with { Inbound = binding.Outbound });

        var rule = rules[0];
        int size = Marshal.SizeOf<WfpNative.FilterCondition>();
        IntPtr conditions = Marshal.AllocHGlobal(size * 2);
        IntPtr source = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.V4AddressAndMask>());
        IntPtr destination = Marshal.AllocHGlobal(Marshal.SizeOf<WfpNative.V4AddressAndMask>());
        IntPtr provider = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
        IntPtr weight = Marshal.AllocHGlobal(sizeof(ulong));
        try
        {
            Marshal.StructureToPtr(binding.Provider, provider, false);
            Marshal.WriteInt64(weight, 0);
            Marshal.StructureToPtr(new WfpNative.V4AddressAndMask { Address = rule.Source, Mask = rule.SourceMask }, source, false);
            Marshal.StructureToPtr(new WfpNative.V4AddressAndMask { Address = rule.Destination, Mask = rule.DestinationMask }, destination, false);
            Put(conditions, WfpNative.ConditionIpSourceAddress, source);
            Put(conditions + size, WfpNative.ConditionIpDestinationAddress, destination);
            var value = new WfpNative.Value { Type = WfpNative.DataType.UInt64, Data = new() { Pointer = weight } };
            const uint flags = 9;
            var filter = new WfpNative.Filter
            {
                FilterKey = rule.Key, ProviderKey = provider, Flags = flags,
                SublayerKey = rule.Sublayer, LayerKey = WfpNative.LayerIpForwardV4,
                Action = new() { Type = WfpNative.ActionBlock }, Weight = value, EffectiveWeight = value,
                NumFilterConditions = 2, FilterConditions = conditions
            };
            if (!WindowsSiteTransitGuard.Matches(filter, rule, binding.Provider, 0, flags))
                throw new Exception("Exact owned guard was not attested.");
            var altered = filter;
            altered.Action.Type = WfpNative.ActionPermit;
            MustRefuse(altered);
            altered = filter;
            altered.Flags |= 0x20;
            MustRefuse(altered);
            altered = filter;
            altered.FilterKey = Guid.NewGuid();
            MustRefuse(altered);
            Marshal.WriteInt64(weight, 1);
            MustRefuse(filter);
            Marshal.WriteInt64(weight, 0);
            Marshal.StructureToPtr(new WfpNative.V4AddressAndMask { Address = rule.Source, Mask = 0xFFFF0000 }, source, false);
            MustRefuse(filter);

            void MustRefuse(WfpNative.Filter actual)
            {
                if (WindowsSiteTransitGuard.Matches(actual, rule, binding.Provider, 0, flags))
                    throw new Exception("An altered filter was treated as owned.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(conditions); Marshal.FreeHGlobal(source); Marshal.FreeHGlobal(destination);
            Marshal.FreeHGlobal(provider); Marshal.FreeHGlobal(weight);
        }
        Console.WriteLine("Site transit ownership fixtures passed. No WFP objects were created.");
    }

    private static void Put(IntPtr address, Guid field, IntPtr prefix) =>
        Marshal.StructureToPtr(new WfpNative.FilterCondition { FieldKey = field, MatchType = WfpNative.MatchType.Equal,
            ConditionValue = new() { Type = WfpNative.DataType.V4AddressMask, Data = new() { Pointer = prefix } } }, address, false);

    private static void Refused(WindowsSiteTransitGuard.Intent intent)
    {
        try { _ = WindowsSiteTransitGuard.Plan(intent); }
        catch (InvalidDataException) { return; }
        throw new Exception("Invalid site transit scope was accepted.");
    }
}
