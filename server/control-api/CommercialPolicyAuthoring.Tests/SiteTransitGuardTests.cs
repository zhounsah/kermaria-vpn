using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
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
        TestRetiredReplacement(binding);
        Console.WriteLine("Site transit ownership fixtures passed. No WFP objects were created.");
    }

    private static void TestRetiredReplacement(WindowsSiteTransitGuard.Intent binding)
    {
        var next = binding with
        {
            TunnelId = "next", ConfigurationSha256 = new('b', 64), RemoteSelector = "10.8.3.0/24",
            Provider = Guid.NewGuid(), Outbound = Guid.NewGuid(), Inbound = Guid.NewGuid()
        };
        var retired = new WindowsLocalIpsecRuntime.SiteTransit(binding);
        var generation = Guid.NewGuid();
        if (OperatingSystem.IsWindows())
        {
            var route = new WindowsSiteRoute.Intent(1, 1, binding.RemoteSelector, "10.8.2.1", 10000, generation);
            var active = new WindowsLocalIpsecRuntime.SiteTransit(binding, generation, route);
            var orphanReceipt = retired with { RouteProof = new(3, 0, 0, 1, 1, 0, 0, 0, 1) };
            MustFail<IOException>(() => active.StageReplacement(next));
            MustFail<IOException>(() => (active with { NativeProvider = null }).StageReplacement(next));
            MustFail<IOException>(() => orphanReceipt.StageReplacement(next));
        }
        MustFail<IOException>(() => (retired with { NativeProvider = generation }).StageReplacement(next));
        MustFail<InvalidDataException>(() => retired.StageReplacement(next with { Inbound = binding.Outbound }));
        var revision = next with { TunnelId = binding.TunnelId, RemoteSelector = binding.RemoteSelector };
        if (retired.MatchesScope(revision.OrganizationId, revision.TunnelId, revision.ConfigurationSha256,
                revision.LocalSelector, revision.RemoteSelector) ||
            retired.StageReplacement(revision).Replacement != revision)
            throw new Exception("A new hash for the same tunnel must replace the retired guard.");
        if (!retired.MatchesScope(binding.OrganizationId, binding.TunnelId, binding.ConfigurationSha256,
                binding.LocalSelector, binding.RemoteSelector) ||
            retired.MatchesScope(next.OrganizationId, next.TunnelId, next.ConfigurationSha256,
                next.LocalSelector, next.RemoteSelector))
            throw new Exception("Retiring a route must retain the preceding guard scope until replacement.");

        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            RespectRequiredConstructorParameters = true
        };
        var legacy = JsonSerializer.SerializeToUtf8Bytes(retired, json);
        using var document = JsonDocument.Parse(legacy);
        if (document.RootElement.TryGetProperty("replacement", out _) ||
            JsonSerializer.Deserialize<WindowsLocalIpsecRuntime.SiteTransit>(legacy, json) != retired)
            throw new Exception("The stable journal must retain the previous wire format.");
        var staged = retired.StageReplacement(next);
        var resumed = JsonSerializer.Deserialize<WindowsLocalIpsecRuntime.SiteTransit>(
            JsonSerializer.SerializeToUtf8Bytes(staged, json), json)!;
        if (resumed != staged || resumed.Deny != binding || resumed.Replacement != next)
            throw new Exception("Interruption must retain both exact guard identities.");
        MustFail<InvalidDataException>(() => resumed.StageReplacement(next));
        MustFail<IOException>(() => (resumed with { NativeProvider = generation }).FinishReplacement(
            (_, _) => throw new Exception("Replacement attempted with a live provider.")));

        bool oldInstalled = true, newInstalled = false;
        MustFail<IOException>(() => resumed.FinishReplacement((_, _) => throw new IOException("Fixture interrupted before WFP commit.")));
        void Complete(WindowsSiteTransitGuard.Intent old, WindowsSiteTransitGuard.Intent proposed)
        {
            if (old != binding || proposed != next) throw new Exception("Replacement changed an attested guard identity.");
            if (WindowsSiteTransitGuard.RequiresReplacement(oldInstalled, newInstalled))
                (oldInstalled, newInstalled) = (false, true);
        }
        _ = resumed.FinishReplacement(Complete); // interruption after WFP commit, before saving the completed journal
        var completed = resumed.FinishReplacement(Complete);
        if (oldInstalled || !newInstalled || completed != new WindowsLocalIpsecRuntime.SiteTransit(next) ||
            !completed.MatchesScope(next.OrganizationId, next.TunnelId, next.ConfigurationSha256, next.LocalSelector, next.RemoteSelector))
            throw new Exception("The successor must become reusable after an interrupted journal update.");
        MustFail<IOException>(() => WindowsSiteTransitGuard.RequiresReplacement(true, true));
        MustFail<IOException>(() => WindowsSiteTransitGuard.RequiresReplacement(false, false));
        Console.WriteLine("Site transit replacement fixtures passed: retirement, interrupted commit, resumed successor and ambiguous state refusal.");
    }

    private static void MustFail<TException>(Action action) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new Exception($"Expected {typeof(TException).Name}.");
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
