using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Kermaria.NativeGateway.Policy;

// The built-in dynamic tunnel callout is the only higher-weight rule in each
// of these two IPsec sublayers that this runtime installs. No raw permit is
// installed. The fallback stays when the daemon or management process exits.
internal static class WindowsSiteTransitGuard
{
    internal sealed record Intent(string OrganizationId, string TunnelId, string ConfigurationSha256,
        string LocalSelector, string RemoteSelector, Guid Provider, Guid Outbound, Guid Inbound);
    internal sealed record Deny(Guid Key, Guid Sublayer, uint Source, uint SourceMask, uint Destination, uint DestinationMask);

    private static readonly Guid ForwardOutboundTunnel = new("a5082e73-8f71-4559-8a9a-101cea04ef87");
    private static readonly Guid InboundTunnel = new("83f299ed-9ff4-4967-aff4-c309f4dab827");
    private const uint HardBlock = 8;
    private const uint DynamicFlags = 0;
    private const uint PersistedFlags = WfpNative.FilterFlagPersistent | HardBlock;
    private const uint NotFoundProvider = 0x80320005, NotFoundFilter = 0x80320003;

    internal static Deny[] Plan(Intent intent)
    {
        if (intent.Provider == Guid.Empty || intent.Outbound == Guid.Empty || intent.Inbound == Guid.Empty ||
            intent.Provider == intent.Outbound || intent.Provider == intent.Inbound || intent.Outbound == intent.Inbound)
            throw new InvalidDataException("Invalid site transit guard identity.");
        var (local, localMask) = Prefix(intent.LocalSelector);
        var (remote, remoteMask) = Prefix(intent.RemoteSelector);
        if ((local & localMask & remoteMask) == (remote & localMask & remoteMask))
            throw new InvalidDataException("Site transit selectors overlap.");
        return [
            new(intent.Outbound, ForwardOutboundTunnel, local, localMask, remote, remoteMask),
            new(intent.Inbound, InboundTunnel, remote, remoteMask, local, localMask)
        ];
    }

    private static (uint Address, uint Mask) Prefix(string selector)
    {
        if (!IPNetwork.TryParse(selector, out var network) || network.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
            network.ToString() != selector || network.PrefixLength is < 8 or > 32)
            throw new InvalidDataException("Site transit guard requires a canonical private IPv4 prefix.");
        uint address = BinaryPrimitives.ReadUInt32BigEndian(network.BaseAddress.GetAddressBytes());
        uint mask = uint.MaxValue << (32 - network.PrefixLength);
        if (!((address & 0xFF000000) == 0x0A000000 ||
              network.PrefixLength >= 12 && (address & 0xFFF00000) == 0xAC100000 ||
              network.PrefixLength >= 16 && (address & 0xFFFF0000) == 0xC0A80000))
            throw new InvalidDataException("Site transit guard is limited to private IPv4.");
        return (address, mask);
    }

    internal static bool Matches(WfpNative.Filter filter, Deny rule, Guid provider, ulong weight, uint flags)
    {
        if (filter.FilterKey != rule.Key || filter.ProviderKey == IntPtr.Zero ||
            Marshal.PtrToStructure<Guid>(filter.ProviderKey) != provider ||
            filter.LayerKey != WfpNative.LayerIpForwardV4 || filter.SublayerKey != rule.Sublayer ||
            filter.Action.Type != WfpNative.ActionBlock || filter.Action.FilterTypeOrCalloutKey != Guid.Empty || filter.Context.RawContext != 0 ||
            (filter.Flags & ~0x40u) != flags || filter.NumFilterConditions != 2 ||
            filter.Weight.Type != WfpNative.DataType.UInt64 || filter.Weight.Data.Pointer == IntPtr.Zero ||
            filter.EffectiveWeight.Type != WfpNative.DataType.UInt64 || filter.EffectiveWeight.Data.Pointer == IntPtr.Zero ||
            unchecked((ulong)Marshal.ReadInt64(filter.Weight.Data.Pointer)) != weight ||
            unchecked((ulong)Marshal.ReadInt64(filter.EffectiveWeight.Data.Pointer)) != weight)
            return false;
        var first = Marshal.PtrToStructure<WfpNative.FilterCondition>(filter.FilterConditions);
        var second = Marshal.PtrToStructure<WfpNative.FilterCondition>(filter.FilterConditions + Marshal.SizeOf<WfpNative.FilterCondition>());
        return ConditionMatches(first, WfpNative.ConditionIpSourceAddress, rule.Source, rule.SourceMask) &&
            ConditionMatches(second, WfpNative.ConditionIpDestinationAddress, rule.Destination, rule.DestinationMask);
    }

    private static bool ConditionMatches(WfpNative.FilterCondition condition, Guid field, uint address, uint mask) =>
        condition.FieldKey == field && condition.MatchType == WfpNative.MatchType.Equal &&
        condition.ConditionValue.Type == WfpNative.DataType.V4AddressMask && condition.ConditionValue.Data.Pointer != IntPtr.Zero &&
        Marshal.PtrToStructure<WfpNative.V4AddressAndMask>(condition.ConditionValue.Data.Pointer) is var prefix &&
        prefix.Address == address && prefix.Mask == mask;

    [SupportedOSPlatform("windows")]
    internal static void Require(Intent intent)
    {
        var rules = Plan(intent);
        using var session = new Session(dynamic: false);
        session.Transaction(() =>
        {
            if (!ReadInstalled(session.Handle, intent, rules)) Install(session.Handle, intent, rules);
        });
    }

    internal static void ValidateReplacement(Intent previous, Intent next)
    {
        _ = Plan(previous);
        _ = Plan(next);
        Guid[] keys = [previous.Provider, previous.Outbound, previous.Inbound, next.Provider, next.Outbound, next.Inbound];
        if (keys.Distinct().Count() != keys.Length)
            throw new InvalidDataException("Replacement site transit guard keys overlap.");
    }

    internal static bool RequiresReplacement(bool previousInstalled, bool nextInstalled)
    {
        // After a crash, the transaction either left the predecessor or committed
        // the successor. Any other observation requires manual review.
        if (previousInstalled == nextInstalled)
            throw new IOException("Site transit guard replacement state is ambiguous.");
        return previousInstalled;
    }

    [SupportedOSPlatform("windows")]
    internal static void ReplaceRetired(Intent previous, Intent next)
    {
        ValidateReplacement(previous, next);
        var oldRules = Plan(previous);
        var newRules = Plan(next);
        using var session = new Session(dynamic: false);
        session.Transaction(() =>
        {
            bool oldInstalled = ReadInstalled(session.Handle, previous, oldRules);
            bool newInstalled = ReadInstalled(session.Handle, next, newRules);
            if (!RequiresReplacement(oldInstalled, newInstalled)) return;
            Install(session.Handle, next, newRules);
            foreach (var rule in oldRules)
                Check(WfpNative.FwpmFilterDeleteByKey0(session.Handle, rule.Key), "Site transit predecessor filter delete");
            Check(WfpNative.FwpmProviderDeleteByKey0(session.Handle, previous.Provider), "Site transit predecessor provider delete");
            if (ReadInstalled(session.Handle, previous, oldRules) || !ReadInstalled(session.Handle, next, newRules))
                throw new IOException("Site transit guard replacement readback failed.");
        });
    }

    [SupportedOSPlatform("windows")]
    private static bool ReadInstalled(IntPtr handle, Intent intent, Deny[] rules)
    {
        uint status = WfpNative.FwpmProviderGetByKey0(handle, intent.Provider, out var memory);
        try
        {
            if (status != NotFoundProvider)
            {
                Check(status, "Site transit provider read");
                VerifyExisting(handle, intent, rules, memory);
                return true;
            }
        }
        finally { if (memory != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref memory); }
        foreach (var rule in rules)
        {
            uint existing = WfpNative.FwpmFilterGetByKey0(handle, rule.Key, out var filter);
            if (filter != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref filter);
            if (existing != NotFoundFilter) throw new IOException("Site transit filter key is already in use.");
        }
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static void Install(IntPtr handle, Intent intent, Deny[] rules)
    {
        using var arena = new Arena();
        var provider = new WfpNative.Provider
        {
            ProviderKey = intent.Provider, DisplayData = new() { Name = arena.String("Kermaria site transit deny") },
            Flags = WfpNative.ProviderFlagPersistent, ProviderData = new() { Size = 16, Data = arena.Value(intent.Provider) }
        };
        Check(WfpNative.FwpmProviderAdd0(handle, in provider, arena.Security), "Site transit provider add");
        VerifyProviderSecurity(handle, intent.Provider);
        foreach (var rule in rules) AddFilter(handle, rule, intent.Provider, 0, PersistedFlags, arena);
    }

    [SupportedOSPlatform("windows")]
    internal static void Inspect(Intent intent)
    {
        using var session = new Session(dynamic: false);
        Inspect(session.Handle, intent, Plan(intent));
    }

    [SupportedOSPlatform("windows")]
    internal static void Inspect(IntPtr handle, Intent intent, Deny[] rules)
    {
        uint status = WfpNative.FwpmProviderGetByKey0(handle, intent.Provider, out var memory);
        try { Check(status, "Site transit provider read"); VerifyExisting(handle, intent, rules, memory); }
        finally { if (memory != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref memory); }
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyExisting(IntPtr handle, Intent intent, Deny[] rules, IntPtr memory)
    {
        var value = Marshal.PtrToStructure<WfpNative.Provider>(memory);
        if (value.ProviderKey != intent.Provider || value.Flags != WfpNative.ProviderFlagPersistent ||
            value.ServiceName != IntPtr.Zero || value.ProviderData.Size != 16 || value.ProviderData.Data == IntPtr.Zero ||
            Marshal.PtrToStructure<Guid>(value.ProviderData.Data) != intent.Provider)
            throw new IOException("Site transit WFP provider identity changed.");
        VerifyProviderSecurity(handle, intent.Provider);
        foreach (var rule in rules) VerifyFilter(handle, rule, intent.Provider, 0, PersistedFlags);
    }

    [SupportedOSPlatform("windows")]
    internal static IDisposable BlockDuringNegotiation(Intent intent)
    {
        Require(intent);
        var session = new Session(dynamic: true);
        try
        {
            using var arena = new Arena();
            Guid layer = Guid.NewGuid();
            var sublayer = new WfpNative.Sublayer
            {
                SublayerKey = layer, Weight = ushort.MaxValue, DisplayData = new() { Name = arena.String("Kermaria site negotiation deny") }
            };
            session.Transaction(() =>
            {
                Check(WfpNative.FwpmSubLayerAdd0(session.Handle, in sublayer, arena.Security), "Site negotiation sublayer add");
                foreach (var rule in Plan(intent))
                    AddFilter(session.Handle, rule with { Key = Guid.NewGuid(), Sublayer = layer }, intent.Provider, ulong.MaxValue, DynamicFlags | HardBlock, arena);
            });
            return session;
        }
        catch { session.Dispose(); throw; }
    }

    [SupportedOSPlatform("windows")]
    internal static void RequireProviderRetired(Guid provider)
    {
        if (provider == Guid.Empty) throw new InvalidDataException("Owned site tunnel provider identity missing.");
        using var session = new Session(dynamic: false);
        uint status = WfpNative.FwpmProviderGetByKey0(session.Handle, provider, out var value);
        if (value != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref value);
        if (status == 0) throw new IOException("Previous site tunnel provider is still present.");
        if (status != NotFoundProvider) Check(status, "Site tunnel provider retirement");
    }

    [SupportedOSPlatform("windows")]
    internal static void RequireProviderPresent(Guid provider)
    {
        if (provider == Guid.Empty) throw new InvalidDataException("Owned site tunnel provider identity missing.");
        using var session = new Session(dynamic: false);
        uint status = WfpNative.FwpmProviderGetByKey0(session.Handle, provider, out var value);
        try
        {
            Check(status, "Site tunnel provider read");
            var actual = Marshal.PtrToStructure<WfpNative.Provider>(value);
            if (actual.ProviderKey != provider || actual.Flags != 0)
                throw new IOException("Site tunnel provider identity changed.");
        }
        finally { if (value != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref value); }
    }

    [SupportedOSPlatform("windows")]
    private static void AddFilter(IntPtr handle, Deny rule, Guid provider, ulong weight, uint flags, Arena arena)
    {
        var filter = new WfpNative.Filter
        {
            FilterKey = rule.Key, DisplayData = new() { Name = arena.String("Kermaria site transit deny") },
            Flags = flags, ProviderKey = arena.Value(provider), LayerKey = WfpNative.LayerIpForwardV4,
            SublayerKey = rule.Sublayer, Weight = new() { Type = WfpNative.DataType.UInt64, Data = new() { Pointer = arena.Value(weight) } },
            NumFilterConditions = 2,
            FilterConditions = arena.Conditions(
                Condition(WfpNative.ConditionIpSourceAddress, rule.Source, rule.SourceMask, arena),
                Condition(WfpNative.ConditionIpDestinationAddress, rule.Destination, rule.DestinationMask, arena)),
            Action = new() { Type = WfpNative.ActionBlock }
        };
        Check(WfpNative.FwpmFilterAdd0(handle, in filter, arena.Security, out _), "Site transit filter add");
        VerifyFilter(handle, rule, provider, weight, flags);
    }

    private static WfpNative.FilterCondition Condition(Guid field, uint address, uint mask, Arena arena) =>
        new() { FieldKey = field, MatchType = WfpNative.MatchType.Equal, ConditionValue = new() {
            Type = WfpNative.DataType.V4AddressMask, Data = new() { Pointer = arena.Value(new WfpNative.V4AddressAndMask { Address = address, Mask = mask }) } } };

    [SupportedOSPlatform("windows")]
    private static void VerifyFilter(IntPtr handle, Deny rule, Guid provider, ulong weight, uint flags)
    {
        Check(WfpNative.FwpmFilterGetByKey0(handle, rule.Key, out var memory), "Site transit filter read");
        try
        {
            if (!Matches(Marshal.PtrToStructure<WfpNative.Filter>(memory), rule, provider, weight, flags))
                throw new IOException("Site transit deny filter changed.");
        }
        finally { WfpNative.FwpmFreeMemory0(ref memory); }
        Check(WfpNative.FwpmFilterGetSecurityInfoByKey0(handle, rule.Key, 7, out _, out _, out _, out _, out var descriptor), "Site transit filter ACL");
        VerifySecurity(descriptor);
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyProviderSecurity(IntPtr handle, Guid provider)
    {
        Check(WfpNative.FwpmProviderGetSecurityInfoByKey0(handle, provider, 7, out _, out _, out _, out _, out var descriptor), "Site transit provider ACL");
        VerifySecurity(descriptor);
    }

    [SupportedOSPlatform("windows")]
    private static void VerifySecurity(IntPtr descriptor)
    {
        try
        {
            int length = GetSecurityDescriptorLength(descriptor);
            if (length is < 20 or > 65536) throw new IOException("Site transit WFP security descriptor missing.");
            var data = new byte[length];
            Marshal.Copy(descriptor, data, 0, length);
            var actual = new RawSecurityDescriptor(data, 0);
            static bool Trusted(SecurityIdentifier? sid) => sid is not null &&
                (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
            if (!Trusted(actual.Owner) || actual.DiscretionaryAcl is not { Count: 2 } ||
                actual.DiscretionaryAcl.Cast<GenericAce>().Any(ace => ace is not CommonAce common ||
                    common.AceQualifier != AceQualifier.AccessAllowed || !Trusted(common.SecurityIdentifier)))
                throw new IOException("Site transit WFP security descriptor changed.");
        }
        finally { if (descriptor != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref descriptor); }
    }

    private static void Check(uint status, string stage)
    {
        if (status != 0) throw new IOException($"{stage}: WFP 0x{status:X8}.");
    }

    [SupportedOSPlatform("windows")]
    private sealed class Session : IDisposable
    {
        internal IntPtr Handle { get; }
        internal Session(bool dynamic)
        {
            using var arena = new Arena();
            var options = new WfpNative.Session { SessionKey = Guid.NewGuid(), Flags = dynamic ? WfpNative.SessionFlagDynamic : 0 };
            Check(WfpNative.FwpmEngineOpen0(null, WfpNative.RpcCAuthnWinnt, IntPtr.Zero, arena.Value(options), out var handle), "Site transit WFP open");
            Handle = handle;
        }
        internal void Transaction(Action action)
        {
            Check(WfpNative.FwpmTransactionBegin0(Handle, 0), "Site transit begin");
            try { action(); Check(WfpNative.FwpmTransactionCommit0(Handle), "Site transit commit"); }
            catch { WfpNative.FwpmTransactionAbort0(Handle); throw; }
        }
        public void Dispose() => Check(WfpNative.FwpmEngineClose0(Handle), "Site transit WFP close");
    }

    private sealed class Arena : IDisposable
    {
        private readonly List<IntPtr> allocations = [];
        private IntPtr descriptor;
        internal IntPtr Security
        {
            get
            {
                if (descriptor == IntPtr.Zero && !ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)", 1, out descriptor, out _))
                    throw new IOException("Site transit WFP security descriptor could not be created.");
                return descriptor;
            }
        }
        internal IntPtr Value<T>(T value) where T : struct
        {
            var memory = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
            allocations.Add(memory);
            Marshal.StructureToPtr(value, memory, false);
            return memory;
        }
        internal IntPtr String(string value)
        {
            var memory = Marshal.StringToHGlobalUni(value);
            allocations.Add(memory);
            return memory;
        }
        internal IntPtr Conditions(WfpNative.FilterCondition left, WfpNative.FilterCondition right)
        {
            int size = Marshal.SizeOf<WfpNative.FilterCondition>();
            var memory = Marshal.AllocHGlobal(size * 2);
            allocations.Add(memory);
            Marshal.StructureToPtr(left, memory, false);
            Marshal.StructureToPtr(right, memory + size, false);
            return memory;
        }
        public void Dispose()
        {
            foreach (var memory in allocations) Marshal.FreeHGlobal(memory);
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
        }
    }

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string value, uint revision, out IntPtr descriptor, out uint size);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr LocalFree(IntPtr memory);
}
