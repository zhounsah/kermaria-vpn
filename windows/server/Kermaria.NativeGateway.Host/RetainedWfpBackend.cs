using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.NativeGateway.Policy;

namespace Kermaria.NativeGateway.Host;

// Adaptation locale du backend qualifié : réutilise les types/ABI/plan Policy, sans modifier son scope.
// Le factory de reprise n'accepte que le reçu privé durable, jamais une découverte par nom.
/// <summary>Objets persistants explicitement possédés ; Dispose ferme le moteur mais conserve la baseline.</summary>
internal sealed class RetainedWfpBackend : IDisposable
{
    private readonly NativePolicyPlan plan;
    private readonly Engine engine;
    private readonly object gate = new();
    private readonly List<HostWfpPermit> permits = [];
    private bool disposed;
    private readonly WfpBaselineReceipt receipt;
    public WfpBaselineReceipt Receipt => Snapshot(receipt);
    private RetainedWfpBackend(NativePolicyPlan plan, Engine engine, WfpBaselineReceipt receipt)
    { this.plan = plan; this.engine = engine; this.receipt = Snapshot(receipt); }

    public static RetainedWfpBackend CreateBaseline(NativePolicyPlan plan, Guid provider, Guid sublayer,
        IServerAuthorization authorization, bool blockPppIpv6)
    {
        ArgumentNullException.ThrowIfNull(plan); ArgumentNullException.ThrowIfNull(authorization);
        if (provider == Guid.Empty || sublayer == Guid.Empty || provider == sublayer) throw new ArgumentException("GUID dédiés distincts requis.");
        authorization.Check();
        var engine = new Engine(false);
        try
        {
            var receipt = engine.Transaction(() =>
            {
                RefuseExisting(engine.Handle, provider, WfpNative.FwpmProviderGetByKey0, 0x80320005);
                RefuseExisting(engine.Handle, sublayer, WfpNative.FwpmSubLayerGetByKey0, 0x80320007);
                using var arena = new Arena();
                var marker = arena.Blob(Encoding.UTF8.GetBytes("Kermaria.NativeGateway.Policy/v1/" + Guid.NewGuid().ToString("D")));
                var p = new WfpNative.Provider { ProviderKey = provider, DisplayData = arena.Display("Kermaria VPN — native deny"), Flags = WfpNative.ProviderFlagPersistent, ProviderData = marker };
                authorization.Check(); Check(WfpNative.FwpmProviderAdd0(engine.Handle, in p, arena.SecurityDescriptor()), "ProviderAdd");
                var s = new WfpNative.Sublayer { SublayerKey = sublayer, DisplayData = arena.Display("Kermaria VPN — native policy"), Flags = WfpNative.SublayerFlagPersistent, ProviderKey = arena.Struct(provider), ProviderData = marker, Weight = ushort.MaxValue };
                Check(WfpNative.FwpmSubLayerAdd0(engine.Handle, in s, arena.SecurityDescriptor()), "SubLayerAdd");
                var filters = new List<WfpFilterReceipt>();
                foreach (var rule in plan.Baseline) { authorization.Check(); filters.Add(AddFilter(engine.Handle, provider, sublayer, rule, true)); }
                if (blockPppIpv6)
                {
                    filters.Add(AddPppIpv6Deny(engine.Handle, provider, sublayer, new Guid("f52032cb-991c-46e7-971d-2601459a91ca")));
                    filters.Add(AddPppIpv6Deny(engine.Handle, provider, sublayer, new Guid("a3b3ab6b-3564-488c-9117-f34e82142763")));
                }
                var result = new WfpBaselineReceipt(provider, sublayer, ReadProviderFingerprint(engine.Handle, provider)!, ReadSublayerFingerprint(engine.Handle, sublayer)!, filters.ToArray());
                authorization.Check(); return result;
            });
            HostAudit.Log.Resource("baseline.commit", provider.ToString("D"), receipt.Filters.Length);
            return new(plan, engine, receipt);
        }
        catch { engine.Dispose(); throw; }
    }

    public HostWfpPermit Permit(NativePeerBinding binding, IEnumerable<Ipv4Prefix> allowed, Ipv4Prefix controlAddress, ushort controlPort, IServerPeerAuthorization authorization, TimeSpan lifetime, CancellationToken cancellationToken = default)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            binding.Check(authorization);
            var rules = plan.BuildClientPermit(binding.Client, allowed, controlAddress, controlPort, binding.InterfaceLuid);
            return InstallDynamic(binding, rules, authorization, lifetime, cancellationToken);
        }
    }

    public HostWfpPermit Bootstrap(NativePeerBinding binding, Ipv4Prefix nativeGateway, ushort controlPort, IServerBootstrapAuthorization authorization, TimeSpan lifetime, CancellationToken cancellationToken = default)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (lifetime > TimeSpan.FromMinutes(1)) throw new ArgumentOutOfRangeException(nameof(lifetime));
            binding.Check(authorization);
            return InstallDynamic(binding, plan.BuildBootstrap(binding.Client, nativeGateway, controlPort, binding.InterfaceLuid), authorization, lifetime, cancellationToken);
        }
    }

    private HostWfpPermit InstallDynamic(NativePeerBinding binding, IReadOnlyList<PolicyRule> rules, IServerPeerAuthorization authorization, TimeSpan lifetime, CancellationToken cancellationToken)
    {
            WfpFilterReceipt[] receipts = [];
            var lease = HostPolicyLease.Open(binding, authorization, lifetime, () =>
            {
                var dynamicEngine = new Engine(true);
                try
                {
                    receipts = dynamicEngine.Transaction(() =>
                    {
                        RequireBaseline(dynamicEngine.Handle, Receipt);
                        var created = new List<WfpFilterReceipt>();
                        foreach (var rule in rules) { binding.Check(authorization); created.Add(AddFilter(dynamicEngine.Handle, Receipt.Provider, Receipt.Sublayer, rule, false)); }
                        binding.Check(authorization); return created.ToArray();
                    });
                    HostAudit.Log.Resource("permit.commit", Receipt.Sublayer.ToString("D"), receipts.Length);
                    return dynamicEngine;
                }
                catch { dynamicEngine.Dispose(); throw; }
            }, cancellationToken);
            var permit = new HostWfpPermit(lease, receipts);
            permits.Add(permit); return permit;
    }

    internal static RetainedWfpBackend AttachExisting(NativePolicyPlan plan, WfpBaselineReceipt receipt, IServerAuthorization authorization)
    {
        receipt = Snapshot(receipt); ValidateReceipt(receipt); authorization.Check();
        var engine = new Engine(false);
        try { engine.Transaction(() => { RequireBaseline(engine.Handle, receipt); authorization.Check(); return 0; }, true); return new(plan, engine, receipt); }
        catch { engine.Dispose(); throw; }
    }

    public WfpPolicyStatus ReadStatus() => Inspect(Receipt);
    public static WfpPolicyStatus Inspect(WfpBaselineReceipt receipt)
    {
        receipt = Snapshot(receipt); ValidateReceipt(receipt);
        using var e = new Engine(false);
        return e.Transaction(() => Status(e.Handle, receipt), true);
    }
    public static WfpObjectStatus[] InspectFilters(IEnumerable<WfpFilterReceipt> filters)
    {
        using var e = new Engine(false);
        var copy = filters.ToArray();
        return e.Transaction(() => copy.Select(f => FilterStatus(e.Handle, f)).ToArray(), true);
    }
    /// <summary>Ne purge que le reçu complet fourni. Toute collision ou référence inconnue annule l'opération.</summary>
    public static void PurgeBaseline(WfpBaselineReceipt receipt, IServerAuthorization authorization)
    {
        receipt = Snapshot(receipt); ValidateReceipt(receipt); authorization.Check();
        using var e = new Engine(false);
        e.Transaction(() =>
        {
            RequireBaseline(e.Handle, receipt);
            foreach (var f in receipt.Filters) { authorization.Check(); Check(WfpNative.FwpmFilterDeleteByKey0(e.Handle, f.Key), "FilterDelete"); }
            Check(WfpNative.FwpmSubLayerDeleteByKey0(e.Handle, receipt.Sublayer), "SubLayerDelete");
            Check(WfpNative.FwpmProviderDeleteByKey0(e.Handle, receipt.Provider), "ProviderDelete");
            authorization.Check(); return 0;
        });
    }
    public void Dispose()
    {
        lock (gate)
        {
            if (disposed) return;
            var errors = new List<Exception>();
            foreach (var permit in permits) try { permit.Dispose(); } catch (Exception error) { errors.Add(error); }
            try { engine.Dispose(); } catch (Exception error) { errors.Add(error); }
            disposed = true;
            if (errors.Count != 0) throw new AggregateException(errors);
        }
    }

    // SDK fwpmu.h : IPv6 packet layers support INTERFACE_TYPE/FWP_UINT32. Only PPP(23), never Wintun(53)/physical.
    private static WfpFilterReceipt AddPppIpv6Deny(IntPtr handle, Guid provider, Guid sublayer, Guid layer)
    {
        using var arena = new Arena();
        var condition = Condition(new Guid("daf8cd14-e09e-4c93-a5ae-c5c13b73ffca"), WfpNative.DataType.UInt32, new() { UInt32 = 23 });
        var filter = new WfpNative.Filter
        {
            FilterKey = Guid.NewGuid(), DisplayData = arena.Display("Kermaria native PPP IPv6 deny"), Flags = WfpNative.FilterFlagPersistent,
            ProviderKey = arena.Struct(provider), ProviderData = arena.Blob(Guid.NewGuid().ToByteArray()), LayerKey = layer, SublayerKey = sublayer,
            Weight = new() { Type = WfpNative.DataType.UInt64, Data = new() { Pointer = arena.Struct(0x1000000000000000UL) } },
            NumFilterConditions = 1, FilterConditions = arena.Array(new[] { condition }), Action = new() { Type = WfpNative.ActionBlock }
        };
        Check(WfpNative.FwpmFilterAdd0(handle, in filter, arena.SecurityDescriptor(), out ulong id), "PPP IPv6 FilterAdd");
        Check(WfpNative.FwpmFilterGetById0(handle, id, out var memory), "PPP IPv6 FilterGet");
        try
        {
            var actual = Marshal.PtrToStructure<WfpNative.Filter>(memory);
            if (actual.FilterId != id || !EffectiveWeightMatches(actual) || FingerprintFilter(actual) != FingerprintFilter(filter)) throw new InvalidOperationException("PPP IPv6 roundtrip refusé.");
            return new(filter.FilterKey, id, FingerprintFilter(actual), SecurityFingerprint(handle, filter.FilterKey, WfpNative.FwpmFilterGetSecurityInfoByKey0));
        }
        finally { WfpNative.FwpmFreeMemory0(ref memory); }
    }
    private delegate uint Getter(IntPtr engine, in Guid key, out IntPtr value);
    private static void RefuseExisting(IntPtr engine, Guid key, Getter get, uint notFound)
    {
        uint code = get(engine, in key, out var memory);
        try { if (code == 0) throw new InvalidOperationException("Collision WFP : objet existant, aucune adoption."); if (code != notFound) Check(code, "Get collision"); }
        finally { if (memory != IntPtr.Zero) WfpNative.FwpmFreeMemory0(ref memory); }
    }
    private static WfpBaselineReceipt Snapshot(WfpBaselineReceipt receipt) { ArgumentNullException.ThrowIfNull(receipt); return receipt with { Filters = receipt.Filters?.ToArray() ?? throw new ArgumentException("Filtres absents.") }; }
    private static void ValidateReceipt(WfpBaselineReceipt r)
    {
        ArgumentNullException.ThrowIfNull(r);
        if (r.Provider == Guid.Empty || r.Sublayer == Guid.Empty || r.Filters is null || r.Filters.Length == 0 || r.Filters.Any(f => f.Key == Guid.Empty || f.Id == 0 || string.IsNullOrEmpty(f.Fingerprint)) || r.Filters.Select(f => f.Key).Distinct().Count() != r.Filters.Length)
            throw new ArgumentException("Reçu WFP incomplet.");
    }
    private static WfpPolicyStatus Status(IntPtr handle, WfpBaselineReceipt receipt)
    {
        var provider = ReadProviderFingerprint(handle, receipt.Provider);
        var sublayer = ReadSublayerFingerprint(handle, receipt.Sublayer);
        return new(provider == receipt.ProviderFingerprint, sublayer == receipt.SublayerFingerprint, receipt.Filters.Select(f => FilterStatus(handle, f)).ToArray(), provider is not null, sublayer is not null);
    }
    private static void RequireBaseline(IntPtr handle, WfpBaselineReceipt receipt)
    { if (!Status(handle, receipt).BaselineIntact) throw new InvalidOperationException("Baseline WFP absente, désactivée ou modifiée ; permission/purge refusée."); }
    private static WfpObjectStatus FilterStatus(IntPtr handle, WfpFilterReceipt receipt)
    {
        uint code = WfpNative.FwpmFilterGetByKey0(handle, receipt.Key, out var memory);
        if (code == 0x80320003) return new(receipt.Key, false, false);
        Check(code, "FilterGet");
        try { var filter = Marshal.PtrToStructure<WfpNative.Filter>(memory); return new(receipt.Key, true, filter.FilterId == receipt.Id && FingerprintFilter(filter) == receipt.Fingerprint && SecurityFingerprint(handle, receipt.Key, WfpNative.FwpmFilterGetSecurityInfoByKey0) == receipt.SecurityFingerprint && EffectiveWeightMatches(filter) && (filter.Flags & 0x20) == 0); }
        finally { WfpNative.FwpmFreeMemory0(ref memory); }
    }
    private static string? ReadProviderFingerprint(IntPtr handle, Guid key)
    {
        uint code = WfpNative.FwpmProviderGetByKey0(handle, in key, out var memory);
        if (code == 0x80320005) return null;
        Check(code, "ProviderGet");
        try { var p = Marshal.PtrToStructure<WfpNative.Provider>(memory); return Hash(new { p.ProviderKey, p.Flags, Name = Text(p.DisplayData.Name), Description = Text(p.DisplayData.Description), Data = Blob(p.ProviderData), Security = SecurityFingerprint(handle, key, WfpNative.FwpmProviderGetSecurityInfoByKey0), Service = Text(p.ServiceName) }); }
        finally { WfpNative.FwpmFreeMemory0(ref memory); }
    }
    private static string? ReadSublayerFingerprint(IntPtr handle, Guid key)
    {
        uint code = WfpNative.FwpmSubLayerGetByKey0(handle, in key, out var memory);
        if (code == 0x80320007) return null;
        Check(code, "SubLayerGet");
        try { var s = Marshal.PtrToStructure<WfpNative.Sublayer>(memory); return Hash(new { s.SublayerKey, s.Flags, s.Weight, Provider = GuidAt(s.ProviderKey), Name = Text(s.DisplayData.Name), Description = Text(s.DisplayData.Description), Data = Blob(s.ProviderData), Security = SecurityFingerprint(handle, key, WfpNative.FwpmSubLayerGetSecurityInfoByKey0) }); }
        finally { WfpNative.FwpmFreeMemory0(ref memory); }
    }
    private static WfpFilterReceipt AddFilter(IntPtr handle, Guid provider, Guid sublayer, PolicyRule rule, bool persistent)
    {
        if (rule.Permit == persistent || (rule.Permit && rule.InterfaceLuid is null or 0)) throw new ArgumentException("Type/lifetime ou interface de règle refusés.");
        using var arena = new Arena();
        var conditions = new List<WfpNative.FilterCondition>();
        foreach (var address in rule.Addresses)
        {
            Guid field = address.Field switch { MatchField.Source when rule.Layer == PolicyLayer.Forward => WfpNative.ConditionIpSourceAddress, MatchField.Destination when rule.Layer == PolicyLayer.Forward => WfpNative.ConditionIpDestinationAddress, MatchField.Remote when rule.Layer == PolicyLayer.InboundTransport => WfpNative.ConditionIpRemoteAddress, MatchField.Local when rule.Layer == PolicyLayer.InboundTransport => WfpNative.ConditionIpLocalAddress, _ => throw new ArgumentException("Adresse incompatible avec la couche.") };
            conditions.Add(Condition(field, WfpNative.DataType.V4AddressMask, new() { Pointer = arena.Struct(new WfpNative.V4AddressAndMask { Address = address.Prefix.Network, Mask = address.Prefix.Mask }) }));
        }
        if (rule.Protocol.HasValue) conditions.Add(Condition(WfpNative.ConditionIpProtocol, WfpNative.DataType.UInt8, new() { UInt8 = rule.Protocol.Value }));
        if (rule.LocalPort.HasValue) conditions.Add(Condition(WfpNative.ConditionIpLocalPort, WfpNative.DataType.UInt16, new() { UInt16 = rule.LocalPort.Value }));
        if (rule.IcmpType.HasValue) conditions.Add(Condition(WfpNative.ConditionIcmpType, WfpNative.DataType.UInt16, new() { UInt16 = rule.IcmpType.Value }));
        if (rule.InterfaceLuid is ulong luid)
        {
            Check(ConvertInterfaceLuidToIndex(in luid, out uint index), "LuidToIndex");
            Check(ConvertInterfaceIndexToLuid(index, out ulong observed), "IndexToLuid");
            if (observed != luid || index == 0) throw new InvalidOperationException("Identité interface modifiée.");
            if (rule.Layer == PolicyLayer.Forward && !rule.InterfaceIsDestination)
                conditions.Add(Condition(WfpNative.ConditionSourceInterfaceIndex, WfpNative.DataType.UInt32, new() { UInt32 = index }));
            else
                conditions.Add(Condition(rule.Layer == PolicyLayer.Forward ? WfpNative.ConditionIpForwardInterface : WfpNative.ConditionIpLocalInterface, WfpNative.DataType.UInt64, new() { Pointer = arena.Struct(luid) }));
        }
        if (conditions.Count == 0 || conditions.Select(c => c.FieldKey).Distinct().Count() != conditions.Count) throw new ArgumentException("Conditions vides/dupliquées refusées.");
        var filter = new WfpNative.Filter
        {
            FilterKey = Guid.NewGuid(), DisplayData = arena.Display(rule.Permit ? "Kermaria native permit" : "Kermaria native deny"), Flags = persistent ? WfpNative.FilterFlagPersistent : 0,
            ProviderKey = arena.Struct(provider), ProviderData = arena.Blob(Guid.NewGuid().ToByteArray()), LayerKey = rule.Layer == PolicyLayer.Forward ? WfpNative.LayerIpForwardV4 : WfpNative.LayerInboundTransportV4, SublayerKey = sublayer,
            Weight = new() { Type = WfpNative.DataType.UInt64, Data = new() { Pointer = arena.Struct(rule.Permit ? 0xF000000000000000UL : 0x1000000000000000UL) } },
            NumFilterConditions = (uint)conditions.Count, FilterConditions = arena.Array(conditions.ToArray()), Action = new() { Type = rule.Permit ? WfpNative.ActionPermit : WfpNative.ActionBlock }
        };
        Check(WfpNative.FwpmFilterAdd0(handle, in filter, arena.SecurityDescriptor(), out var id), "FilterAdd");
        Check(WfpNative.FwpmFilterGetById0(handle, id, out var memory), "FilterGet roundtrip");
        try
        {
            var actual = Marshal.PtrToStructure<WfpNative.Filter>(memory);
            if (actual.FilterKey != filter.FilterKey || actual.FilterId != id || !EffectiveWeightMatches(actual) || FingerprintFilter(actual) != FingerprintFilter(filter)) throw new InvalidOperationException("Roundtrip ABI/règle WFP non conforme. Expected=" + DescribeFilter(filter) + ";Observed=" + DescribeFilter(actual) + ";Weight=" + Value(actual.EffectiveWeight.Type, actual.EffectiveWeight.Data));
            HostAudit.Log.Resource(persistent ? "deny.staged" : "permit.staged", filter.FilterKey.ToString("D"), unchecked((long)id));
            return new(filter.FilterKey, id, FingerprintFilter(actual), SecurityFingerprint(handle, filter.FilterKey, WfpNative.FwpmFilterGetSecurityInfoByKey0));
        }
        finally { WfpNative.FwpmFreeMemory0(ref memory); }
    }
    private static WfpNative.FilterCondition Condition(Guid field, WfpNative.DataType type, WfpNative.ValueUnion data) => new() { FieldKey = field, MatchType = WfpNative.MatchType.Equal, ConditionValue = new() { Type = type, Data = data } };
    private static string FingerprintFilter(WfpNative.Filter f) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(DescribeFilter(f))));
    private static string DescribeFilter(WfpNative.Filter f)
    {
        if (f.NumFilterConditions > 32) throw new InvalidOperationException("Nombre de conditions inattendu.");
        var conditions = new List<object>();
        for (int i = 0; i < f.NumFilterConditions; i++)
        {
            var c = Marshal.PtrToStructure<WfpNative.FilterCondition>(f.FilterConditions + i * Marshal.SizeOf<WfpNative.FilterCondition>());
            conditions.Add(new { c.FieldKey, c.MatchType, Type = c.ConditionValue.Type, Value = Value(c.ConditionValue.Type, c.ConditionValue.Data) });
        }
        return JsonSerializer.Serialize(new { f.FilterKey, Flags = f.Flags & ~0x40u, Provider = GuidAt(f.ProviderKey), Data = Blob(f.ProviderData), Name = Text(f.DisplayData.Name), Description = Text(f.DisplayData.Description), f.LayerKey, f.SublayerKey, WeightType = f.Weight.Type, Weight = Value(f.Weight.Type, f.Weight.Data), Conditions = conditions.Select(c => JsonSerializer.Serialize(c)).OrderBy(c => c, StringComparer.Ordinal).ToArray(), Action = f.Action.Type, ActionKey = f.Action.FilterTypeOrCalloutKey, Context = (f.Flags & WfpNative.FilterFlagHasProviderContext) != 0 ? f.Context.ProviderContextKey.ToString("D") : f.Context.RawContext.ToString(), Reserved = f.Reserved != IntPtr.Zero });
    }
    private static string Value(WfpNative.DataType type, WfpNative.ValueUnion value) => type switch
    {
        WfpNative.DataType.Empty => "empty", WfpNative.DataType.UInt8 => value.UInt8.ToString(), WfpNative.DataType.UInt16 => value.UInt16.ToString(), WfpNative.DataType.UInt32 => value.UInt32.ToString(),
        WfpNative.DataType.UInt64 when value.Pointer != IntPtr.Zero => unchecked((ulong)Marshal.ReadInt64(value.Pointer)).ToString(),
        WfpNative.DataType.V4AddressMask when value.Pointer != IntPtr.Zero => Marshal.PtrToStructure<WfpNative.V4AddressAndMask>(value.Pointer) is var mask ? $"{mask.Address}/{mask.Mask}" : throw new InvalidOperationException(),
        _ => throw new InvalidOperationException("Type WFP inattendu.")
    };
    private static bool EffectiveWeightMatches(WfpNative.Filter filter) => filter.Weight.Type == WfpNative.DataType.UInt64 && filter.EffectiveWeight.Type == WfpNative.DataType.UInt64 && Value(filter.Weight.Type, filter.Weight.Data) == Value(filter.EffectiveWeight.Type, filter.EffectiveWeight.Data);
    private delegate uint SecurityGetter(IntPtr handle, in Guid key, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    private static string SecurityFingerprint(IntPtr handle, Guid key, SecurityGetter get)
    {
        Check(get(handle, in key, 7, out _, out _, out _, out _, out var descriptor), "GetSecurityInfo");
        try
        {
            uint length = GetSecurityDescriptorLength(descriptor);
            if (length == 0 || length > 65536) throw new InvalidOperationException("Descripteur WFP invalide.");
            byte[] bytes = new byte[length]; Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var sd = new System.Security.AccessControl.RawSecurityDescriptor(bytes, 0);
            var owner = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
            var admins = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
            if (sd.Owner != owner || sd.Group != owner || (sd.ControlFlags & System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected) == 0 || sd.DiscretionaryAcl?.Count != 2)
                throw new InvalidOperationException("Propriété ou DACL WFP non privée.");
            var sids = new HashSet<string>();
            foreach (System.Security.AccessControl.GenericAce ace in sd.DiscretionaryAcl)
            {
                if (ace is not System.Security.AccessControl.CommonAce common || common.AceQualifier != System.Security.AccessControl.AceQualifier.AccessAllowed || common.AceFlags != System.Security.AccessControl.AceFlags.None || common.AccessMask == 0 || (common.SecurityIdentifier != owner && common.SecurityIdentifier != admins)) throw new InvalidOperationException("ACE WFP inconnue.");
                sids.Add(common.SecurityIdentifier.Value);
            }
            if (sids.Count != 2) throw new InvalidOperationException("DACL WFP dupliquée.");
            return Hash(sd.GetSddlForm(System.Security.AccessControl.AccessControlSections.Owner | System.Security.AccessControl.AccessControlSections.Group | System.Security.AccessControl.AccessControlSections.Access));
        }
        finally { WfpNative.FwpmFreeMemory0(ref descriptor); }
    }
    [DllImport("advapi32.dll", ExactSpelling = true)] private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    private static Guid? GuidAt(IntPtr pointer) => pointer == IntPtr.Zero ? null : Marshal.PtrToStructure<Guid>(pointer);
    private static string? Text(IntPtr pointer) => pointer == IntPtr.Zero ? null : Marshal.PtrToStringUni(pointer);
    private static string Blob(WfpNative.ByteBlob blob)
    {
        if (blob.Size > 1024 || (blob.Size != 0 && blob.Data == IntPtr.Zero)) throw new InvalidOperationException("Blob WFP invalide.");
        byte[] bytes = new byte[blob.Size]; if (bytes.Length != 0) Marshal.Copy(blob.Data, bytes, 0, bytes.Length); return Convert.ToHexString(bytes);
    }
    private static string Hash(object value) => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(value)));
    private static void Check(uint code, string operation) { if (code != 0) { HostAudit.Log.Failure(operation, code); throw new WfpNativeException(operation, code); } }
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint ConvertInterfaceLuidToIndex(in ulong luid, out uint index);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);

    private sealed class Engine : IDisposable
    {
        private IntPtr handle;
        public IntPtr Handle => handle != IntPtr.Zero ? handle : throw new ObjectDisposedException(nameof(Engine));
        public Engine(bool dynamic)
        {
            if (!OperatingSystem.IsWindows() || IntPtr.Size != 8) throw new PlatformNotSupportedException("WFP Windows x64 requis.");
            using var arena = new Arena();
            var session = new WfpNative.Session { SessionKey = Guid.NewGuid(), Flags = dynamic ? WfpNative.SessionFlagDynamic : 0, TxnWaitTimeoutInMSec = 5000, DisplayData = arena.Display("Kermaria native gateway") };
            Check(WfpNative.FwpmEngineOpen0(null, WfpNative.RpcCAuthnWinnt, IntPtr.Zero, arena.Struct(session), out handle), "EngineOpen");
        }
        public T Transaction<T>(Func<T> action, bool readOnly = false)
        {
            Check(WfpNative.FwpmTransactionBegin0(Handle, readOnly ? WfpNative.TransactionFlagReadOnly : 0), "TransactionBegin");
            try { T value = action(); Check(WfpNative.FwpmTransactionCommit0(Handle), "TransactionCommit"); return value; }
            catch (Exception error)
            {
                uint abort = WfpNative.FwpmTransactionAbort0(Handle);
                if (abort != 0) throw new AggregateException(error, new WfpNativeException("TransactionAbort", abort));
                throw;
            }
        }
        public void Dispose() { if (handle != IntPtr.Zero) { Check(WfpNative.FwpmEngineClose0(handle), "EngineClose"); handle = IntPtr.Zero; } GC.SuppressFinalize(this); }
        ~Engine() { if (handle != IntPtr.Zero) WfpNative.FwpmEngineClose0(handle); }
    }
    private sealed class Arena : IDisposable
    {
        private readonly List<IntPtr> blocks = [];
        private readonly List<IntPtr> descriptors = [];
        public IntPtr Struct<T>(T value) where T : struct { var p = Marshal.AllocHGlobal(Marshal.SizeOf<T>()); blocks.Add(p); Marshal.StructureToPtr(value, p, false); return p; }
        public IntPtr Array<T>(T[] values) where T : struct { int size = Marshal.SizeOf<T>(); var p = Marshal.AllocHGlobal(size * values.Length); blocks.Add(p); for (int i = 0; i < values.Length; i++) Marshal.StructureToPtr(values[i], p + i * size, false); return p; }
        public WfpNative.DisplayData Display(string name) { var p = Marshal.StringToHGlobalUni(name); blocks.Add(p); return new() { Name = p }; }
        public WfpNative.ByteBlob Blob(byte[] bytes) { var p = Marshal.AllocHGlobal(bytes.Length); blocks.Add(p); Marshal.Copy(bytes, 0, p, bytes.Length); return new() { Size = (uint)bytes.Length, Data = p }; }
        public IntPtr SecurityDescriptor()
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)", 1, out var descriptor, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
            descriptors.Add(descriptor); return descriptor;
        }
        public void Dispose() { foreach (var p in descriptors) LocalFree(p); foreach (var p in blocks) Marshal.FreeHGlobal(p); }
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr descriptor, out uint size);
        [DllImport("kernel32.dll", ExactSpelling = true)] private static extern IntPtr LocalFree(IntPtr memory);
    }
}

internal sealed class HostWfpPermit(HostPolicyLease lease, WfpFilterReceipt[] filters) : IDisposable
{
    public IReadOnlyList<WfpFilterReceipt> Filters { get; } = Array.AsReadOnly(filters);
    public Task Completion => lease.Completion;
    public Exception? Failure => lease.Failure;
    public void Dispose() => lease.Dispose();
}








