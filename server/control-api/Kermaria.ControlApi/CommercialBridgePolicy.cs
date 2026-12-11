using Kermaria.Configuration;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Policy = CommercialPolicyAuthoringApi.Policy;
using EthernetBridge = CommercialPolicyAuthoringApi.EthernetBridge;

/// <summary>Prepares a bridge candidate without publishing it or changing an interface.</summary>
public static class CommercialBridgePolicy
{
    internal sealed record InterfaceOption(string InterfaceId, string Name, string State);

    internal static InterfaceOption[] Interfaces()
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64) return [];
        uint error = GetIfTable2Ex(MibIfTableRaw, out nint table);
        if (error != 0) throw new NetworkInformationException(unchecked((int)error));
        if (table == 0) return [];
        try { return ReadInterfaceTable(table); }
        finally { FreeMibTable(table); }
    }

    private const int MibIfTableRaw = 1;
    private const int ErrorInvalidData = 13;
    private const byte FilterInterface = 0x02;
    private const int InterfaceAliasCapacity = 257;
    private const int FirstRowOffset = 8;

    // Windows x64 MIB_IF_ROW2 layout. Keep the full native stride between rows.
    [StructLayout(LayoutKind.Explicit, Size = 1352)]
    private unsafe struct InterfaceRow
    {
        [FieldOffset(12)] internal Guid Id;
        [FieldOffset(28)] internal fixed char Alias[InterfaceAliasCapacity];
        [FieldOffset(1128)] internal NetworkInterfaceType Type;
        [FieldOffset(1152)] internal byte InterfaceAndOperStatusFlags;
        [FieldOffset(1156)] internal OperationalStatus State;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct InterfaceTable
    {
        [FieldOffset(0)] internal uint Count;
        [FieldOffset(FirstRowOffset)] internal InterfaceRow FirstRow;
    }

    internal static unsafe InterfaceOption[] ReadInterfaceTable(nint buffer)
    {
        var table = (InterfaceTable*)buffer;
        uint count = table->Count;
        if (count > (int.MaxValue - FirstRowOffset) / sizeof(InterfaceRow))
            throw new NetworkInformationException(ErrorInvalidData);

        InterfaceRow* row = &table->FirstRow;
        var options = new List<InterfaceOption>();
        for (uint index = 0; index < count; index++, row++)
        {
            if (row->Id == Guid.Empty || (row->InterfaceAndOperStatusFlags & FilterInterface) != 0 ||
                row->Type is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet
                    or NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.FastEthernetT))
                continue;

            var alias = new ReadOnlySpan<char>(row->Alias, InterfaceAliasCapacity);
            int terminator = alias.IndexOf('\0');
            options.Add(new(row->Id.ToString("D"), (terminator < 0 ? alias : alias[..terminator]).ToString(), row->State.ToString()));
        }
        return options.OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetIfTable2Ex(int level, out nint table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern void FreeMibTable(nint memory);

    public static bool InterfacePresent(string interfaceId)
    {
        if (!Guid.TryParseExact(interfaceId, "D", out var id) || id == Guid.Empty || interfaceId != id.ToString("D")) return false;
        try { return Interfaces().Any(item => item.InterfaceId == interfaceId); }
        catch (NetworkInformationException) { return false; }
    }

    public sealed record Request(string HubId, ushort VlanId, string InterfaceId,
        uint[] AcknowledgedClientPorts, bool AcknowledgedNetworkConnection, CommercialPolicyAuthoringApi.EthernetBridgeTrunk? Trunk = null,
        uint? ExistingPortId = null, bool Remove = false, uint? MaxUnicastFramesPerSecond = null);

    internal static ushort[] CoveredVlans(CommercialPolicyAuthoringApi.EthernetSegment segment) =>
        segment.Bridge?.Trunk?.AllowedVlans ?? [segment.VlanId];

    internal static CommercialPolicyAuthoringApi.EthernetSegment? BridgeForVlan(IEnumerable<CommercialPolicyAuthoringApi.EthernetSegment> segments,
        string hub, ushort vlan)
    {
        var anchor = segments.SingleOrDefault(row => row.HubId == hub && row.Bridge is { } bridge &&
            (bridge.Trunk is { } trunk ? trunk.AllowedVlans.Contains(vlan) : row.VlanId == vlan));
        return anchor is null ? null : anchor with { VlanId = vlan };
    }

    internal static bool SameBridgeScope(CommercialPolicyAuthoringApi.EthernetSegment? left, CommercialPolicyAuthoringApi.EthernetSegment? right) =>
        left is { Bridge: { } a } && right is { Bridge: { } b } && left.HubId == right.HubId && left.VlanId == right.VlanId &&
        a.PortId == b.PortId && a.InterfaceId == b.InterfaceId && (a.Trunk is null ? b.Trunk is null :
            b.Trunk is { } trunk && a.Trunk.NativeVlan == trunk.NativeVlan && a.Trunk.AllowedVlans.ToHashSet().SetEquals(trunk.AllowedVlans));

    internal static bool ValidTrunk(CommercialPolicyAuthoringApi.EthernetBridgeTrunk trunk, ushort anchor) =>
        trunk.AllowedVlans is { Length: > 0 and <= 256 } vlans && vlans.All(vlan => vlan is >= 1 and <= 4094) &&
        vlans.Distinct().Count() == vlans.Length && vlans.Contains(anchor) &&
        (trunk.NativeVlan is null || vlans.Contains(trunk.NativeVlan.Value));

    // Callers must use a verified, current policy, bind the complete reviewed
    // candidate to confirmation, and check its source revision again before
    // publication. The Rust verifier remains authoritative for the policy.
    public static Policy Prepare(Policy current, Request request)
    {
        if (current is null || request is null || current.Version != 2 || current.LabOnly ||
            !ProductConfiguration.Id(request.HubId) || request.VlanId is < 1 or > 4094 ||
            !request.AcknowledgedNetworkConnection || request.AcknowledgedClientPorts is null ||
            request.MaxUnicastFramesPerSecond is > 65536 ||
            request.ExistingPortId == 0 || request.Remove && (request.ExistingPortId is null ||
                request.Trunk is not null || request.MaxUnicastFramesPerSecond is not null) ||
            !Guid.TryParseExact(request.InterfaceId, "D", out Guid adapter) || adapter == Guid.Empty ||
            request.InterfaceId != adapter.ToString("D"))
            throw new InvalidDataException("bridge_invalid_request");

        var segments = current.EthernetSegments ?? [];
        var existing = request.ExistingPortId is uint knownPort ? segments.SingleOrDefault(row =>
            row.HubId == request.HubId && row.Bridge?.PortId == knownPort) : null;
        if (request.ExistingPortId is not null && existing is null || request.Remove &&
            (existing!.VlanId != request.VlanId || existing.Bridge!.InterfaceId != request.InterfaceId))
            throw new InvalidDataException("bridge_existing_scope_changed");
        if (request.Trunk is { } requestedTrunk && !ValidTrunk(requestedTrunk, request.VlanId))
            throw new InvalidDataException("bridge_invalid_trunk_vlans");
        ushort[] before = existing is null ? [] : CoveredVlans(existing);
        ushort[] vlans = request.Remove ? [] : request.Trunk?.AllowedVlans ?? [request.VlanId];
        var available = segments.Where(row => !ReferenceEquals(row, existing)).ToArray();
        if (segments.Count(row => row.HubId == request.HubId && vlans.Contains(row.VlanId)) != vlans.Length ||
            vlans.Any(vlan => BridgeForVlan(available, request.HubId, vlan) is not null))
            throw new InvalidDataException("bridge_existing_unbridged_segment_required");
        if (!request.Remove && (available.Count(segment => segment.Bridge is not null) >= 16 ||
            available.Any(segment => segment.Bridge?.InterfaceId == request.InterfaceId)))
            throw new InvalidDataException("bridge_interface_in_use_or_limit_reached");

        var scope = before.Concat(vlans).ToHashSet();
        var bindings = current.Bindings.Where(item => item.HubId == request.HubId).Select(item => (item.PortId, item.VlanId))
            .Concat(current.SubjectBindings.Where(item => item.HubId == request.HubId).Select(item => (item.PortId, item.VlanId))).ToArray();
        uint[] clients = bindings.Where(item => scope.Contains(item.VlanId)).Select(item => item.PortId).Order().ToArray();
        if (existing is null && clients.Length == 0 || clients.Any(port => port == 0) || clients.Distinct().Count() != clients.Length ||
            request.AcknowledgedClientPorts.Length != clients.Length ||
            !request.AcknowledgedClientPorts.Order().SequenceEqual(clients))
            throw new InvalidDataException("bridge_clients_changed_or_not_acknowledged");

        var occupied = current.Bindings.Where(item => item.HubId == request.HubId).Select(item => item.PortId)
            .Concat(current.SubjectBindings.Where(item => item.HubId == request.HubId).Select(item => item.PortId))
            .Concat((current.Router?.Interfaces ?? []).Where(item => item.HubId == request.HubId).Select(item => item.PortId))
            .Concat(segments.Where(item => item.HubId == request.HubId && item.Bridge is not null)
                .Select(item => item.Bridge!.PortId)).ToHashSet();
        uint port = existing?.Bridge?.PortId ?? 1;
        if (existing is null)
            while (occupied.Contains(port)) port = checked(port + 1);

        var trunk = request.Trunk is null ? null : request.Trunk with { AllowedVlans = vlans.Order().ToArray() };
        var bridge = new EthernetBridge(port, request.InterfaceId, trunk);
        var next = new CommercialPolicyAuthoringApi.EthernetSegment(request.HubId, request.VlanId, bridge);
        bool sameScope = SameBridgeScope(existing, next);
        // Zero in the admin request resets to the ordinary quota. An omitted
        // value is retained only for an edit of this same physical scope.
        uint? maxUnicast = request.MaxUnicastFramesPerSecond switch
        {
            0 => null,
            uint value => value,
            null => sameScope ? existing?.Bridge?.MaxUnicastFramesPerSecond : null
        };
        if (!request.Remove && sameScope && maxUnicast == existing?.Bridge?.MaxUnicastFramesPerSecond)
            throw new InvalidDataException("bridge_configuration_unchanged");
        next = next with { Bridge = bridge with { MaxUnicastFramesPerSecond = maxUnicast } };
        var occupiedVlans = bindings.Select(item => item.VlanId).ToHashSet();
        return current with { EthernetSegments = segments
            .Where(row => row.HubId != request.HubId || !before.Contains(row.VlanId) || vlans.Contains(row.VlanId) || occupiedVlans.Contains(row.VlanId))
            .Select(row => !request.Remove && row.HubId == request.HubId && row.VlanId == request.VlanId ? next :
                ReferenceEquals(row, existing) ? row with { Bridge = null } : row).ToArray() };
    }
}
