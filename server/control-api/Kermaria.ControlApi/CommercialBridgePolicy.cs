using Kermaria.Configuration;
using System.Net.NetworkInformation;
using Policy = CommercialPolicyAuthoringApi.Policy;
using EthernetBridge = CommercialPolicyAuthoringApi.EthernetBridge;

/// <summary>Prepares a bridge candidate without publishing it or changing an interface.</summary>
public static class CommercialBridgePolicy
{
    internal sealed record InterfaceOption(string InterfaceId, string Name, string State);

    internal static InterfaceOption[] Interfaces()
    {
        if (!OperatingSystem.IsWindows()) return [];
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(item => item.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet
                or NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.FastEthernetT)
            .Select(item => Guid.TryParse(item.Id, out var id) && id != Guid.Empty
                ? new InterfaceOption(id.ToString("D"), item.Name, item.OperationalStatus.ToString()) : null)
            .Where(item => item is not null).Select(item => item!).OrderBy(item => item.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public static bool InterfacePresent(string interfaceId)
    {
        if (!Guid.TryParseExact(interfaceId, "D", out var id) || id == Guid.Empty || interfaceId != id.ToString("D")) return false;
        try { return Interfaces().Any(item => item.InterfaceId == interfaceId); }
        catch (NetworkInformationException) { return false; }
    }

    public sealed record Request(string HubId, ushort VlanId, string InterfaceId,
        uint[] AcknowledgedClientPorts, bool AcknowledgedNetworkConnection, CommercialPolicyAuthoringApi.EthernetBridgeTrunk? Trunk = null);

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
            !Guid.TryParseExact(request.InterfaceId, "D", out Guid adapter) || adapter == Guid.Empty ||
            request.InterfaceId != adapter.ToString("D"))
            throw new InvalidDataException("bridge_invalid_request");

        var segments = current.EthernetSegments ?? [];
        if (request.Trunk is { } requestedTrunk && !ValidTrunk(requestedTrunk, request.VlanId))
            throw new InvalidDataException("bridge_invalid_trunk_vlans");
        ushort[] vlans = request.Trunk?.AllowedVlans ?? [request.VlanId];
        var matches = segments.Where(segment => segment.HubId == request.HubId && vlans.Contains(segment.VlanId)).ToArray();
        if (matches.Length != vlans.Length || vlans.Any(vlan => BridgeForVlan(segments, request.HubId, vlan) is not null))
            throw new InvalidDataException("bridge_existing_unbridged_segment_required");
        if (segments.Count(segment => segment.Bridge is not null) >= 16 ||
            segments.Any(segment => segment.Bridge?.InterfaceId == request.InterfaceId))
            throw new InvalidDataException("bridge_interface_in_use_or_limit_reached");

        uint[] clients = current.Bindings.Where(item => item.HubId == request.HubId && vlans.Contains(item.VlanId))
            .Select(item => item.PortId)
            .Concat(current.SubjectBindings.Where(item => item.HubId == request.HubId && vlans.Contains(item.VlanId))
                .Select(item => item.PortId)).Order().ToArray();
        if (clients.Length == 0 || clients.Any(port => port == 0) || clients.Distinct().Count() != clients.Length ||
            request.AcknowledgedClientPorts.Length != clients.Length ||
            !request.AcknowledgedClientPorts.Order().SequenceEqual(clients))
            throw new InvalidDataException("bridge_clients_changed_or_not_acknowledged");

        var occupied = current.Bindings.Where(item => item.HubId == request.HubId).Select(item => item.PortId)
            .Concat(current.SubjectBindings.Where(item => item.HubId == request.HubId).Select(item => item.PortId))
            .Concat((current.Router?.Interfaces ?? []).Where(item => item.HubId == request.HubId).Select(item => item.PortId))
            .Concat(segments.Where(item => item.HubId == request.HubId && item.Bridge is not null)
                .Select(item => item.Bridge!.PortId)).ToHashSet();
        uint port = 1;
        while (occupied.Contains(port))
            port = checked(port + 1);

        var trunk = request.Trunk is null ? null : request.Trunk with { AllowedVlans = vlans.Order().ToArray() };
        return current with { EthernetSegments = segments.Select(segment => segment.HubId == request.HubId && segment.VlanId == request.VlanId
            ? segment with { Bridge = new EthernetBridge(port, request.InterfaceId, trunk) } : segment).ToArray() };
    }
}
