using Authoring = CommercialPolicyAuthoringApi;
using Bridge = CommercialBridgePolicy;
using System.Text.Json;

const string hub = "hub-fixture", adapter = "11111111-1111-1111-1111-111111111111";
var subject = new Authoring.SubjectBinding("org", "local:11111111111111111111111111111111",
    hub, 1, 10, [2, 0, 0, 0, 0, 1], ["l2"]);
var certificate = new Authoring.Binding([1], "org", hub, 2, 10, [2, 0, 0, 0, 0, 2]);
var current = new Authoring.Policy(2, false, "org", 1, 10, 100, 8, 8,
    [certificate], [], [], null, [subject], EthernetSegments: [new(hub, 10, null)]);
var request = new Bridge.Request(hub, 10, adapter, [2, 1], true);
if (Bridge.InterfacePresent("not-a-guid") || Bridge.InterfacePresent("00000000-0000-0000-0000-000000000000") ||
    Bridge.InterfacePresent("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"))
    throw new Exception("Noncanonical or empty adapter identifiers must be refused");
var result = Bridge.Prepare(current, request);
if (result.EthernetSegments!.Single().Bridge != new Authoring.EthernetBridge(3, adapter) ||
    current.EthernetSegments![0].Bridge is not null || result.Revision != current.Revision ||
    !ReferenceEquals(result.Rules, current.Rules) || !ReferenceEquals(result.SubjectBindings, current.SubjectBindings))
    throw new Exception("Candidate changed unrelated policy or allocated an occupied port");

void Refuses(Authoring.Policy policy, Bridge.Request input, string expected)
{
    try { Bridge.Prepare(policy, input); }
    catch (InvalidDataException error) when (error.Message == expected) { return; }
    throw new Exception($"Expected refusal {expected}");
}

Refuses(current, request with { AcknowledgedNetworkConnection = false }, "bridge_invalid_request");
Refuses(current, request with { InterfaceId = adapter.ToUpperInvariant().Replace('1', 'A') }, "bridge_invalid_request");
Refuses(current, request with { AcknowledgedClientPorts = [1] }, "bridge_clients_changed_or_not_acknowledged");
Refuses(current, request with { AcknowledgedClientPorts = [1, 1] }, "bridge_clients_changed_or_not_acknowledged");
Refuses(current with { SubjectBindings = [] }, request, "bridge_clients_changed_or_not_acknowledged");
Refuses(current with { EthernetSegments = [] }, request, "bridge_existing_unbridged_segment_required");
Refuses(result, request, "bridge_existing_unbridged_segment_required");
Refuses(current with { EthernetSegments = [new(hub, 10, null), new("other", 20, new(9, adapter))] },
    request, "bridge_interface_in_use_or_limit_reached");
var changeQuota = request with { ExistingPortId = 3, MaxUnicastFramesPerSecond = 1200 };
var withQuota = Bridge.Prepare(result, changeQuota);
if (withQuota.EthernetSegments!.Single().Bridge is not { PortId: 3, MaxUnicastFramesPerSecond: 1200 } ||
    !ReferenceEquals(withQuota.Rules, result.Rules) || !ReferenceEquals(withQuota.SubjectBindings, result.SubjectBindings))
    throw new InvalidOperationException("Quota change replaced unrelated privileges");
Refuses(withQuota, changeQuota with { MaxUnicastFramesPerSecond = null }, "bridge_configuration_unchanged");
Refuses(result, changeQuota with { MaxUnicastFramesPerSecond = 65537 }, "bridge_invalid_request");
Refuses(withQuota, changeQuota with { Remove = true }, "bridge_invalid_request");
var replacedWithDefaultQuota = Bridge.Prepare(withQuota, changeQuota with
{
    InterfaceId = "22222222-2222-2222-2222-222222222222", MaxUnicastFramesPerSecond = null
});
if (replacedWithDefaultQuota.EthernetSegments!.Single().Bridge!.MaxUnicastFramesPerSecond is not null)
    throw new InvalidOperationException("The previous interface quota was inherited");
var resetQuota = Bridge.Prepare(withQuota, changeQuota with { MaxUnicastFramesPerSecond = 0 });
var bridgeJson = JsonSerializer.SerializeToElement(resetQuota.EthernetSegments!.Single().Bridge,
    new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
if (bridgeJson.TryGetProperty("max_unicast_frames_per_second", out _))
    throw new InvalidOperationException("Default quota changed the signed wire format");
var second = subject with { SubjectSid = "local:22222222222222222222222222222222", PortId = 3, VlanId = 20, SourceMac = [2, 0, 0, 0, 0, 3] };
var twoVlans = current with { SubjectBindings = [subject, second], EthernetSegments = [new(hub, 10, null), new(hub, 20, null)] };
var trunkRequest = request with { AcknowledgedClientPorts = [1, 2, 3], Trunk = new([20, 10], 20) };
var trunk = Bridge.Prepare(twoVlans, trunkRequest);
if (trunk.EthernetSegments![0].Bridge is not { PortId: 4, Trunk: { NativeVlan: 20 } approved } ||
    !approved.AllowedVlans.SequenceEqual((ushort[])[10, 20]) || trunk.EthernetSegments[1].Bridge is not null ||
    !ReferenceEquals(trunk.SubjectBindings, twoVlans.SubjectBindings)) throw new InvalidOperationException("Trunk altered unrelated segments or attachments");
Refuses(twoVlans, trunkRequest with { AcknowledgedClientPorts = [1, 2] }, "bridge_clients_changed_or_not_acknowledged");
Refuses(twoVlans, trunkRequest with { Trunk = new([10, 20], 30) }, "bridge_invalid_trunk_vlans");
Refuses(twoVlans, trunkRequest with { Trunk = new([10, 20, 20], null) }, "bridge_invalid_trunk_vlans");
Refuses(twoVlans, trunkRequest with { Trunk = new([20], null) }, "bridge_invalid_trunk_vlans");
Refuses(twoVlans, trunkRequest with { Trunk = new([10, 30], null) }, "bridge_existing_unbridged_segment_required");
Refuses(trunk, request with { VlanId = 20, InterfaceId = "22222222-2222-2222-2222-222222222222", AcknowledgedClientPorts = [3] },
    "bridge_existing_unbridged_segment_required");
const string replacementAdapter = "33333333-3333-3333-3333-333333333333";
var replace = request with { VlanId = 20, InterfaceId = replacementAdapter, ExistingPortId = 4, AcknowledgedClientPorts = [1, 2, 3] };
var replaced = Bridge.Prepare(trunk, replace);
if (replaced.EthernetSegments![0].Bridge is not null || replaced.EthernetSegments[1].Bridge != new Authoring.EthernetBridge(4, replacementAdapter) ||
    !ReferenceEquals(replaced.SubjectBindings, trunk.SubjectBindings) || !ReferenceEquals(replaced.Rules, trunk.Rules))
    throw new InvalidOperationException("Reconfiguration replaced anything beyond the selected bridge");
Refuses(trunk, replace with { AcknowledgedClientPorts = [3] }, "bridge_clients_changed_or_not_acknowledged");
Refuses(trunk, replace with { ExistingPortId = 99 }, "bridge_existing_scope_changed");
var removal = request with { ExistingPortId = 4, Remove = true, AcknowledgedClientPorts = [1, 2, 3] };
var removed = Bridge.Prepare(trunk, removal);
if (removed.EthernetSegments!.Length != 2 || removed.EthernetSegments.Any(row => row.Bridge is not null) ||
    !ReferenceEquals(removed.SubjectBindings, trunk.SubjectBindings))
    throw new InvalidOperationException("Disconnecting the bridge changed a VLAN with existing access");
Refuses(trunk, removal with { InterfaceId = replacementAdapter }, "bridge_existing_scope_changed");
Refuses(trunk, removal with { VlanId = 20 }, "bridge_existing_scope_changed");
Refuses(trunk, removal with { ExistingPortId = null }, "bridge_invalid_request");
var idle = trunk with { Bindings = [], SubjectBindings = [] };
if (Bridge.Prepare(idle, removal with { AcknowledgedClientPorts = [] }).EthernetSegments!.Length != 0)
    throw new InvalidOperationException("Removing the idle trunk did not retire its empty segments");
if (args is ["--export-trunk-policy", var output])
{
    using var file = new FileStream(Path.GetFullPath(output), FileMode.CreateNew, FileAccess.Write, FileShare.None);
    JsonSerializer.Serialize(file, trunk, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
}
Console.WriteLine("PASS access and trunk bridge creation, reconfiguration and removal preserve unrelated signed membership");
