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
if (args is ["--export-trunk-policy", var output])
{
    using var file = new FileStream(Path.GetFullPath(output), FileMode.CreateNew, FileAccess.Write, FileShare.None);
    JsonSerializer.Serialize(file, trunk, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
}
Console.WriteLine("PASS access and trunk bridge approvals preserve signed membership and reject invalid VLAN scopes");
