using System.Globalization;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;

public static partial class CommercialPolicyAuthoringApi
{
    internal static bool ManagedBridgeObservationsMatch(string hub, string policyRevision, EthernetSegment[] expected,
        CommercialSessionsApi.StatusBridge[]? observed, bool allowIdle) => expected.Length == 0 || observed is not null && expected.All(segment =>
            segment.HubId == hub && segment.Bridge is { } bridge && observed.Any(row => row.HubId == hub &&
                row.PortId == bridge.PortId && row.InterfaceId == bridge.InterfaceId &&
                (bridge.Trunk is null ? row.Trunk is null && row.VlanId == segment.VlanId : row.Trunk is { } trunk &&
                    trunk.AllowedVlans.Contains(segment.VlanId) && trunk.NativeVlan == bridge.Trunk.NativeVlan &&
                    bridge.Trunk.AllowedVlans.ToHashSet().SetEquals(trunk.AllowedVlans)) &&
                (row.State == "open" && row.Counters?.PolicyRevision == policyRevision || allowIdle && row.State == "idle" && row.Counters is null)));

    private static async Task<bool> ObserveManagedBridgeMemberships(string root, string organization, string hub, string policyRevision,
        string policySha256, EthernetSegment[] expected, bool allowIdle, CancellationToken stop)
    {
        if (expected.Length == 0) return true;
        try
        {
            if (expected.Any(segment => segment.Bridge is null || !CommercialBridgePolicy.InterfacePresent(segment.Bridge.InterfaceId)))
                return false;
            var bridgeState = await CommercialSessionsApi.ReadBridgeObservations(root, organization, stop);
            var policy = await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop);
            return policy?.PolicyRevision == policyRevision && policy.PolicySha256 == policySha256 &&
                ManagedBridgeObservationsMatch(hub, policyRevision, expected, bridgeState, allowIdle);
        }
        catch (Exception error) when (ProtectionStorageFailure(error) || error is NetworkInformationException) { return false; }
    }

    private static async Task<AutomaticBridgeAuthorization[]?> ReadAutomaticBridgeAuthorizations(string root, string organization,
        string hub, ManagedAttachment[] selected, Func<byte[], CancellationToken, Task<byte[]>> runAuthority, CancellationToken stop)
    {
        try
        {
            var observed = await CommercialSessionsApi.ReadLocalPolicy(root, organization, hub, stop);
            string? authority = EngineProvisionApi.InstalledCatalogAuthority(root, organization);
            if (observed is null || authority is null) return null;
            var files = await ResolveEnginePolicy(Path.Combine(root, "policy-authority"), organization, authority, runAuthority, stop);
            byte[] document = PublicFile(files["document"], 1048576);
            var policy = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson);
            if (Hash(document) != observed.PolicySha256 || policy is null || policy.OrganizationId != organization ||
                policy.Revision.ToString(CultureInfo.InvariantCulture) != observed.PolicyRevision ||
                policy.ExpiresAt <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()) return null;
            var approved = new List<AutomaticBridgeAuthorization>(selected.Length);
            foreach (var group in selected)
            {
                var segment = CommercialBridgePolicy.BridgeForVlan(policy.EthernetSegments ?? [], hub, group.VlanId);
                if (segment is null) return null;
                approved.Add(new(group.IdentityId, segment));
            }
            return await ObserveManagedBridgeMemberships(root, organization, hub, observed.PolicyRevision, observed.PolicySha256,
                approved.Select(row => row.Segment).Distinct().ToArray(), allowIdle: true, stop) ? approved.ToArray() : null;
        }
        catch (Exception error) when (ProtectionStorageFailure(error)) { return null; }
    }

    public static void MapBridgeOptions(WebApplication app, ConfigurationStore product, string root, Func<string> actor,
        Func<byte[], CancellationToken, Task<byte[]>> runAuthority)
    {
        app.MapGet("/api/v1/hubs/{org}/{hub}/bridge-options", async (string org, string hub, HttpContext context) =>
        {
            _ = Session(context, actor());
            if (!Id(org) || !Id(hub) || !product.Read().Hubs.Any(item => item.OrganizationId == org && item.Id == hub))
                return Results.NotFound();
            try
            {
                var stop = context.RequestAborted;
                var observed = await CommercialSessionsApi.ReadLocalPolicy(root, org, hub, stop);
                if (observed is null) return Results.Conflict(new { error = "bridge_engine_unavailable" });
                string authority = EngineProvisionApi.InstalledCatalogAuthority(root, org) ??
                    throw new InvalidDataException("authority unavailable");
                var authorityRoot = Path.Combine(root, "policy-authority");
                var state = await InspectAuthority(authorityRoot, authority, runAuthority, stop);
                var files = ResolveEnginePolicySnapshot(state, org, authority);
                var latest = JsonSerializer.SerializeToElement(state.LatestPublication);
                byte[] document = PublicFile(files["document"], 1048576);
                if (Hash(document) != observed.PolicySha256 || latest.GetProperty("policySha256").GetString() != observed.PolicySha256 ||
                    latest.GetProperty("revision").GetUInt64().ToString(CultureInfo.InvariantCulture) != observed.PolicyRevision)
                    return Results.Conflict(new { error = "bridge_policy_changed" });
                var policy = ReadUniqueJson(document).Deserialize<Policy>(PolicyJson) ?? throw new InvalidDataException("policy unavailable");
                if (policy.OrganizationId != org || policy.ExpiresAt <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() ||
                    policy.ExpiresAt != latest.GetProperty("expiresAt").GetUInt64() ||
                    !JsonNode.DeepEquals(JsonNode.Parse(document), JsonSerializer.SerializeToNode(policy, PolicyJson)))
                    throw new InvalidDataException("policy cannot be reviewed");
                var accounts = new LocalHubAccounts(root).Read(org, hub);
                var names = accounts.Accounts.ToDictionary(item => item.SubjectId, item => item.Username, StringComparer.Ordinal);
                var allSegments = (policy.EthernetSegments ?? []).Where(item => item.HubId == hub)
                    .Select(segment => new
                    {
                        vlanId = segment.VlanId,
                        clients = policy.SubjectBindings.Where(item => item.HubId == hub && item.VlanId == segment.VlanId)
                            .Select(item => new { portId = item.PortId, kind = "account", name = names.GetValueOrDefault(item.SubjectSid) ?? item.SubjectSid })
                            .Concat(policy.Bindings.Where(item => item.HubId == hub && item.VlanId == segment.VlanId)
                                .Select(item => new { portId = item.PortId, kind = "certificate", name = Hash(item.CertificateDer.Select(value => checked((byte)value)).ToArray()) }))
                            .OrderBy(item => item.portId).ToArray()
                    }).ToArray();
                var segments = allSegments.Where(item => item.clients.Length > 0 &&
                    CommercialBridgePolicy.BridgeForVlan(policy.EthernetSegments ?? [], hub, item.vlanId) is null).ToArray();
                var usedInterfaces = (policy.EthernetSegments ?? []).Where(item => item.Bridge is not null)
                    .Select(item => item.Bridge!.InterfaceId).ToHashSet(StringComparer.Ordinal);
                var inventory = CommercialBridgePolicy.Interfaces();
                var interfaces = inventory.Where(item => !usedInterfaces.Contains(item.InterfaceId)).ToArray();
                var existingBridges = (policy.EthernetSegments ?? []).Where(row => row.HubId == hub && row.Bridge is not null).Select(row =>
                {
                    var bridge = row.Bridge!;
                    var coveredVlans = CommercialBridgePolicy.CoveredVlans(row);
                    var currentInterface = inventory.SingleOrDefault(item => item.InterfaceId == bridge.InterfaceId);
                    return new { row.VlanId, bridge.PortId, bridge.InterfaceId, bridge.Trunk, bridge.MaxUnicastFramesPerSecond, currentInterface,
                        segments = allSegments.Where(segment => coveredVlans.Contains(segment.vlanId)).ToArray() };
                }).ToArray();
                var repeated = await CommercialSessionsApi.ReadLocalPolicy(root, org, hub, stop);
                if (repeated?.PolicyRevision != observed.PolicyRevision || repeated.PolicySha256 != observed.PolicySha256 ||
                    new LocalHubAccounts(root).Read(org, hub).Revision != accounts.Revision)
                    return Results.Conflict(new { error = "bridge_policy_changed" });
                return Results.Ok(new { organizationId = org, hubId = hub, accountRevision = accounts.Revision,
                    policyRevision = observed.PolicyRevision, policySha256 = observed.PolicySha256, segments, interfaces, existingBridges });
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException or InvalidDataException or
                InvalidOperationException or KeyNotFoundException or FormatException or ArgumentException or OverflowException or NetworkInformationException)
            { return Results.Conflict(new { error = "bridge_options_unavailable" }); }
        });
    }
}
