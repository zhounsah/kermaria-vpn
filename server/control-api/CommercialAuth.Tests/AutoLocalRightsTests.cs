using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

// Standalone fixture entry point; does not start a service or create an authority.
public static class AutoLocalRightsTests
{
    private const BindingFlags PrivateStatic = BindingFlags.Static | BindingFlags.NonPublic;

    private static JsonSerializerOptions WirePolicyJson =>
        (JsonSerializerOptions)typeof(PolicyAuthoring).GetField("PolicyJson", PrivateStatic)!.GetValue(null)!;

    private static PolicyAuthoring.Policy Withdraw(PolicyAuthoring.Policy policy, string hub, string subject, LocalHubAccountsView desired)
    {
        var plan = typeof(PolicyAuthoring).GetMethod("PlanLocalRevocation", PrivateStatic)!
            .Invoke(null, [policy, hub, desired, subject])!;
        return (PolicyAuthoring.Policy)plan.GetType().GetProperty("Policy")!.GetValue(plan)!;
    }

    private static object GroupSelection(string groupId, IEnumerable<string> subjects, string[] before, string[] after)
    {
        var type = typeof(PolicyAuthoring).GetNestedType("GroupRightsSelection", BindingFlags.NonPublic)!;
        return JsonSerializer.Deserialize(JsonSerializer.Serialize(new
        {
            groupId, accounts = subjects.Select(subjectId => new { subjectId, previousModes = before, nextModes = after })
        }), type, new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
    }

    private static PolicyAuthoring.Policy ApplyGroup(PolicyAuthoring.Policy previous, string hub, LocalHubAccountsView desired,
        object changes, object? network = null, object? managed = null)
    {
        var type = typeof(PolicyAuthoring);
        var pending = type.GetMethod("GroupRightsSubjects", PrivateStatic)!.Invoke(null, [previous, hub, desired, changes])!;
        var bindings = Array.CreateInstance(type.GetNestedType("NewLocalBinding", BindingFlags.NonPublic)!, 0);
        var compiled = type.GetMethod("CompileLocalRights", PrivateStatic)!
            .Invoke(null, [previous, hub, desired, managed, network, bindings, true, pending])!;
        var plan = type.GetMethod("CheckGroupRightsCandidate", PrivateStatic)!
            .Invoke(null, [previous, hub, desired, changes, pending, compiled.GetType().GetField("Item1")!.GetValue(compiled)])!;
        return (PolicyAuthoring.Policy)plan.GetType().GetProperty("Policy")!.GetValue(plan)!;
    }

    public static void WriteRevocationFixture(string previousPath, string hub, string subject, string nextPath, bool asGroup = false)
    {
        var previous = JsonNode.Parse(File.ReadAllBytes(previousPath)) ?? throw new InvalidDataException();
        var policy = previous.Deserialize<PolicyAuthoring.Policy>(WirePolicyJson) ?? throw new InvalidDataException();
        if (!JsonNode.DeepEquals(previous, JsonSerializer.SerializeToNode(policy, WirePolicyJson)))
            throw new InvalidDataException("The applied fixture cannot be preserved outside the withdrawal.");
        var withdrawn = asGroup ? ApplyGroup(policy, hub,
            new("4", [new("staff", "Staff", [], ["l2"])],
                [new("fixture-user", true, ["staff"], [], [], subject, [new("l2", false, ["group:staff:deny"])])]),
            GroupSelection("staff", [subject], ["l2"], [])) : Withdraw(policy, hub, subject, new("4", [], []));
        var next = withdrawn with
        {
            Revision = checked(policy.Revision + 1),
            IssuedAt = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };
        using var output = new FileStream(nextPath, FileMode.CreateNew);
        JsonSerializer.Serialize(output, next, WirePolicyJson);
    }

    public static void RunTargetedRevocation()
    {
        const string org = "org-a", hub = "hub-a", otherHub = "hub-b";
        string Subject(char c) => "local:" + new string(c, 32);
        var target = new PolicyAuthoring.SubjectBinding(org, Subject('a'), hub, 10, 7, [2, 0, 0, 0, 0, 1], ["l2"],
            SignedCertificate: new(new string('a', 64), "Fixture Client"));
        var survivor = new PolicyAuthoring.SubjectBinding(org, Subject('b'), hub, 11, 8, [2, 0, 0, 0, 0, 2], ["l3"]);
        var other = target with { HubId = otherHub };
        var targetsVlan = new PolicyAuthoring.EthernetSegment(hub, 7, null);
        var outside = new PolicyAuthoring.EthernetSegment(otherHub, 7, null);
        var acl = new PolicyAuthoring.IpAccessRule(hub, "deny", "any", "0.0.0.0/0", "0.0.0.0/0", null);
        var policy = new PolicyAuthoring.Policy(2, false, org, 1, 800, 1600, 8, 8, [], [], [], null, [target, survivor, other],
            EthernetSegments: [targetsVlan, outside], IpAccessRules: [acl]);
        var staleDesired = new LocalHubAccountView("another-pending-account", true, [], ["l2"], [], Subject('c'), [new("l2", true, [])]);
        var view = new LocalHubAccountsView("3", [], [staleDesired]);
        var withdrawn = Withdraw(policy, hub, target.SubjectSid, view);
        if (!withdrawn.SubjectBindings.SequenceEqual([survivor, other]) ||
            !withdrawn.EthernetSegments!.SequenceEqual([outside]) || !withdrawn.IpAccessRules!.SequenceEqual([acl]) ||
            withdrawn.RevokedSubjects.Length != 0)
            throw new InvalidOperationException("The withdrawal changed unrelated signed access or left an empty Ethernet segment.");

        var bridged = policy with { EthernetSegments = [targetsVlan with { Bridge = new(30, "11111111-1111-4111-8111-111111111111") }, outside] };
        if (!Withdraw(bridged, hub, target.SubjectSid, view).EthernetSegments!.SequenceEqual(bridged.EthernetSegments))
            throw new InvalidOperationException("The withdrawal changed the physical bridge.");
        if (!ReferenceEquals(Withdraw(withdrawn, hub, target.SubjectSid, view), withdrawn))
            throw new InvalidOperationException("An already withdrawn account changed the loaded policy again.");
        try
        {
            _ = Withdraw(policy, hub, target.SubjectSid, view with { Accounts = [staleDesired with { SubjectId = target.SubjectSid }] });
            throw new InvalidOperationException("An enabled account was accepted by the withdrawal planner.");
        }
        catch (TargetInvocationException error) when (error.InnerException?.Message == "local_revocation_account_enabled") { }
        Console.WriteLine("PASS single-account withdrawal preserves unrelated signed access, ACL and bridge configuration");
    }

    public static void RunGroupApplication()
    {
        const string org = "org-a", hub = "hub-a", group = "staff";
        string Subject(char key) => "local:" + new string(key, 32);
        var networkType = typeof(PolicyAuthoring).GetNestedType("AutoLocalNetwork", BindingFlags.NonPublic)!;
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var network = JsonSerializer.Deserialize("{\"revision\":\"1\",\"vlanId\":7,\"createSegment\":true}", networkType, json);
        LocalHubAccountView Member(char key, bool allow, string[] groups) => new($"member-{key}", true, groups, [], [],
            Subject(key), [new("l2", allow, []), new("l3", false, [])]);
        var others = new[] { Member('c', false, []), Member('d', true, []) };
        var survivor = new PolicyAuthoring.SubjectBinding(org, Subject('c'), hub, 90, 8, [2, 0, 0, 0, 0, 90], ["l2"]);
        var rule = new PolicyAuthoring.IpAccessRule(hub, "deny", "any", "0.0.0.0/0", "0.0.0.0/0", null);
        var baseline = new PolicyAuthoring.Policy(2, false, org, 1, 100, 900, 8, 8, [], [], [], null, [survivor],
            EthernetSegments: [new(hub, 8, null)], IpAccessRules: [rule]);
        LocalHubAccountsView Desired(bool allow) => new("5", [new(group, "Staff", allow ? ["l2"] : [], allow ? [] : ["l2"])],
            [Member('a', allow, [group]), Member('b', allow, [group]), .. others]);
        object Select(char[] accounts, string[] before, string[] after) =>
            GroupSelection(group, accounts.Select(Subject), before, after);
        PolicyAuthoring.Policy Apply(PolicyAuthoring.Policy previous, LocalHubAccountsView desired, object changes) =>
            ApplyGroup(previous, hub, desired, changes, network);
        var granted = Apply(baseline, Desired(true), Select(['a', 'b'], [], ["l2"]));
        if (!granted.SubjectBindings.Select(row => row.SubjectSid).ToHashSet().SetEquals([Subject('a'), Subject('b'), Subject('c')]) ||
            !granted.SubjectBindings.Where(row => row.SubjectSid != survivor.SubjectSid).All(row => row.VlanId == 7) ||
            !granted.IpAccessRules!.SequenceEqual([rule]))
            throw new InvalidOperationException("A group grant changed a non-member or omitted the group VLAN.");

        var placement = new PolicyAuthoring.ManagedAttachment("local", Subject('a'), 7, "02:00:00:00:00:10", ["l2"], JoinedEthernet: true);
        var placements = new PolicyAuthoring.ManagedAttachments("2", [placement], []);
        var config = ProductConfiguration.Empty with
        {
            Organizations = [new(org, "Fixture")], Hubs = [new(hub, org)],
            Acl = [new("pending-acl", org, hub, "allow", "tcp", "192.0.2.0/24", "198.51.100.0/24", 443)]
        };
        var identities = new HubIdentitySnapshot(1, 0, [], []);
        var managedType = typeof(PolicyAuthoring).GetNestedType("ManagedInputs", BindingFlags.NonPublic)!;
        var managedPort = (uint)typeof(PolicyAuthoring).GetMethod("ManagedPort", PrivateStatic)!
            .Invoke(null, [org, hub, new PolicyAuthoring.ManagedIdentity("local", Subject('a'))])!;
        var managed = Activator.CreateInstance(managedType, config, placements, identities,
            new HashSet<(string, string?)>(), new HashSet<uint> { managedPort })!;
        var mixed = ApplyGroup(baseline, hub, Desired(true), Select(['a', 'b'], [], ["l2"]), network, managed);
        if (mixed.SubjectBindings.Single(item => item.SubjectSid == Subject('a')).PortId != managedPort ||
            mixed.SubjectBindings.Length != 3 || !mixed.IpAccessRules!.SequenceEqual([rule]))
            throw new InvalidOperationException("The managed group attachment applied unrelated saved IP ACLs.");

        var withdrawn = Apply(granted, Desired(false), Select(['a', 'b'], ["l2"], []));
        if (!withdrawn.SubjectBindings.SequenceEqual([survivor]) ||
            !withdrawn.EthernetSegments!.SequenceEqual(baseline.EthernetSegments!))
            throw new InvalidOperationException("The last group rights were not withdrawn in isolation.");
        void Reject(PolicyAuthoring.Policy previous, LocalHubAccountsView desired, object changes, string expected)
        {
            try { _ = Apply(previous, desired, changes); }
            catch (TargetInvocationException error) when (error.InnerException?.Message == expected) { return; }
            throw new InvalidOperationException("Unexpected group scope accepted.");
        }
        Reject(baseline, Desired(true), Select(['d'], [], ["l2"]), "local_group_membership_changed");
        Reject(granted, Desired(false), Select(['a'], ["l3"], []), "local_group_live_rights_changed");
        Console.WriteLine("PASS group grant and withdrawal compile only selected members from the observed policy");
    }

    public static void RunNetworkPreferences()
    {
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        var stateType = typeof(PolicyAuthoring).GetNestedType("AutoLocalNetwork", BindingFlags.NonPublic)!;
        var inputType = typeof(PolicyAuthoring).GetNestedType("SaveAutoLocalNetwork", BindingFlags.NonPublic)!;
        var nextMethod = typeof(PolicyAuthoring).GetMethod("NextAutoNetwork", flags)!;
        var eligibleMethod = typeof(PolicyAuthoring).GetMethod("EligibleAutoNetworkGroup", flags)!;
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web) { RespectRequiredConstructorParameters = true };
        object State(string content) => JsonSerializer.Deserialize(content, stateType, json)!;
        object Input(string content) => JsonSerializer.Deserialize(content, inputType, json)!;
        var groups = new[] { new LocalHubGroup("good", "Good", ["l2"], []),
            new LocalHubGroup("missing-allow", "No allow", ["l3"], []),
            new LocalHubGroup("deny", "Denied", [], ["l2"]) };
        var accounts = new LocalHubAccountsView("4", groups, []);
        object Next(object old, string input, LocalHubAccountsView? view = null) =>
            nextMethod.Invoke(null, [old, Input(input), view ?? accounts])!;
        JsonElement View(object value) => JsonSerializer.SerializeToElement(value, value.GetType(), json);
        var legacy = State("{\"revision\":\"3\",\"vlanId\":7}");
        var legacyView = View(legacy);
        if (legacyView.GetProperty("defaultGroupId").ValueKind != JsonValueKind.Null || legacyView.GetProperty("applyNewAccounts").GetBoolean())
            throw new InvalidOperationException("legacy defaults changed");
        var oldRequest = Next(legacy, "{\"expectedRevision\":\"3\",\"vlanId\":7}");
        if (View(oldRequest).GetProperty("revision").GetString() != "4" || View(oldRequest).GetProperty("applyNewAccounts").GetBoolean())
            throw new InvalidOperationException("legacy PUT changed defaults or revision");
        var selected = Next(oldRequest, "{\"expectedRevision\":\"4\",\"vlanId\":7,\"defaultGroupId\":\"good\",\"applyNewAccounts\":true}");
        var preserved = View(Next(selected, "{\"expectedRevision\":\"5\",\"vlanId\":7}"));
        if (preserved.GetProperty("defaultGroupId").GetString() != "good" || !preserved.GetProperty("applyNewAccounts").GetBoolean())
            throw new InvalidOperationException("legacy PUT erased new preferences");
        void Reject(string input, string code)
        {
            try { _ = Next(oldRequest, input); }
            catch (TargetInvocationException e) when (e.InnerException?.Message == code) { return; }
            throw new InvalidOperationException("invalid network preference accepted: " + code);
        }
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"defaultGroupId\":\"missing\"}", "local_network_group_invalid");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"defaultGroupId\":\"missing-allow\"}", "local_network_group_invalid");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"defaultGroupId\":\"deny\"}", "local_network_group_invalid");
        var first = View(Next(oldRequest, "{\"expectedRevision\":\"4\",\"vlanId\":7,\"applyNewAccounts\":true,\"createSegment\":true}"));
        if (!first.GetProperty("createSegment").GetBoolean() || !first.GetProperty("applyNewAccounts").GetBoolean() ||
            first.GetProperty("defaultGroupId").ValueKind != JsonValueKind.Null ||
            legacyView.GetProperty("createSegment").GetBoolean())
            throw new InvalidOperationException("first VLAN or optional group preferences changed");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":null,\"defaultGroupId\":\"good\",\"applyNewAccounts\":true}", "local_network_vlan_required");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":null,\"createSegment\":true}", "local_network_vlan_required");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"createSegment\":null}", "local_network_create_segment_invalid");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"defaultGroupId\":\"good\",\"applyNewAccounts\":null}", "local_network_apply_invalid");
        var cleared = View(Next(selected, "{\"expectedRevision\":\"5\",\"vlanId\":7,\"defaultGroupId\":null,\"applyNewAccounts\":false}"));
        if (cleared.GetProperty("defaultGroupId").ValueKind != JsonValueKind.Null || cleared.GetProperty("applyNewAccounts").GetBoolean())
            throw new InvalidOperationException("explicit clearing failed");
        if (!(bool)eligibleMethod.Invoke(null, [accounts, "good"])! || (bool)eligibleMethod.Invoke(null, [accounts with { Groups = [] }, "good"])!)
            throw new InvalidOperationException("stale group eligibility failed");
        Console.WriteLine("PASS local network preference legacy, explicit group, L2 denial and stale eligibility");
    }

    public static void Run(string? firstVlanFixture = null)
    {
        const string org = "org-a", hub = "hub-a";
        string Subject(char c) => c == '1' ? "local:0123456789abcdef0123456789abcdef" : "local:" + new string(c, 32);
        LocalHubAccountView Account(char c, bool enabled, params string[] modes) => new("fixture-" + c, enabled, [], [], [],
            Subject(c), [new("l2", modes.Contains("l2"), []), new("l3", modes.Contains("l3"), [])]);
        var policy = new PolicyAuthoring.Policy(2, false, org, 1, 800, 1600, 8, 8, [], [], [], null, [],
            EthernetSegments: [new(hub, 7, null)]);
        var accounts = new LocalHubAccountsView("1", [], [Account('1', true, "l2"), Account('2', false, "l2"),
            Account('3', true), Account('4', true, "l3"), Account('5', true, "l2", "l3")]);
        const BindingFlags flags = BindingFlags.Static | BindingFlags.NonPublic;
        var plan = typeof(PolicyAuthoring).GetMethod("PlanLocalBindings", flags)!;
        var auto = typeof(PolicyAuthoring).GetMethod("AutoLocalBindings", flags)!;
        var port = typeof(PolicyAuthoring).GetMethod("ManagedPort", flags)!;
        object Base(PolicyAuthoring.Policy p) => plan.Invoke(null, [p, hub, accounts, null, null])!;
        object Auto(PolicyAuthoring.Policy p, ushort vlan, IReadOnlySet<uint>? reserved = null, bool create = false,
            LocalHubAccountsView? view = null) =>
            auto.Invoke(null, [p, hub, view is null ? Base(p) : plan.Invoke(null, [p, hub, view, reserved, null]), vlan, reserved, create])!;
        JsonElement View(object value) => JsonSerializer.SerializeToElement(value, value.GetType(), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var result = View(Auto(policy, 7));
        var generated = result.GetProperty("policy").Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        if (generated.SubjectBindings.Length != 1 || generated.SubjectBindings[0].SubjectSid != Subject('1') ||
            !generated.SubjectBindings[0].AllowedModes.SequenceEqual(["l2"]) || generated.SubjectBindings[0].VlanId != 7 ||
            generated.SubjectBindings[0].SourceMac[0] % 4 != 2 || generated.Rules.Length != 0 ||
            result.GetProperty("blockers").GetArrayLength() != 2)
            throw new InvalidOperationException("auto grant escaped explicit rights or profile");
        var again = View(Auto(policy, 7)).GetProperty("policy").Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        if (generated.SubjectBindings[0].PortId != again.SubjectBindings[0].PortId || !generated.SubjectBindings[0].SourceMac.SequenceEqual(again.SubjectBindings[0].SourceMac))
            throw new InvalidOperationException("unstable coordinates");
        try { _ = Auto(policy, 8); throw new InvalidOperationException("missing signed segment accepted"); }
        catch (TargetInvocationException e) when (e.InnerException?.Message == "local_network_signed_segment_unavailable") { }
        uint generatedPort = (uint)port.Invoke(null, [org, hub, new PolicyAuthoring.ManagedIdentity("local", Subject('1'))])!;
        if (View(Auto(policy, 7, new HashSet<uint> { generatedPort })).GetProperty("addedBindings").GetArrayLength() != 0)
            throw new InvalidOperationException("managed port was reused");
        var collision = policy with { Bindings = [new([1, 2, 3], org, hub, generatedPort, 7, [2, 0, 0, 0, 0, 1])] };
        try { _ = Auto(collision, 7); throw new InvalidOperationException("port collision accepted"); }
        catch (TargetInvocationException e) when (e.InnerException?.Message == "local_binding_port_or_mac_in_use") { }
        var digest = typeof(PolicyAuthoring).GetMethod("LocalSubjectDigest", flags)!;
        var revoked = policy with { RevokedSubjects = [(string)digest.Invoke(null, [org, Subject('1')])!] };
        if (View(Auto(revoked, 7)).GetProperty("addedBindings").GetArrayLength() != 0)
            throw new InvalidOperationException("revoked subject granted");
        var check = typeof(PolicyAuthoring).GetMethod("CheckAutoLocalBindings", flags)!;
        var active = policy with { SubjectBindings = generated.SubjectBindings };
        check.Invoke(null, [active, hub, accounts, (ushort?)7, null]);
        foreach (ushort? selected in new ushort?[] { null, 8 })
        {
            try { check.Invoke(null, [active, hub, accounts, selected, null]); throw new InvalidOperationException("profile change accepted silently"); }
            catch (TargetInvocationException e) when (e.InnerException?.Message == "local_network_existing_binding_requires_review") { }
        }
        var promoted = accounts with { Accounts = [Account('1', true, "l2", "l3")] };
        try { check.Invoke(null, [active, hub, promoted, (ushort?)7, null]); throw new InvalidOperationException("L3 promotion accepted silently"); }
        catch (TargetInvocationException e) when (e.InnerException?.Message == "local_network_existing_binding_requires_review") { }
        var disabled = accounts with { Accounts = [Account('1', false, "l2")] };
        check.Invoke(null, [active, hub, disabled, null, null]);
        var empty = policy with { EthernetSegments = null };
        var first = View(Auto(empty, 7, create: true));
        var firstPolicy = first.GetProperty("policy").Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        if (first.GetProperty("createdLocalVlan").GetInt32() != 7 || firstPolicy.EthernetSegments?.Single() != new PolicyAuthoring.EthernetSegment(hub, 7, null) ||
            firstPolicy.SubjectBindings.Single().SubjectSid != Subject('1'))
            throw new InvalidOperationException("first VLAN candidate broadened access or did not include the first account");
        if (View(Auto(empty, 7, create: true, view: disabled)).GetProperty("createdLocalVlan").ValueKind != JsonValueKind.Null)
            throw new InvalidOperationException("empty VLAN created without an eligible account");
        var existing = empty with { SubjectBindings = [new(org, "S-1-5-21-10-20-30-40", hub, 21, 7, [2,0,0,0,0,21], ["l2"])] };
        try { _ = Auto(existing, 7, create: true); throw new InvalidOperationException("existing VLAN silently converted"); }
        catch (TargetInvocationException e) when (e.InnerException?.Message == "local_network_vlan_in_use") { }
        var retired = View(Auto(firstPolicy, 7, create: true, view: disabled));
        if (retired.GetProperty("retiredLocalVlan").GetInt32() != 7 ||
            retired.GetProperty("policy").GetProperty("ethernetSegments").GetArrayLength() != 0)
            throw new InvalidOperationException("the last disabled account left an empty VLAN in the policy");
        var linkedSegment = new PolicyAuthoring.EthernetSegment(hub, 7, new(9, "11111111-1111-4111-8111-111111111111"));
        var bridged = firstPolicy with { EthernetSegments = [linkedSegment] };
        var idle = View(Auto(bridged, 7, create: true, view: disabled)).GetProperty("policy")
            .Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        if (idle.EthernetSegments?.Single() != linkedSegment || idle.SubjectBindings.Length != 0)
            throw new InvalidOperationException("withdrawing the last grant must preserve the bridge in its signed VLAN");
        var reactivated = View(Auto(idle, 7, create: true)).GetProperty("policy")
            .Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        if (reactivated.EthernetSegments?.Single() != linkedSegment || reactivated.SubjectBindings.Single().SubjectSid != Subject('1'))
            throw new InvalidOperationException("a new explicit grant must reuse the existing signed bridge");
        var issuer = new HubSignedCertificateIdentity(new string('a', 64), "Fixture Client");
        var certificateAccount = Account('1', true, "l2") with { AuthenticationType = "signed_certificate", SignedCertificate = issuer };
        var certificateView = accounts with { Accounts = [certificateAccount] };
        var compile = typeof(PolicyAuthoring).GetMethod("CompileLocalRights", flags)!;
        var networkType = typeof(PolicyAuthoring).GetNestedType("AutoLocalNetwork", BindingFlags.NonPublic)!;
        var network = JsonSerializer.Deserialize("{\"revision\":\"1\",\"vlanId\":7}", networkType, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var bindings = Array.CreateInstance(typeof(PolicyAuthoring).GetNestedType("NewLocalBinding", BindingFlags.NonPublic)!, 0);
        var compiled = compile.Invoke(null, [policy, hub, certificateView, null, network, bindings, false, null])!;
        var compiledPlan = View(compiled.GetType().GetField("Item1")!.GetValue(compiled)!);
        var signedPolicy = compiledPlan.GetProperty("policy").Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        if (signedPolicy.SubjectBindings.Single().SignedCertificate != issuer)
            throw new InvalidOperationException("Automatic VLAN assignment lost the certificate selector");
        var updatedIdentity = certificateView with { Accounts = [certificateAccount with { SignedCertificate = issuer with { CommonName = "New Fixture Client" } }] };
        var change = View(plan.Invoke(null, [signedPolicy, hub, updatedIdentity, null, null])!);
        if (change.GetProperty("changes").GetArrayLength() != 1)
            throw new InvalidOperationException("A certificate identity change without a mode change was not detected");
        if (firstVlanFixture is not null)
        {
            using var output = new FileStream(firstVlanFixture, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            JsonSerializer.Serialize(output, firstPolicy with { Revision = 2 }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
        }
        Console.WriteLine("PASS auto local rights: first VLAN and last-member removal, occupied VLAN, collision, revocation and profile changes");
    }
}
