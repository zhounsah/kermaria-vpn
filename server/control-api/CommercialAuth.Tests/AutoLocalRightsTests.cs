using System.Reflection;
using System.Text.Json;
using Kermaria.Configuration;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

// Standalone fixture entry point; does not start a service or create an authority.
public static class AutoLocalRightsTests
{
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
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"applyNewAccounts\":true}", "local_network_apply_requires_group_and_vlan");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":null,\"defaultGroupId\":\"good\",\"applyNewAccounts\":true}", "local_network_apply_requires_group_and_vlan");
        Reject("{\"expectedRevision\":\"4\",\"vlanId\":7,\"defaultGroupId\":\"good\",\"applyNewAccounts\":null}", "local_network_apply_invalid");
        var cleared = View(Next(selected, "{\"expectedRevision\":\"5\",\"vlanId\":7,\"defaultGroupId\":null,\"applyNewAccounts\":false}"));
        if (cleared.GetProperty("defaultGroupId").ValueKind != JsonValueKind.Null || cleared.GetProperty("applyNewAccounts").GetBoolean())
            throw new InvalidOperationException("explicit clearing failed");
        if (!(bool)eligibleMethod.Invoke(null, [accounts, "good"])! || (bool)eligibleMethod.Invoke(null, [accounts with { Groups = [] }, "good"])!)
            throw new InvalidOperationException("stale group eligibility failed");
        Console.WriteLine("PASS local network preference legacy, explicit group, L2 denial and stale eligibility");
    }

    public static void Run()
    {
        const string org = "fixture-org", hub = "fixture-hub";
        string Subject(char c) => "local:" + new string(c, 32);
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
        object Base(PolicyAuthoring.Policy p) => plan.Invoke(null, [p, hub, accounts, null])!;
        object Auto(PolicyAuthoring.Policy p, ushort vlan, IReadOnlySet<uint>? reserved = null) => auto.Invoke(null, [p, hub, Base(p), vlan, reserved])!;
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
        check.Invoke(null, [active, hub, accounts, (ushort?)7]);
        foreach (ushort? selected in new ushort?[] { null, 8 })
        {
            try { check.Invoke(null, [active, hub, accounts, selected]); throw new InvalidOperationException("profile change accepted silently"); }
            catch (TargetInvocationException e) when (e.InnerException?.Message == "local_network_existing_binding_requires_review") { }
        }
        var promoted = accounts with { Accounts = [Account('1', true, "l2", "l3")] };
        try { check.Invoke(null, [active, hub, promoted, (ushort?)7]); throw new InvalidOperationException("L3 promotion accepted silently"); }
        catch (TargetInvocationException e) when (e.InnerException?.Message == "local_network_existing_binding_requires_review") { }
        var disabled = accounts with { Accounts = [Account('1', false, "l2")] };
        check.Invoke(null, [active, hub, disabled, null]);
        Console.WriteLine("PASS auto local rights: explicit L2, missing segment, collision, reservation, revocation and profile changes");
    }
}
