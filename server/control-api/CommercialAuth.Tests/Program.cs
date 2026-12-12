using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

if (args is ["--management-listener-fixture"])
{
    CommercialManagementListenerFixture.Run();
    return;
}

if (args is ["--two-hub-authoring", var fixtureAuthority])
{
    await TwoHubAuthoringFixture.Run(fixtureAuthority);
    return;
}

if (args is ["--peer-quota-only"])
{
    RunPeerQuotaChecks();
    return;
}

if (args is ["--rate-limit-runtime"])
{
    RateLimitRuntimeFixture.Run();
    return;
}

if (args is ["--broker-log"])
{
    await BrokerLogTests.Run();
    return;
}

if (args is ["--ad-membership"])
{
    await AdMembershipFixture.Run();
    Console.WriteLine("PASS injected AD membership verification fixture");
    return;
}
if (args is ["--ad-search-completeness"])
{
    AdSearchResponseFixture.Run();
    return;
}
if (args is ["--bridge-interface-inventory"])
{
    BridgeInterfaceInventoryFixture.Run();
    return;
}
if (args is ["--renewed-authorization", var authorizationFixture])
{
    await RunRenewedAuthorization(authorizationFixture);
    return;
}

if (args is ["--ha-account-broker", var accountBrokerFixture])
{
    await RunHaAccountBrokerAsync(accountBrokerFixture);
    return;
}

if (args is ["--export-first-vlan-fixture", var policyOutput])
{
    AutoLocalRightsTests.Run(Path.GetFullPath(policyOutput));
    return;
}

if (args is [var planFixture, var previousPolicy, var fixtureHub, var fixtureSubject, var nextPolicy] &&
    planFixture is ("--plan-revocation-fixture" or "--plan-group-rights-fixture"))
{
    AutoLocalRightsTests.WriteRevocationFixture(previousPolicy, fixtureHub, fixtureSubject, nextPolicy,
        asGroup: planFixture == "--plan-group-rights-fixture");
    return;
}

if (args.Contains("--local-rights-only"))
{
    RunLocalRightsChecks();
    AutoLocalRightsTests.Run();
    AutoLocalRightsTests.RunNetworkPreferences();
    AutoLocalRightsTests.RunTargetedRevocation();
    AutoLocalRightsTests.RunGroupApplication();
    return;
}

static async Task RunRenewedAuthorization(string fixture)
{
    const string org = "fixture-org", hub = "fixture-hub";
    string root = Path.Combine(Path.GetFullPath(fixture), "renew-" + Guid.NewGuid().ToString("N"));
    StorageSecurity.EnsurePrivateDirectory(root);
    var store = new ConfigurationStore(root);
    store.Commit(ProductConfiguration.Empty with { Organizations = [new Organization(org, "Fixture")],
        Hubs = [new Hub(hub, org)] }, 0, "fixture", "scope");
    var accounts = new LocalHubAccounts(root);
    var groups = new[] { new LocalHubGroup("grant", "Grant", ["l2", "l3"], []),
        new LocalHubGroup("deny", "Deny", [], ["l3"]) };
    var input = new LocalHubAccountInput("fixture", true, ["grant", "deny"], [], [], "Fixture-password-123!");
    var subject = accounts.Commit(org, hub, new(groups, [input]), 0, store, "fixture", "create").Accounts.Single().SubjectId;
    string epoch = accounts.VerifySession(org, hub, input.Username, input.Password!, "l2")!.SessionEpoch;
    byte[] token = Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
    try
    {
        using (var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token"))) { file.Write(token); file.Flush(true); }
        var method = typeof(CommercialDirectoryAuthenticationApi).GetMethod("VerifyAuthorizationRequest",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        JsonDocument Check(byte[] body) => JsonDocument.Parse((byte[])method.Invoke(null, [body, store, root, null])!);
        byte[] Request(string supplied, object[] checks) => JsonSerializer.SerializeToUtf8Bytes(new { token = supplied, organizationId = org, checks });
        string secret = Encoding.ASCII.GetString(token);
        byte[] body = Request(secret, [new { hubId = hub, subjectId = subject, layer = 2, sessionEpoch = epoch },
            new { hubId = hub, subjectId = subject, layer = 3, sessionEpoch = epoch },
            new { hubId = "other", subjectId = subject, layer = 2, sessionEpoch = epoch },
            new { hubId = hub, subjectId = "local:" + new string('1', 32), layer = 2, sessionEpoch = epoch }]);
        using (var response = Check(body))
        {
            if (!response.RootElement.GetProperty("available").GetBoolean() ||
                !response.RootElement.GetProperty("allowed").EnumerateArray().Select(x => x.GetBoolean()).SequenceEqual([true, false, false, false]))
                throw new InvalidOperationException("Incorrect group, scope or identity filtering.");
        }
        using (var response = Check(Request(secret, [new { hubId = hub, subjectId = subject, layer = 2 }])))
            if (response.RootElement.GetProperty("allowed")[0].GetBoolean()) throw new InvalidOperationException("Missing session epoch accepted.");
        accounts.Commit(org, hub, new(groups, [input with { Enabled = false, Password = null }]), 1, store, "fixture", "disable");
        using (var response = Check(body))
            if (!response.RootElement.GetProperty("available").GetBoolean() || response.RootElement.GetProperty("allowed").EnumerateArray().Any(x => x.GetBoolean()))
                throw new InvalidOperationException("Disabled account retained access.");
        accounts.Commit(org, hub, new(groups, [input with { Password = null }]), 2, store, "fixture", "reenable");
        using (var response = Check(body))
            if (response.RootElement.GetProperty("allowed")[0].GetBoolean())
                throw new InvalidOperationException("Reenabled account restored an old session.");
        string reenabledEpoch = accounts.VerifySession(org, hub, input.Username, input.Password!, "l2")!.SessionEpoch;
        byte[] reenabledBody = Request(secret, [new { hubId = hub, subjectId = subject, layer = 2, sessionEpoch = reenabledEpoch }]);
        using (var response = Check(reenabledBody))
            if (!response.RootElement.GetProperty("allowed")[0].GetBoolean()) throw new InvalidOperationException("New session rejected.");
        accounts.Commit(org, hub, new(groups, [input with { Password = "Fixture-new-password-123!" }]), 3, store, "fixture", "password change");
        using (var response = Check(reenabledBody))
            if (response.RootElement.GetProperty("allowed")[0].GetBoolean()) throw new InvalidOperationException("Password change retained an old session.");
        var many = Enumerable.Range(0, 256).Select(_ => (object)new { hubId = hub, subjectId = subject, layer = 2 }).ToArray();
        using (var response = Check(Request(secret, many)))
            if (!response.RootElement.GetProperty("available").GetBoolean() || response.RootElement.GetProperty("allowed").GetArrayLength() != 256)
                throw new InvalidOperationException("Maximum batch rejected.");
        accounts.Commit(org, hub, new([], []), 4, store, "fixture", "delete");
        using (var response = Check(body))
            if (!response.RootElement.GetProperty("available").GetBoolean() || response.RootElement.GetProperty("allowed").EnumerateArray().Any(x => x.GetBoolean()))
                throw new InvalidOperationException("Deleted account retained access.");
        foreach (byte[] invalid in new[] { Request(secret, [.. many, many[0]]), Request(new string('0', 64), [new { hubId = hub, subjectId = subject, layer = 2 }]),
            Encoding.UTF8.GetBytes("{\"token\":\"x\",\"organizationId\":\"fixture-org\",\"checks\":[],\"extra\":1}"),
            Request(secret, [new { hubId = hub, subjectId = subject, layer = 4 }]),
            Request(secret, Array.Empty<object>()) })
        {
            using var response = Check(invalid);
            if (response.RootElement.GetProperty("available").GetBoolean() || response.RootElement.GetProperty("allowed").GetArrayLength() != 0)
                throw new InvalidOperationException("Invalid request did not fail closed.");
        }
        // Exercise framing on an isolated named pipe; production process/image checks are outside this fixture.
        string pipeName = "kvp-fixture-" + Guid.NewGuid().ToString("N");
        using var server = new System.IO.Pipes.NamedPipeServerStream(pipeName, System.IO.Pipes.PipeDirection.InOut, 1,
            System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous);
        using var client = new System.IO.Pipes.NamedPipeClientStream(".", pipeName, System.IO.Pipes.PipeDirection.InOut,
            System.IO.Pipes.PipeOptions.Asynchronous);
        var accept = server.WaitForConnectionAsync();
        await client.ConnectAsync(5000); await accept;
        var frameMethod = typeof(CommercialDirectoryPipeService).GetMethod("ServeAuthorizationFrames",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var serving = (Task)frameMethod.Invoke(null, [server, 0x80000000u | (uint)body.Length, store, root, null, timeout.Token])!;
        async Task<JsonDocument> Exchange(byte[] bytes, bool first)
        {
            byte[] size = new byte[4];
            if (!first) { System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(size, 0x80000000u | (uint)bytes.Length); await client.WriteAsync(size); }
            await client.WriteAsync(bytes); await client.FlushAsync();
            await client.ReadExactlyAsync(size, timeout.Token);
            uint length = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(size);
            if (length is < 1 or > 4096) throw new InvalidOperationException("Invalid response frame length.");
            byte[] response = new byte[length]; await client.ReadExactlyAsync(response, timeout.Token);
            return JsonDocument.Parse(response);
        }
        using (var first = await Exchange(body, true))
            if (!first.RootElement.GetProperty("available").GetBoolean()) throw new InvalidOperationException("First frame failed.");
        using (var second = await Exchange(Request(new string('0', 64), [new { hubId = hub, subjectId = subject, layer = 2 }]), false))
            if (second.RootElement.GetProperty("available").GetBoolean()) throw new InvalidOperationException("Token not checked for second frame.");
        await client.WriteAsync(new byte[] { 0, 0, 0, 1 }); await client.FlushAsync();
        await serving.WaitAsync(timeout.Token); // Mixed login frame closes without another response.
        Console.WriteLine("PASS renewed authorization fixture: groups, disable, malformed, HA-independent framing and mixed protocol");
    }
    finally { CryptographicOperations.ZeroMemory(token); }
}

static async Task RunHaAccountBrokerAsync(string fixture)
{
    const string org = "fixture-broker-org", hub = "fixture-broker-hub", username = "fixture-account";
    var run = Path.Combine(Path.GetFullPath(fixture), "broker-" + Guid.NewGuid().ToString("N"));
    var rootA = Path.Combine(run, "leader");
    var rootB = Path.Combine(run, "follower");
    var topology = new HaRoleTopology("fixture-broker-cluster", 1, "a", "b", "a", "b");
    var a = Enroll(rootA, topology);
    var b = Enroll(rootB, topology with { LocalNode = "b", PeerNode = "a" });
    HaRoleLease? currentA = null;
    var leader = new ConfigurationStore(rootA, () => currentA);
    var follower = new ConfigurationStore(rootB);
    const HaExclusiveRole role = HaExclusiveRole.Configuration;
    using var initial = await a.AcquireAsync(role, (challenge, _) =>
        Task.FromResult<HaRoleExclusion?>(b.ProveExclusion(challenge, () => true)), CancellationToken.None);
    currentA = initial;
    var configuration = ProductConfiguration.Empty with { Organizations = [new Organization(org, "Fixture")], Hubs = [new Hub(hub, org)] };
    _ = leader.Commit(configuration, 0, "fixture-admin", "fixture broker scope");
    string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
    var accounts = new LocalHubAccountChange([], [new LocalHubAccountInput(username, true, [], ["l2"], [], password)]);
    var account = leader.CommitHaLocalAccounts(initial, org, hub, accounts, 0, "fixture-admin", "fixture account").Accounts.Single();
    _ = follower.ApplyReplica(b, b.Read(role), follower.HistorySha256(), leader.ExportForReplication(initial), allowLocalHubAccounts: true);

    byte[] token = Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
    byte[]? body = null;
    try
    {
        using (var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(rootB, "engine-authentication.token")))
        {
            file.Write(token);
            file.Flush(true);
        }
        body = JsonSerializer.SerializeToUtf8Bytes(new { token = Encoding.ASCII.GetString(token), organizationId = org,
            hubId = hub, layer = 2, username = "local\\" + username, password });
        var verify = typeof(CommercialDirectoryAuthenticationApi).GetMethod("VerifyPipeRequest",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        async Task<JsonDocument> BrokerAsync(Func<HaRoleLease?> permit) => JsonDocument.Parse(await
            (Task<byte[]>)verify.Invoke(null, [body, follower, rootB, permit])!);
        using var denied = await BrokerAsync(() => null);
        if (denied.RootElement.GetProperty("authenticated").GetBoolean())
            throw new InvalidOperationException("A follower authenticated from its replicated account snapshot.");

        var transfer = initial.BeginRelease();
        a.CompleteRelease(role, transfer.Transfer, () => true);
        using var promoted = await b.AcquireAsync(role, (challenge, _) =>
            Task.FromResult<HaRoleExclusion?>(a.ProveExclusion(challenge, () => true)), CancellationToken.None);
        // The rejected follower login consumed this identity's admission budget.
        // Exercise the new lease once the same broker can accept a fresh attempt.
        await Task.Delay(TimeSpan.FromSeconds(3.1));
        using var accepted = await BrokerAsync(() => promoted);
        if (!accepted.RootElement.GetProperty("authenticated").GetBoolean() ||
            accepted.RootElement.GetProperty("subjectId").GetString() != account.SubjectId)
            throw new InvalidOperationException("Promoted broker failed to authenticate the replicated account.");
        var renewal = typeof(CommercialDirectoryAuthenticationApi).GetMethod("VerifyAuthorizationRequest",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        byte[] renewalBody = JsonSerializer.SerializeToUtf8Bytes(new { token = Encoding.ASCII.GetString(token), organizationId = org,
            checks = new[] { new { hubId = hub, subjectId = account.SubjectId, layer = 2, sessionEpoch = accepted.RootElement.GetProperty("sessionEpoch").GetString() } } });
        JsonDocument Renew(Func<HaRoleLease?> permit) => JsonDocument.Parse((byte[])renewal.Invoke(null, [renewalBody, follower, rootB, permit])!);
        using (var noLease = Renew(() => null))
            if (noLease.RootElement.GetProperty("available").GetBoolean()) throw new InvalidOperationException("Missing HA lease accepted.");
        using (var wrongLease = Renew(() => initial))
            if (wrongLease.RootElement.GetProperty("available").GetBoolean()) throw new InvalidOperationException("Wrong HA lease accepted.");
        using (var liveLease = Renew(() => promoted))
            if (!liveLease.RootElement.GetProperty("available").GetBoolean() || !liveLease.RootElement.GetProperty("allowed")[0].GetBoolean())
                throw new InvalidOperationException("Live HA lease failed renewal.");
        follower.CommitHaLocalAccounts(promoted, org, hub, new LocalHubAccountChange([], [accounts.Accounts[0] with { Enabled = false, Password = null }]), 1, "fixture", "disable");
        using (var disabled = Renew(() => promoted))
            if (!disabled.RootElement.GetProperty("available").GetBoolean() || disabled.RootElement.GetProperty("allowed")[0].GetBoolean())
                throw new InvalidOperationException("HA disabled account retained access.");
        promoted.Dispose();
        using (var expired = Renew(() => promoted))
            if (expired.RootElement.GetProperty("available").GetBoolean()) throw new InvalidOperationException("Disposed HA lease accepted.");
        CryptographicOperations.ZeroMemory(renewalBody);
        Console.WriteLine("PASS protected local broker and renewed authorization: HA lease and account disable");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(token);
        if (body is not null) CryptographicOperations.ZeroMemory(body);
    }

    static HaRoleAuthority Enroll(string root, HaRoleTopology topology)
    {
        string authority = ConfigurationStore.AuthorityDirectory(root);
        StorageSecurity.EnsurePrivateDirectory(root);
        StorageSecurity.EnsurePrivateDirectory(authority);
        var result = (HaRoleAuthority)Activator.CreateInstance(typeof(HaRoleAuthority),
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, binder: null,
            args: [authority, topology, false], culture: null)!;
        result.Initialize(HaExclusiveRole.Configuration);
        return result;
    }
}

static void RunPeerQuotaChecks()
{
    const string org = "fixture-org", hub = "fixture-hub", other = "other-hub";
    string Subject(int id) => "local:" + id.ToString("x32");
    PolicyAuthoring.SubjectBinding Bind(string h, int id) => new(org, Subject(id), h, (uint)id, 7, [2,0,0,0,0,id], ["l2"]);
    PolicyAuthoring.Rule R(string h, uint from, uint to) => new(org, h, from, to);
    PolicyAuthoring.PeerUnicastQuota Q(string h, uint from, uint to, string authorization = "rule") => new(h, from, to, 1200, authorization);
    var policy = new PolicyAuthoring.Policy(2, false, org, 7, 100, 1000, 8, 8, [],
        [R(hub,1,2), R(hub,1,3), R(other,1,2)], [], null,
        [Bind(hub,1),Bind(hub,2),Bind(hub,3),Bind(other,1),Bind(other,2)],
        PeerUnicastQuotas:[Q(hub,1,3),Q(other,1,2)]);
    var flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
    var inputType = typeof(PolicyAuthoring).GetNestedType("PeerQuotaSelection", System.Reflection.BindingFlags.NonPublic)!;
    var currentType = typeof(PolicyAuthoring).GetNestedType("LocalRightsCurrentSelection", System.Reflection.BindingFlags.NonPublic)!;
    var inputJson = new JsonSerializerOptions(JsonSerializerDefaults.Web) {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true
    };
    var request = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(new { organizationId=org, hubId=hub, accountRevision="1",
        expectedPolicySha256=new string('a',64), peerQuota=new { fromPort=1, toPort=2, maxFramesPerSecond=1200, authorization="rule" } }))!.AsObject();
    if (JsonSerializer.Deserialize(request.ToJsonString(), currentType, inputJson) is null) throw new InvalidOperationException("Valid quota request was not read");
    foreach (var invalid in new[] { "\"1200\"", "1.5", "-1", "true" })
    {
        var malformed = request.DeepClone(); malformed["peerQuota"]!["maxFramesPerSecond"] = System.Text.Json.Nodes.JsonNode.Parse(invalid);
        try { _ = JsonSerializer.Deserialize(malformed.ToJsonString(), currentType, inputJson); throw new InvalidOperationException("Malformed quota request was accepted"); }
        catch (JsonException) { }
    }
    var missing = request.DeepClone(); missing["peerQuota"]!.AsObject().Remove("maxFramesPerSecond");
    try { _ = JsonSerializer.Deserialize(missing.ToJsonString(), currentType, inputJson); throw new InvalidOperationException("Missing quota value was accepted"); }
    catch (JsonException) { }
    var clear = request.DeepClone(); clear["peerQuota"]!["maxFramesPerSecond"] = null;
    if (JsonSerializer.Deserialize(clear.ToJsonString(), currentType, inputJson) is null) throw new InvalidOperationException("Explicit removal was not read");
    var prepare = typeof(PolicyAuthoring).GetMethod("PreparePeerQuota", flags)!;
    object Input(uint from, uint to, uint? limit, string authorization) => Activator.CreateInstance(inputType, [from,to,limit,authorization])!;
    PolicyAuthoring.Policy Apply(PolicyAuthoring.Policy source, uint from, uint to, uint? limit, string authorization) =>
        (PolicyAuthoring.Policy)prepare.Invoke(null, [source, hub, Input(from,to,limit,authorization)])!;
    void Refused(PolicyAuthoring.Policy source, uint from, uint to, uint? limit, string authorization)
    {
        try { _ = Apply(source, from, to, limit, authorization); throw new InvalidOperationException("Peer quota unexpectedly accepted"); }
        catch (System.Reflection.TargetInvocationException error) when (error.InnerException is InvalidDataException) { }
    }
    var added = Apply(policy, 1, 2, 1500, "rule");
    var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
    var roundtrip = JsonSerializer.Deserialize<PolicyAuthoring.Policy>(JsonSerializer.Serialize(added, options), options)!;
    if (!roundtrip.PeerUnicastQuotas!.SequenceEqual(added.PeerUnicastQuotas!)) throw new InvalidOperationException("Peer quotas were lost on read");
    var before = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(policy,options))!.AsObject();
    var after = System.Text.Json.Nodes.JsonNode.Parse(JsonSerializer.Serialize(added,options))!.AsObject();
    before.Remove("peerUnicastQuotas"); after.Remove("peerUnicastQuotas");
    if (!System.Text.Json.Nodes.JsonNode.DeepEquals(before,after) || added.PeerUnicastQuotas?.Length != 3)
        throw new InvalidOperationException("Quota change altered another policy field");
    Refused(policy, 2, 1, 1500, "rule"); // no existing direction
    Refused(policy, 1, 2, 0, "rule");
    Refused(policy, 1, 2, 65537, "rule");
    Refused(policy, 1, 2, 1500, "segment");
    Refused(policy, 1, 2, null, "rule");
    Refused(policy with { SubjectBindings = policy.SubjectBindings.Select(item => item.HubId == hub && item.PortId == 2 ? item with { VlanId = 8 } : item).ToArray() }, 1, 2, 1500, "rule");
    Refused(policy with { SubjectBindings = policy.SubjectBindings.Select(item => item.HubId == hub && item.PortId == 2 ? item with { AllowedModes = ["l3"] } : item).ToArray() }, 1, 2, 1500, "rule");
    var certificate = new PolicyAuthoring.Binding([1],org,hub,1,7,[2,0,0,0,0,1],2000);
    string certificateHash = Convert.ToHexStringLower(SHA256.HashData([1]));
    var legacy = policy with { Bindings = [certificate], SubjectBindings = policy.SubjectBindings.Where(item => item.HubId != hub || item.PortId != 1).ToArray(),
        CertificateModeGrants = [new(hub,certificateHash,["l2"])], PeerUnicastQuotas = null };
    Refused(legacy, 1, 2, 1500, "rule");
    var removed = Apply(added, 1, 2, null, "rule");
    if (!removed.PeerUnicastQuotas!.SequenceEqual(policy.PeerUnicastQuotas!)) throw new InvalidOperationException("Other quotas changed");
    var segment = policy with { Rules = [R(other,1,2)], PeerUnicastQuotas = [Q(other,1,2)], EthernetSegments = [new(hub,7,null)] };
    var segmentAdded = Apply(segment,2,1,1200,"segment");
    if (segmentAdded.Rules.Length != segment.Rules.Length) throw new InvalidOperationException("Segment quota added an ACL");

    var retain = typeof(PolicyAuthoring).GetMethod("RetainPeerQuotas", flags)!;
    PolicyAuthoring.PeerUnicastQuota[]? Retain(PolicyAuthoring.Policy value) => (PolicyAuthoring.PeerUnicastQuota[]?)retain.Invoke(null,
        [value,hub,value.SubjectBindings,value.Bindings,value.CertificateModeGrants ?? [],value.Rules,value.EthernetSegments ?? []]);
    var droppedAcl = added with { Rules = added.Rules.Where(rule => !(rule.HubId == hub && rule.FromPort == 1 && rule.ToPort == 2)).ToArray() };
    var pruned = Retain(droppedAcl)!;
    if (pruned.Any(item => item.HubId == hub && item.FromPort == 1 && item.ToPort == 2) || pruned.Length != 2)
        throw new InvalidOperationException("ACL removal retained an annotation or removed a witness");
    var recreated = droppedAcl with { Rules = added.Rules, PeerUnicastQuotas = pruned };
    if (Retain(recreated)!.Any(item => item.HubId == hub && item.FromPort == 1 && item.ToPort == 2))
        throw new InvalidOperationException("Recreating an ACL revived a quota");
    var removedSegment = segmentAdded with { EthernetSegments = [] };
    if (Retain(removedSegment)!.Any(item => item.Authorization == "segment")) throw new InvalidOperationException("Segment quota survived segment removal");

    var plan = typeof(PolicyAuthoring).GetMethod("PlanLocalRevocation", flags)!;
    LocalHubAccountView disabled = new("fixture", false, [], [], [], Subject(2), []);
    var outcome = plan.Invoke(null, [added,hub,new LocalHubAccountsView("1",[],[disabled]),Subject(2)])!;
    var withdrawal = (PolicyAuthoring.Policy)outcome.GetType().GetProperty("Policy")!.GetValue(outcome)!;
    if (withdrawal.PeerUnicastQuotas is null || withdrawal.PeerUnicastQuotas.Length != 2 ||
        withdrawal.PeerUnicastQuotas.Any(item => item.HubId == hub && (item.FromPort == 2 || item.ToPort == 2)) ||
        !withdrawal.PeerUnicastQuotas.Contains(Q(hub,1,3)) || !withdrawal.PeerUnicastQuotas.Contains(Q(other,1,2)))
        throw new InvalidOperationException("Withdrawal did not preserve unrelated witnesses");
    LocalHubAccountView Account(int id, bool enabled) => new("test-" + id, enabled, [], [], [], Subject(id),
        [new("l2", enabled, []),new("l3", false, [])]);
    var reconcile = typeof(PolicyAuthoring).GetMethod("PlanLocalBindings", flags)!;
    var reconciliation = reconcile.Invoke(null, [added,hub,new LocalHubAccountsView("1",[],[Account(1,true),Account(2,false),Account(3,true)]),null,null])!;
    var reconciled = (PolicyAuthoring.Policy)reconciliation.GetType().GetProperty("Policy")!.GetValue(reconciliation)!;
    if (reconciled.PeerUnicastQuotas is null || reconciled.PeerUnicastQuotas.Length != 2 ||
        !reconciled.PeerUnicastQuotas.Contains(Q(hub,1,3)) || !reconciled.PeerUnicastQuotas.Contains(Q(other,1,2)))
        throw new InvalidOperationException("Reconciliation changed unrelated peer quotas");

    var observe = typeof(PolicyAuthoring).GetMethod("PolicyApplicationState", flags)!;
    string digest = new('a',64), changed = new('b',64);
    object? Observe(string revision, string hash) => observe.Invoke(null, [(ulong?)8,digest,(ulong?)1000,true,revision,hash,(ulong)200]);
    if ((string?)Observe("8",digest) != "applied" || (string?)Observe("7",digest) != "pending" || (string?)Observe("8",changed) != "error")
        throw new InvalidOperationException("Engine revision/hash observation accepted an incorrect publication");
    Console.WriteLine("PASS peer quota admin scope, refusals, withdrawals, witnesses and revision/hash observation fixture");
}

static void RunLocalRightsChecks()
{
    const string organization = "fixture-org", hub = "fixture-hub", otherHub = "fixture-other-hub";
    const string revokedHash = "2a7681806d4f62df696d5394e6a4ecdb3f0a47e82c9ba587594f8f69342a6070";
    string Subject(char digit) => "local:" + new string(digit, 32);
    PolicyAuthoring.SubjectBinding Bind(string targetHub, string subject, uint port, params string[] modes) =>
        new(organization, subject, targetHub, port, 7, [2, 0, 0, 0, 0, (int)port], modes);
    LocalHubAccountView Account(char digit, bool enabled, params string[] allowed) => new("test-" + digit, enabled, [], [], [],
        Subject(digit), [new("l2", allowed.Contains("l2"), []), new("l3", allowed.Contains("l3"), [])]);

    var update = Bind(hub, Subject('1'), 1, "l2");
    var remove = Bind(hub, Subject('2'), 2, "l2");
    var revoked = Bind(hub, Subject('3'), 3, "l2");
    var other = Bind(otherHub, Subject('2'), 2, "l2");
    var directory = Bind(hub, "S-1-5-21-100", 4, "l2");
    var certificate = new PolicyAuthoring.Binding([1, 2, 3], organization, hub, 5, 7, [2, 0, 0, 0, 0, 5]);
    PolicyAuthoring.Rule[] rules = [new(organization, hub, 4, 2), new(organization, hub, 2, 4),
        new(organization, otherHub, 2, 4), new(organization, hub, 1, 4)];
    var previous = new PolicyAuthoring.Policy(2, false, organization, 7, 800, 1600, 8, 8, [certificate], rules,
        [revokedHash], null, [update, remove, revoked, other, directory]);
    var desired = new LocalHubAccountsView("12", [], [Account('1', true, "l3"), Account('2', false, "l2"),
        Account('3', true, "l2"), Account('4', true, "l2"), Account('5', false)]);
    var method = typeof(PolicyAuthoring).GetMethod("PlanLocalBindings", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
    var result = method.Invoke(null, [previous, hub, desired, null, null]) ?? throw new InvalidOperationException("Missing plan");
    var view = JsonSerializer.SerializeToElement(result, result.GetType(), new JsonSerializerOptions(JsonSerializerDefaults.Web));
    var changes = view.GetProperty("changes").EnumerateArray().ToDictionary(item => item.GetProperty("subjectId").GetString()!);
    var blockers = view.GetProperty("blockers").EnumerateArray().ToDictionary(item => item.GetProperty("subjectId").GetString()!);
    var candidate = view.GetProperty("policy").Deserialize<PolicyAuthoring.Policy>(new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
    if (changes.Count != 2 || changes[Subject('1')].GetProperty("nextModes")[0].GetString() != "l3" ||
        changes[Subject('2')].GetProperty("nextModes").GetArrayLength() != 0 || candidate.SubjectBindings.Any(item => item.HubId == hub && item.SubjectSid == Subject('2')))
        throw new InvalidOperationException("Wrong scoped binding changes");
    if (blockers.Count != 2 || blockers[Subject('3')].GetProperty("reason").GetString() != "subject_revoked" ||
        blockers[Subject('4')].GetProperty("reason").GetString() != "binding_missing" || candidate.SubjectBindings.Any(item => item.SubjectSid == Subject('4')))
        throw new InvalidOperationException("Revocation relaxed or binding auto-provisioned");
    if (view.GetProperty("removedRules").GetArrayLength() != 2 || !candidate.Rules.SequenceEqual(rules[2..]) ||
        !candidate.RevokedSubjects.SequenceEqual(previous.RevokedSubjects) || candidate.ExpiresAt != previous.ExpiresAt ||
        candidate.SubjectBindings.Length != 4 || candidate.SubjectBindings.Skip(1).Select(item => (item.HubId, item.SubjectSid, item.PortId))
            .SequenceEqual(new[] { revoked, other, directory }.Select(item => (item.HubId, item.SubjectSid, item.PortId))) is false ||
        candidate.Bindings.Single().PortId != certificate.PortId)
        throw new InvalidOperationException("Unrelated policy data changed");
    Console.WriteLine("PASS local-rights plan preserves other hubs, other identities, expiry and revocations");

    // A normal rights application must release the L3 neighbor of a removed
    // account, while preserving other hubs and other neighbors.
    var removedL3 = Bind(hub, Subject('2'), 2, "l3");
    var keepNeighbor = new PolicyAuthoring.Neighbor("10.44.0.3", [2, 0, 0, 0, 0, 3]);
    var targetNeighbor = new PolicyAuthoring.Neighbor("10.44.0.2", removedL3.SourceMac);
    var routerForWithdrawal = new PolicyAuthoring.RouterInterface("router", hub, 80, 7, "10.44.0.1", "10.44.0.0", 24,
        [2, 0, 0, 0, 0, 80], 1500, [targetNeighbor, keepNeighbor]);
    var otherRouter = routerForWithdrawal with { Id = "other", HubId = otherHub };
    var routed = previous with { Bindings = [], SubjectBindings = [removedL3], Rules = [],
        Router = new([routerForWithdrawal, otherRouter], []) };
    var removal = method.Invoke(null, [routed, hub, new LocalHubAccountsView("1", [], [Account('2', false)]), null, null])!;
    var removedPolicy = (PolicyAuthoring.Policy)removal.GetType().GetProperty("Policy")!.GetValue(removal)!;
    if (!removedPolicy.Router!.Interfaces[0].Neighbors.SequenceEqual([keepNeighbor]) ||
        !removedPolicy.Router.Interfaces[1].Neighbors.SequenceEqual(otherRouter.Neighbors))
        throw new InvalidOperationException("Removing an L3 account left a stale router neighbor or changed another hub");
    var addNeighbor = typeof(PolicyAuthoring).GetMethod("AddLocalNeighbor", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
    var reassigned = (PolicyAuthoring.RouterInterface)addNeighbor.Invoke(null,
        [removedPolicy.Router.Interfaces[0], "10.44.0.2", new[] { 2, 0, 0, 0, 0, 4 }])!;
    if (!reassigned.Neighbors.Any(neighbor => neighbor.Address == "10.44.0.2" && neighbor.Mac.SequenceEqual([2, 0, 0, 0, 0, 4])))
        throw new InvalidOperationException("The withdrawn L3 address cannot be reassigned");
    var sharedMac = Bind(hub, Subject('4'), 4, "l3") with { SourceMac = removedL3.SourceMac };
    var sharedRoute = routed with { SubjectBindings = [removedL3, sharedMac] };
    var sharedRemoval = method.Invoke(null, [sharedRoute, hub,
        new LocalHubAccountsView("1", [], [Account('2', false), Account('4', true, "l3")]), null, null])!;
    var sharedPolicy = (PolicyAuthoring.Policy)sharedRemoval.GetType().GetProperty("Policy")!.GetValue(sharedRemoval)!;
    if (!sharedPolicy.Router!.Interfaces[0].Neighbors.SequenceEqual(routerForWithdrawal.Neighbors))
        throw new InvalidOperationException("A neighbor still used by another binding was removed");
    var sameMacCertificate = new PolicyAuthoring.Binding([1, 2, 3], organization, hub, 4, 7, removedL3.SourceMac);
    var certificateRoute = routed with { Bindings = [sameMacCertificate] };
    var certificateRemoval = method.Invoke(null, [certificateRoute, hub,
        new LocalHubAccountsView("1", [], [Account('2', false)]), null, null])!;
    var certificatePolicy = (PolicyAuthoring.Policy)certificateRemoval.GetType().GetProperty("Policy")!.GetValue(certificateRemoval)!;
    if (!certificatePolicy.Router!.Interfaces[0].Neighbors.SequenceEqual(routerForWithdrawal.Neighbors))
        throw new InvalidOperationException("A neighbor still used by a certificate binding was removed");

    var dualMode = removedL3 with { AllowedModes = ["l2", "l3"] };
    var routerRules = new[] { new PolicyAuthoring.Rule(organization, hub, 2, 80), new PolicyAuthoring.Rule(organization, hub, 80, 2) };
    var dualRoute = routed with { SubjectBindings = [dualMode], Rules = routerRules };
    var l2Only = method.Invoke(null, [dualRoute, hub, new LocalHubAccountsView("1", [], [Account('2', true, "l2")]), null, null])!;
    var l2Policy = (PolicyAuthoring.Policy)l2Only.GetType().GetProperty("Policy")!.GetValue(l2Only)!;
    if (!l2Policy.SubjectBindings.Single().AllowedModes.SequenceEqual(["l2"]) ||
        !l2Policy.Router!.Interfaces[0].Neighbors.SequenceEqual(routerForWithdrawal.Neighbors) || !l2Policy.Rules.SequenceEqual(routerRules))
        throw new InvalidOperationException("Removing L3 changed the retained L2 router configuration");
    Console.WriteLine("PASS L3 withdrawal releases only the unused scoped router neighbor and allows address reassignment");

    var ingress = new PolicyAuthoring.RouterInterface("fixture-router", hub, 80, 7, "10.44.0.1", "10.44.0.0", 24,
        [2, 0, 0, 0, 0, 80], 1500, [new("10.44.0.11", [2, 0, 0, 0, 0, 11])]);
    var topology = previous with
    {
        Rules = [], Bindings = [],
        SubjectBindings = [update, remove with { VlanId = 9 }, other],
        Router = new([ingress], []), EthernetSegments = [new(hub, 9, new(90, "11111111-2222-3333-4444-555555555555"))]
    };
    var configuredAccounts = new LocalHubAccountsView("13", [], [Account('1', true, "l2"), Account('2', true, "l2"),
        Account('3', true, "l2"), Account('4', true, "l2"), Account('5', false, "l2"), Account('6', true, "l3")]);
    var basePlan = method.Invoke(null, [topology, hub, configuredAccounts, null, null])!;
    var add = typeof(PolicyAuthoring).GetMethod("AddLocalBindings", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
    var web = new JsonSerializerOptions(JsonSerializerDefaults.Web);
    object AddInput(char subject, uint port, ushort vlan, string mac, bool join, uint? router, string? neighbor, uint[] from, uint[] to) =>
        new { subjectId = Subject(subject), portId = port, vlanId = vlan, sourceMac = mac, joinEthernetSegment = join,
            routerPortId = router, neighborAddress = neighbor, fromPorts = from, toPorts = to };
    JsonElement Attach(params object[] inputs)
    {
        var request = JsonSerializer.Deserialize(JsonSerializer.SerializeToUtf8Bytes(inputs, web), add.GetParameters()[3].ParameterType, web);
        var planned = add.Invoke(null, [topology, hub, basePlan, request])!;
        return JsonSerializer.SerializeToElement(planned, planned.GetType(), web);
    }
    var l2 = AddInput('4', 41, 9, "02:00:00:00:00:41", true, null, null, [], []);
    var l3 = AddInput('6', 61, 7, "02:00:00:00:00:61", false, 80, "10.44.0.61", [80], [80]);
    var planned = Attach(l2, l3);
    var attached = planned.GetProperty("policy").Deserialize<PolicyAuthoring.Policy>(web)!;
    var attachedL2 = attached.SubjectBindings.Single(item => item.SubjectSid == Subject('4'));
    var attachedL3 = attached.SubjectBindings.Single(item => item.SubjectSid == Subject('6'));
    if (attachedL2.VlanId != 9 || attachedL2.PortId != 41 || !attachedL2.AllowedModes.SequenceEqual(new[] { "l2" }) ||
        attachedL3.VlanId != 7 || attachedL3.PortId != 61 || !attachedL3.AllowedModes.SequenceEqual(new[] { "l3" }) ||
        !attached.Rules.Select(rule => (rule.HubId, rule.FromPort, rule.ToPort)).SequenceEqual(new[] { (hub, 80u, 61u), (hub, 61u, 80u) }) ||
        attached.Router!.Interfaces.Single().Neighbors.Last().Address != "10.44.0.61" || ingress.Neighbors.Length != 1 ||
        !attached.EthernetSegments!.SequenceEqual(topology.EthernetSegments!) ||
        planned.GetProperty("blockers").EnumerateArray().Single().GetProperty("reason").GetString() != "subject_revoked")
        throw new InvalidOperationException("New attachment changed unrelated topology or bypassed effective rights");
    void Reject(string expected, params object[] inputs)
    {
        try { _ = Attach(inputs); }
        catch (System.Reflection.TargetInvocationException error) when (error.InnerException?.Message == expected) { return; }
        throw new InvalidOperationException("A new binding accepted invalid input: " + expected);
    }
    Reject("local_binding_subject_unavailable", AddInput('3', 31, 9, "02:00:00:00:00:31", true, null, null, [], []));
    Reject("local_binding_subject_unavailable", AddInput('5', 51, 9, "02:00:00:00:00:51", true, null, null, [], []));
    Reject("local_binding_subject_unavailable", l2, l2);
    Reject("local_binding_port_or_mac_in_use", AddInput('4', 90, 9, "02:00:00:00:00:41", true, null, null, [], []));
    Reject("local_binding_port_or_mac_in_use", AddInput('4', 41, 9, "02:00:00:00:00:02", true, null, null, [], []));
    Reject("local_binding_segment_confirmation_required", AddInput('4', 41, 9, "02:00:00:00:00:41", false, null, null, [], []));
    Reject("local_binding_rule_peer_invalid", AddInput('4', 41, 9, "02:00:00:00:00:41", true, null, null, [], [1]));
    Reject("local_binding_router_rules_required", AddInput('6', 61, 7, "02:00:00:00:00:61", false, 80, "10.44.0.61", [], [80]));
    Reject("local_binding_neighbor_invalid", AddInput('6', 61, 7, "02:00:00:00:00:61", false, 80, "10.44.0.255", [80], [80]));
    Reject("local_binding_neighbor_in_use", AddInput('6', 61, 7, "02:00:00:00:00:61", false, 80, "10.44.0.11", [80], [80]));
    Console.WriteLine("PASS new L2/L3 bindings preserve explicit attachment, ACL, address and revocation boundaries");

    string root = Path.Combine(Path.GetFullPath(".codex"), "g3-rights-lock-" + Guid.NewGuid().ToString("N"));
    try
    {
        var product = new ConfigurationStore(root);
        var empty = product.Read();
        product.Commit(empty with { Organizations = [new(organization, "Fixture")], Hubs = [new(hub, organization)] }, 0, "fixture", "fixture scope");
        var accounts = new LocalHubAccounts(root);
        var noChanges = new LocalHubAccountChange([], []);
        using (accounts.LockForRevision(organization, hub, "0", product))
        {
            try
            {
                accounts.Commit(organization, hub, noChanges, 0, product, "fixture", "concurrent fixture write");
                throw new InvalidOperationException("A write passed the publication lock");
            }
            catch (IOException) { }
        }
        var next = accounts.Commit(organization, hub, noChanges, 0, product, "fixture", "fixture write after release");
        if (next.Revision != "1") throw new InvalidOperationException("Publication lock was not released");
        bool staleRejected = false;
        try
        {
            using var stale = accounts.LockForRevision(organization, hub, "0", product);
        }
        catch (InvalidOperationException) { staleRejected = true; }
        if (!staleRejected) throw new InvalidOperationException("A stale account revision acquired the publication lock");
        using var current = accounts.LockForRevision(organization, hub, "1", product);
        Console.WriteLine("PASS publication lock blocks concurrent writes and rejects stale account revisions");
    }
    finally
    {
        if (Directory.Exists(root))
        {
            foreach (var file in Directory.EnumerateFiles(root)) File.Delete(file);
            Directory.Delete(root, false);
        }
    }
}

// Isolated ACL regression: no authority, key or service is created.
if(args.Contains("--custody-acl-only")){
 if(!OperatingSystem.IsWindows())throw new InvalidOperationException("Windows required");
 var flags=System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static;
 var guard=typeof(CommercialPolicyAuthoringApi).GetMethod("CustodianStorage",flags)??throw new InvalidOperationException();
 var issuer=typeof(CommercialPolicyAuthoringApi).GetMethod("AuthorityIssuerPath",flags)??throw new InvalidOperationException();
 var publications=typeof(CommercialPolicyAuthoringApi).GetMethod("PublicationDirectory",flags)??throw new InvalidOperationException();
 string temp=Path.Combine(Path.GetFullPath(".codex/softether-equivalence-20261117"),"kvp-custody-test-"+Guid.NewGuid().ToString("N"));
 StorageSecurity.EnsurePrivateDirectory(temp);
 void Guard(string path,bool directory,bool create)=>guard.Invoke(null,[path,directory,create]);
 try{
  string custody=Path.Combine(temp,"custody"),dir=Path.Combine(custody,"publications"),lockPath=Path.Combine(dir,"issuer.lock");
  Guard(custody,true,true);Guard(dir,true,true);Guard(lockPath,false,true);
  Guard(custody,true,true);Guard(dir,true,true);Guard(lockPath,false,true);
  using var identity=System.Security.Principal.WindowsIdentity.GetCurrent();
  var current=identity.User!;var system=new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid,null);
  foreach(string path in new[]{custody,dir,lockPath}){
   System.Security.AccessControl.FileSystemSecurity acl=Directory.Exists(path)?new DirectoryInfo(path).GetAccessControl():new FileInfo(path).GetAccessControl();
   var raw=new System.Security.AccessControl.RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(),0);
   if(raw.Owner!=current||raw.DiscretionaryAcl is null||Directory.Exists(path)&&(raw.ControlFlags&System.Security.AccessControl.ControlFlags.DiscretionaryAclProtected)==0)throw new InvalidOperationException("Custody owner or inheritance mismatch");
   foreach(System.Security.AccessControl.GenericAce ace in raw.DiscretionaryAcl)if(ace is not System.Security.AccessControl.CommonAce allowed||allowed.AceType!=System.Security.AccessControl.AceType.AccessAllowed||allowed.SecurityIdentifier!=current&&allowed.SecurityIdentifier!=system)throw new InvalidOperationException("Unexpected custody ACE");
  }
  if((string)issuer.Invoke(null,[temp])! !=Path.Combine(custody,"issuer.dpapi")||(string)publications.Invoke(null,[temp])! !=dir)throw new InvalidOperationException("Fresh paths mismatch");
  string legacy=Path.Combine(temp,"issuer.dpapi");File.WriteAllText(legacy,"fixture");
  if((string)issuer.Invoke(null,[temp])! !=legacy||(string)publications.Invoke(null,[temp])! !=Path.Combine(temp,"publications"))throw new InvalidOperationException("Legacy paths changed");
  File.WriteAllText(Path.Combine(custody,"issuer.dpapi"),"fixture");
  try{issuer.Invoke(null,[temp]);throw new InvalidOperationException("Ambiguous issuer accepted");}catch(System.Reflection.TargetInvocationException e)when(e.InnerException is InvalidDataException){}
  var unsafeAcl=new DirectoryInfo(custody).GetAccessControl();
  unsafeAcl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid,null),System.Security.AccessControl.FileSystemRights.FullControl,System.Security.AccessControl.AccessControlType.Allow));
  new DirectoryInfo(custody).SetAccessControl(unsafeAcl);byte[] before=new DirectoryInfo(custody).GetAccessControl().GetSecurityDescriptorBinaryForm();
  try{Guard(custody,true,true);throw new InvalidOperationException("Unsafe ACL accepted");}catch(System.Reflection.TargetInvocationException e)when(e.InnerException is InvalidDataException invalid&&invalid.Message.Contains("no automatic migration")){}
  if(!before.AsSpan().SequenceEqual(new DirectoryInfo(custody).GetAccessControl().GetSecurityDescriptorBinaryForm()))throw new InvalidOperationException("Unsafe ACL silently changed");
  Console.WriteLine("PASS custody owner, ACL, path selection, ambiguity and refusal without repair");
 }finally{
  // Remove only the exact disposable fixture files; unexpected content is kept.
  foreach(string path in new[]{Path.Combine(temp,"issuer.dpapi"),Path.Combine(temp,"custody","issuer.dpapi"),Path.Combine(temp,"custody","publications","issuer.lock")})File.Delete(path);
  foreach(string path in new[]{Path.Combine(temp,"custody","publications"),Path.Combine(temp,"custody"),temp})if(Directory.Exists(path))Directory.Delete(path,false);
 }
 return;
}

// Independent endpoint and address fixtures; no machine certificate or live network required.
string fixturePin=new('A',64);
void Endpoint(bool expected,string url,string? pin,string[]? networks)
{
 if(AdministratorAccess.ValidEndpoint(url,pin,networks)!=expected)throw new InvalidOperationException("Management endpoint validation: "+url);
}
Endpoint(true,"http://127.0.0.1:5090",null,null);
Endpoint(true,"https://vpn.example.test:9443",fixturePin,["192.0.2.0/24"]);
foreach(string invalid in new[]{"http://vpn.example.test:9443","https://vpn.example.test:9443/","https://user@vpn.example.test:9443","https://vpn.example.test:9443/path","https://vpn.example.test:9443?x=1","https://vpn.example.test:9443#x","https://192.0.2.1:9443","https://VPN.EXAMPLE.TEST:9443"})Endpoint(false,invalid,fixturePin,["192.0.2.0/24"]);
Endpoint(false,"https://vpn.example.test:9443",null,["192.0.2.0/24"]);
Endpoint(false,"https://vpn.example.test:9443","1234",["192.0.2.0/24"]);
Endpoint(false,"https://vpn.example.test:9443",fixturePin,null);
Endpoint(false,"https://vpn.example.test:9443",fixturePin,["invalid"]);
if(!AdministratorAccess.RemoteAllowed(IPAddress.Parse("::ffff:192.0.2.42"),["192.0.2.0/24"])||AdministratorAccess.RemoteAllowed(IPAddress.Parse("192.0.3.1"),["192.0.2.0/24"])||!AdministratorAccess.RemoteAllowed(IPAddress.IPv6Loopback,null)||AdministratorAccess.RemoteAllowed(null,["0.0.0.0/0"]))throw new InvalidOperationException("Management remote address filtering");
var oldAccess=new AdministratorAccess("fixture-admin","http://127.0.0.1:5090",Convert.ToBase64String(new byte[32]),Convert.ToBase64String(new byte[32]),600000);
byte[] oldJson=JsonSerializer.SerializeToUtf8Bytes(oldAccess);var oldRoundtrip=JsonSerializer.Deserialize<AdministratorAccess>(oldJson)!;
if(oldRoundtrip!=oldAccess||Encoding.UTF8.GetString(oldJson).Contains("ServerCertificateSha256")||Encoding.UTF8.GetString(oldJson).Contains("AllowedRemoteNetworks"))throw new InvalidOperationException("Legacy access serialization changed");
try{using var badCertificate=CommercialControl.ManagementCertificate("invalid");throw new InvalidOperationException("Invalid certificate accepted");}catch(InvalidDataException){}
Console.WriteLine("PASS management endpoint validation, legacy JSON, remote CIDRs, invalid certificate pin");
var repository=new DirectoryInfo(Environment.CurrentDirectory);while(repository is not null&&!File.Exists(Path.Combine(repository.FullName,"AGENTS.md")))repository=repository.Parent;
if(repository is null)throw new InvalidOperationException("Repository root unavailable");Directory.SetCurrentDirectory(repository.FullName);
string root=Path.Combine(Path.GetFullPath(".codex/softether-equivalence-20261117"),"auth-fixture-"+Guid.NewGuid().ToString("N"));
StorageSecurity.EnsurePrivateDirectory(root);
string tokenPath=Path.Combine(root,"administrator.token");
byte[] secret=Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
using(var file=DirectoryAuthenticationStore.PrivateFile(tokenPath)){file.Write(secret);file.Flush(true);}
var app=CommercialControl.Build(["--data-dir",root,"--admin-token-file",tokenPath,"--administrator-id","qa-admin","--management-url","http://127.0.0.1:0"]);
bool machineOwnedFiles=false;
if(OperatingSystem.IsWindows()&&new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent()).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)){
 try{using var probe=new FileInfo(Path.Combine(root,"machine-ownership.probe")).Create(FileMode.CreateNew,System.Security.AccessControl.FileSystemRights.FullControl,FileShare.None,4096,FileOptions.WriteThrough,StorageSecurity.CreateMachineCredentialSecurity());machineOwnedFiles=true;}
 catch(UnauthorizedAccessException){}catch(IOException error)when((error.HResult&0xffff)==1307){}
}
var results=new List<object>();int httpChecks=0;
const string fixtureAuditReason="Qualification locale indépendante";
async Task<JsonDocument> Check(string name,HttpClient client,string path,HttpStatusCode expected,HttpMethod? method=null,string? json=null,bool audit=false,string? match=null){
 using var request=new HttpRequestMessage(method??HttpMethod.Get,path);
 if(json is not null)request.Content=new StringContent(json,Encoding.UTF8,"application/json");
 if(audit){request.Headers.Add("X-Change-Reason",Uri.EscapeDataString(fixtureAuditReason));request.Headers.Add("X-Change-Reason-Encoding","uri-component");}
 if(match is not null)request.Headers.TryAddWithoutValidation("If-Match",match);
 using var response=await client.SendAsync(request);
 if(response.StatusCode!=expected)throw new InvalidOperationException(name+": HTTP "+(int)response.StatusCode+" expected "+(int)expected);
 var bytes=await response.Content.ReadAsByteArrayAsync();
 httpChecks++;results.Add(new{name,kind="http_component",status=(int)response.StatusCode});
 return bytes.Length>0?JsonDocument.Parse(bytes):JsonDocument.Parse("null");
}
try{
 // Pure regression fixtures taken from the native status wire contract. These
 // validate parsing only and must never be described as live observations.
 var parseRuntime=typeof(CommercialSessionsApi).GetMethod("ParseRuntime",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static)??throw new InvalidOperationException();
 object listener=new{id="one",instance_id="commercial-tls",type="tls_tcp",bind="192.0.2.1",port=443,state="stopped",last_error=(string?)null,active_sessions=0UL,frames_sent=ulong.MaxValue,frames_received=2UL,bytes_sent=3UL,bytes_received=4UL,metrics_unavailable=new[]{"connections_accepted","admissions_rejected","connections_dropped"}};
 object spec=new{id="one",enabled=true,type="tls_tcp",bind="192.0.2.1",port=443,certificate_ref="configured"};
 byte[] wire=JsonSerializer.SerializeToUtf8Bytes(new{version=1,mode="COMMERCIAL",organization_id="qa-org",revision=1,configuration=new{schema_version=1,revision=1,listeners=new[]{spec}},last_attempts=Array.Empty<object>(),audit_error=(string?)null,listeners=new[]{listener}});
 var parsed=parseRuntime.Invoke(null,[wire,"qa-org",true])??throw new InvalidOperationException("Commercial stopped listener rejected");
 using(var normalized=JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(parsed,new JsonSerializerOptions(JsonSerializerDefaults.Web))))if(normalized.RootElement.GetProperty("listeners")[0].GetProperty("framesSent").GetString()!=ulong.MaxValue.ToString(System.Globalization.CultureInfo.InvariantCulture))throw new InvalidOperationException("Counter precision lost");
 results.Add(new{name="wire commercial stopped listener and unavailable metrics",kind="wire_fixture",accepted=true});
 if(parseRuntime.Invoke(null,[wire,"other-org",true]) is not null)throw new InvalidOperationException("Cross-organization status accepted");
 results.Add(new{name="wire cross-organization listener refused",kind="wire_fixture",accepted=false});
 var parsePreparedListeners=typeof(CommercialSessionsApi).GetMethod("ParseRuntimeCore",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static)!;
 var expectedEndpoint=new IPEndPoint(IPAddress.Parse("192.0.2.1"),443);
 bool ListenerVerified(byte[] status, string org, params IPEndPoint[] endpoints) =>
     parsePreparedListeners.Invoke(null,[status,org,true,endpoints,null]) is { } observation &&
     observation.GetType().GetProperty("Revision")?.GetValue(observation) is 1UL;
 var startupWire=System.Text.Json.Nodes.JsonNode.Parse(Encoding.UTF8.GetString(wire))!;
 startupWire["listeners"]![0]!["state"]="listening";
 byte[] listening=JsonSerializer.SerializeToUtf8Bytes(startupWire);
 if(!ListenerVerified(listening,"qa-org",expectedEndpoint)||ListenerVerified(wire,"qa-org",expectedEndpoint)||
     ListenerVerified(listening,"other-org",expectedEndpoint)||ListenerVerified(listening,"qa-org",new IPEndPoint(expectedEndpoint.Address,444))||
     ListenerVerified(listening,"qa-org",new IPEndPoint(IPAddress.IPv6Loopback,443))||
     ListenerVerified(listening,"qa-org",expectedEndpoint,new IPEndPoint(expectedEndpoint.Address,444)))
     throw new InvalidOperationException("Prepared TLS listener observation scope was not enforced");
 var secondListener=startupWire["listeners"]![0]!.DeepClone();
 secondListener["id"]="two";secondListener["instance_id"]="commercial-tls-two";secondListener["port"]=444;
 startupWire["listeners"]!.AsArray().Add(secondListener);
 var secondSpec = startupWire["configuration"]!["listeners"]![0]!.DeepClone();
 secondSpec["id"]="two"; secondSpec["port"]=444;
 startupWire["configuration"]!["listeners"]!.AsArray().Add(secondSpec);
 var secondEndpoint=new IPEndPoint(expectedEndpoint.Address,444);
 byte[] bothListening=JsonSerializer.SerializeToUtf8Bytes(startupWire);
 if(!ListenerVerified(bothListening,"qa-org",expectedEndpoint,secondEndpoint)||ListenerVerified(bothListening,"qa-org",expectedEndpoint))
     throw new InvalidOperationException("Mixed listeners must be observed together");
 bool WithWss() => parsePreparedListeners.Invoke(null, [JsonSerializer.SerializeToUtf8Bytes(startupWire), "qa-org", true,
     new[] { expectedEndpoint, secondEndpoint }, new HashSet<int> { 444 }]) is not null;
 if(WithWss()) throw new InvalidOperationException("TCP status cannot attest WSS");
 secondListener["type"]="wss_data";
 if(WithWss()) throw new InvalidOperationException("Live WSS contradicting persisted TLS configuration accepted");
 secondSpec["type"]="wss_data";
 if(!WithWss() || ListenerVerified(JsonSerializer.SerializeToUtf8Bytes(startupWire),"qa-org",expectedEndpoint,secondEndpoint))
     throw new InvalidOperationException("Exact WSS listener transport was not enforced");
 secondListener["type"]="tls_tcp"; secondSpec["type"]="tls_tcp";
 results.Add(new{name="wire WSS requires matching persisted and observed transport",kind="wire_fixture",accepted=true});
 startupWire["mode"]="PRODUCTION_TARGET";
 if(ListenerVerified(JsonSerializer.SerializeToUtf8Bytes(startupWire),"qa-org",expectedEndpoint,secondEndpoint))
     throw new InvalidOperationException("Lab status cannot confirm a commercial startup");
 results.Add(new{name="wire startup requires exact bound commercial TLS listeners",kind="wire_fixture",accepted=true});
 byte[] BridgeStatusWire(string state, string interfaceId, object? counters = null, ushort? vlanId = null, object? trunk = null) => JsonSerializer.SerializeToUtf8Bytes(new {
     version=2, mode="COMMERCIAL", organization="qa-org", engineState="available",
     hubs=Array.Empty<object>(), sessions=Array.Empty<object>(), localPorts=Array.Empty<object>(),
     bridges=new[] { new { hubId="qa-hub", portId=9, interfaceId, state, counters, vlanId, trunk } }
 });
 const string bridgeInterface="b9612b15-de1c-47b3-9334-fdf681f7e2d0";
 if(parseRuntime.Invoke(null,[BridgeStatusWire("open",bridgeInterface),"qa-org",false]) is null)
     throw new InvalidOperationException("Bridge handle observation rejected");
 results.Add(new{name="wire physical bridge handle state",kind="wire_fixture",accepted=true});
 if(parseRuntime.Invoke(null,[BridgeStatusWire("connected",bridgeInterface),"qa-org",false]) is not null ||
    parseRuntime.Invoke(null,[BridgeStatusWire("open",Guid.Empty.ToString()),"qa-org",false]) is not null)
     throw new InvalidOperationException("Invalid bridge observation accepted");
 results.Add(new{name="wire bridge connectivity and empty interface refused",kind="wire_fixture",accepted=false});
 var rawCount=ulong.MaxValue.ToString(System.Globalization.CultureInfo.InvariantCulture);
 var bridgeCounters=new { policyRevision="5", capturedFrames=rawCount, injectedFrames="0" };
 var idle = parseRuntime.Invoke(null,[BridgeStatusWire("idle",bridgeInterface,vlanId:7),"qa-org",false])
     ?? throw new InvalidOperationException("Idle bridge configuration not observed");
 using(var idleSnapshot=JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(idle,new JsonSerializerOptions(JsonSerializerDefaults.Web))))
     if(idleSnapshot.RootElement.GetProperty("bridges")[0].GetProperty("vlanId").GetUInt16()!=7)
         throw new InvalidOperationException("Idle bridge VLAN was not retained");
 if(parseRuntime.Invoke(null,[BridgeStatusWire("idle",bridgeInterface),"qa-org",false]) is not null ||
    parseRuntime.Invoke(null,[BridgeStatusWire("idle",bridgeInterface,bridgeCounters,7),"qa-org",false]) is not null)
     throw new InvalidOperationException("Ambiguous idle bridge observation accepted");
 results.Add(new{name="wire idle bridge preserves VLAN and refuses forwarding counters",kind="wire_fixture",accepted=true});
 var bridgeWithCounters=parseRuntime.Invoke(null,[BridgeStatusWire("open",bridgeInterface,bridgeCounters),"qa-org",false])
     ?? throw new InvalidOperationException("Valid bridge counters refused");
 using(var normalized=JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(bridgeWithCounters,new JsonSerializerOptions(JsonSerializerDefaults.Web))))
 {
     var counters = normalized.RootElement.GetProperty("bridges")[0].GetProperty("counters");
     if(counters.GetProperty("capturedFrames").GetString()!=rawCount || counters.TryGetProperty("oversizedCaptureRejections", out _))
         throw new InvalidOperationException("Bridge counter precision lost");
 }
 object BridgeRejections(string oversized, string rateLimited) => new
 { bridgeCounters.policyRevision, bridgeCounters.capturedFrames, bridgeCounters.injectedFrames, oversizedCaptureRejections = oversized, ingressRateLimitRejections = rateLimited };
 var bridgeWithRejections = parseRuntime.Invoke(null, [BridgeStatusWire("open", bridgeInterface, BridgeRejections(rawCount, rawCount)), "qa-org", false])
     ?? throw new InvalidOperationException("Valid bridge rejection counters refused");
 using (var normalized = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(bridgeWithRejections, new JsonSerializerOptions(JsonSerializerDefaults.Web))))
 {
     var counters = normalized.RootElement.GetProperty("bridges")[0].GetProperty("counters");
     if (counters.GetProperty("oversizedCaptureRejections").GetString() != rawCount ||
         counters.GetProperty("ingressRateLimitRejections").GetString() != rawCount)
         throw new InvalidOperationException("Bridge rejection counter precision lost");
 }
 if(parseRuntime.Invoke(null,[BridgeStatusWire("open",bridgeInterface,new { bridgeCounters.policyRevision, capturedFrames="18446744073709551616", bridgeCounters.injectedFrames }),"qa-org",false]) is not null)
     throw new InvalidOperationException("Overflowing bridge counter accepted");
 if (parseRuntime.Invoke(null, [BridgeStatusWire("open", bridgeInterface, BridgeRejections("18446744073709551616", "7")), "qa-org", false]) is not null ||
     parseRuntime.Invoke(null, [BridgeStatusWire("open", bridgeInterface, BridgeRejections("7", "18446744073709551616")), "qa-org", false]) is not null)
     throw new InvalidOperationException("Overflowing bridge rejection counter accepted");
 results.Add(new{name="wire bridge counters preserve precision and reject overflow",kind="wire_fixture",accepted=true});
 object QueueCounters(string full, string closed) => new { policyRevision="5", full, closed };
 object? QueuedPorts(object counters) => parseRuntime.Invoke(null, [JsonSerializer.SerializeToUtf8Bytes(new {
     version=2, mode="COMMERCIAL", organization="qa-org", engineState="available",
     hubs=new[] { new { id="qa-hub", ports=new[] { new { id=1, state="connected", deliveryQueue=counters } },
         counters=new { received="1", receivedBytes="60", forwarded="1", forwardedBytes="60", dropped="0", rateLimited="0", macFlaps="0" } } },
     sessions=Array.Empty<object>(), localPorts=Array.Empty<object>()
 }), "qa-org", false]);
 var queuedPorts = QueuedPorts(QueueCounters(rawCount, "2")) ?? throw new InvalidOperationException("Port queue counters refused");
 using (var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(queuedPorts, new JsonSerializerOptions(JsonSerializerDefaults.Web))))
 {
     var port = json.RootElement.GetProperty("hubs")[0].GetProperty("ports")[0];
     if (port.GetProperty("admission").GetString() != "admitted" ||
         port.GetProperty("deliveryQueue").GetProperty("full").GetString() != rawCount ||
         port.GetProperty("deliveryQueue").GetProperty("closed").GetString() != "2")
         throw new InvalidOperationException("Port queue information lost");
 }
 object? QueuedBridge(object queue) => parseRuntime.Invoke(null, [BridgeStatusWire("open", bridgeInterface,
     new { bridgeCounters.policyRevision, bridgeCounters.capturedFrames, bridgeCounters.injectedFrames, deliveryQueue=queue }), "qa-org", false]);
 if (QueuedPorts(QueueCounters("18446744073709551616", "2")) is not null ||
     QueuedPorts(QueueCounters("5", "-1")) is not null ||
     QueuedBridge(QueueCounters("2", rawCount)) is null ||
     QueuedBridge(QueueCounters("2", "18446744073709551616")) is not null ||
     QueuedBridge(new { policyRevision="4", full="1", closed="2" }) is not null)
     throw new InvalidOperationException("Invalid queue counter handling");
 results.Add(new { name="wire full and closed queue counters for admitted port and bridge", kind="wire_fixture", accepted=true });
 object? Trunk(int[] vlans, int? native) => parseRuntime.Invoke(null, [BridgeStatusWire("open", bridgeInterface, bridgeCounters, 7,
     new { allowedVlans=vlans, nativeVlan=native }), "qa-org", false]);
 var observedTrunk = Trunk([7, 8], null) ?? throw new InvalidOperationException("A valid tagged-only trunk was refused");
 using (var json = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(observedTrunk, new JsonSerializerOptions(JsonSerializerDefaults.Web))))
 {
     var scope = json.RootElement.GetProperty("bridges")[0].GetProperty("trunk");
     if (!scope.GetProperty("allowedVlans").EnumerateArray().Select(vlan => vlan.GetInt32()).SequenceEqual([7, 8]) ||
         scope.GetProperty("nativeVlan").ValueKind != JsonValueKind.Null) throw new InvalidOperationException("Trunk scope was changed by the API");
 }
 if (Trunk([7, 8], 8) is null || Trunk([7, 7], null) is not null || Trunk([8], null) is not null || Trunk([7, 8], 9) is not null)
     throw new InvalidOperationException("The engine trunk observation contract was not enforced");
 results.Add(new { name="wire bridge trunk scope preserves allowed and native VLANs", kind="wire_fixture", accepted=true });
 var sessionType=typeof(CommercialSessionsApi).GetNestedType("EngineSession",System.Reflection.BindingFlags.NonPublic)??throw new InvalidOperationException();
 var validate=typeof(CommercialSessionsApi).GetMethod("ValidSessionIdentity",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static)??throw new InvalidOperationException();
 string hash=new('a',64);
 foreach(var sample in new[]{new{type="certificate",state="admitted",layer=(string?)"L2",sid=(string?)null,cert=(string?)hash,allowed=true},new{type="certificate",state="admitted",layer=(string?)"L3",sid=(string?)null,cert=(string?)hash,allowed=true},new{type="certificate",state="connected",layer=(string?)null,sid=(string?)null,cert=(string?)hash,allowed=true},new{type="directory",state="admitted",layer=(string?)"L3",sid=(string?)"S-1-5-21-1-2-3-1000",cert=(string?)null,allowed=true},new{type="certificate",state="admitted",layer=(string?)"L3",sid=(string?)"S-1-5-21-1-2-3-1000",cert=(string?)hash,allowed=false}}){
  byte[] json=JsonSerializer.SerializeToUtf8Bytes(new{hubId="qa-hub",portId=1,generation=new string('b',32),state=sample.state,certificateThumbprint=sample.cert,identity_type=sample.type,directory_subject_id=sample.sid,certificate_sha256=sample.cert,layer=sample.layer});
  var item=JsonSerializer.Deserialize(json,sessionType,new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
  if((bool)validate.Invoke(null,[item])! !=sample.allowed)throw new InvalidOperationException("Session identity contract mismatch");
  results.Add(new{name="wire session "+sample.type+" "+sample.state+" "+sample.layer+" expected "+sample.allowed,kind="wire_fixture",accepted=sample.allowed});
 }
 string accountId="local:"+new string('d',32);
 bool AcceptsAccount(string account,string state,string? layer,string? certificateHash,string type="certificate",string? sid=null)
 {
     byte[] wireAccount=JsonSerializer.SerializeToUtf8Bytes(new{hubId="qa-hub",portId=1,generation=new string('b',32),
         state,layer,certificateThumbprint=type=="certificate"?hash:null,certificate_sha256=certificateHash,
         identity_type=type, directory_subject_id=sid, local_account_id=account});
     var item=JsonSerializer.Deserialize(wireAccount,sessionType,new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
     return validate.Invoke(null,[item]) is true;
 }
 if(!AcceptsAccount(accountId,"admitted","L2",hash)||AcceptsAccount("S-1-5-21-1","admitted","L2",hash)||
     AcceptsAccount(accountId,"connected",null,hash)||AcceptsAccount(accountId,"admitted","L3",null)||
     AcceptsAccount(accountId,"admitted","L2",null,"directory","S-1-5-21-1"))
     throw new InvalidOperationException("Invalid local account attribution in a session snapshot");
 results.Add(new{name="wire signed certificate session attributes only a verified local account",kind="wire_fixture",accepted=true});
 await app.StartAsync();
 string url=app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
 using var anonymous=new HttpClient{BaseAddress=new Uri(url)};
 using var authenticated=new HttpClient{BaseAddress=new Uri(url)};
 authenticated.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Bearer",Encoding.ASCII.GetString(secret));
 authenticated.DefaultRequestHeaders.Add("Origin",url);
 const string passwordSigner = "/api/v1/policy-authoring/password-network-signer/qa-org";
 using (await Check("anonymous signer read denied", anonymous, passwordSigner, HttpStatusCode.Unauthorized)) { }
 using (await Check("anonymous signer update denied", anonymous, passwordSigner, HttpStatusCode.Unauthorized,
     HttpMethod.Put, """{"source":"disabled","certificateSha256":null}""", true, "0")) { }
 foreach(string path in new[]{"/api/v1/administration/capabilities","/api/v1/administration/diagnostics","/api/v1/administration/clients","/api/v1/administration/protocols","/api/v1/admin/session","/api/v1/engine-setup/server-certificates","/api/v1/engine-setup/policy/recovery","/api/v1/policy-authoring/state","/api/v1/directory-authentication/qa-org/users?query=qa"})
  using(await Check("anonymous denied "+path,anonymous,path,HttpStatusCode.Unauthorized)){}
 using(await Check("anonymous authority denied",anonymous,"/api/v1/policy-authoring/prepare",HttpStatusCode.Unauthorized,HttpMethod.Post,"{}")){}
 using(await Check("anonymous combined installation denied",anonymous,"/api/v1/engine-setup/provision/install",HttpStatusCode.Unauthorized,
     HttpMethod.Post,"{\"startImmediately\":true}")){}
 const string restartPath = "/api/v1/engine-setup/provision/restart";
 using(await Check("anonymous engine restart denied",anonymous,restartPath,HttpStatusCode.Unauthorized,HttpMethod.Post,"{}")){}
 using(var restart=await Check("engine restart requires exact scope",authenticated,restartPath,HttpStatusCode.BadRequest,
     HttpMethod.Post,JsonSerializer.Serialize(new { reason=fixtureAuditReason }),true))
     if(restart.RootElement.GetProperty("reason").GetString()!="invalid_engine_restart_scope")
         throw new InvalidOperationException("Unscoped engine restart was not rejected by the request validator");
 using(await Check("engine restart refuses configuration replacement",authenticated,restartPath,HttpStatusCode.BadRequest,HttpMethod.Post,
     JsonSerializer.Serialize(new { organizationId="qa-org", engineConfigPath="ignored", reason=fixtureAuditReason }),true)){}
 using(await Check("engine restart cannot provision an unconfigured instance",authenticated,restartPath,HttpStatusCode.Conflict,HttpMethod.Post,
     JsonSerializer.Serialize(new { organizationId="qa-org", reason=fixtureAuditReason }),true)){}
 if(Directory.Exists(Path.Combine(root,"engine-provision")))
     throw new InvalidOperationException("Engine restart modified an unconfigured instance");
 const string automaticStartupPath = "/api/v1/engine-setup/provision/automatic-start";
 using(await Check("anonymous startup option denied",anonymous,automaticStartupPath+"?organization=qa-org",HttpStatusCode.Unauthorized)){}
 using(await Check("anonymous startup change denied",anonymous,automaticStartupPath,HttpStatusCode.Unauthorized,HttpMethod.Put,"{}")){}
 using(var startup=await Check("unconfigured startup remains unavailable",authenticated,automaticStartupPath+"?organization=qa-org",HttpStatusCode.OK))
     if(startup.RootElement.GetProperty("state").GetString()!="unavailable"||
         File.Exists(Path.Combine(root,"engine-automatic-start.json")))
         throw new InvalidOperationException("Reading an unconfigured startup option registered an automatic action");
 if (OperatingSystem.IsWindows())
 {
     string renewalWithoutStart=JsonSerializer.Serialize(new { reason=fixtureAuditReason, acceptAutomaticRenewalRestart=true });
     using var refused=await Check("initial renewal requires a verified startup operation",authenticated,"/api/v1/engine-setup/provision/install",
         HttpStatusCode.Conflict,HttpMethod.Post,renewalWithoutStart,true);
     if(refused.RootElement.GetProperty("reason").GetString()!="automatic_renewal_requires_verified_start"||
         File.Exists(Path.Combine(root,"automatic-renewal.json")))
         throw new InvalidOperationException("Installation without startup could request a renewal delegation");
 }
 foreach(string action in new[]{"prepare","confirm"})using(await Check("anonymous policy transition denied "+action,anonymous,"/api/v1/engine-setup/policy/"+action,HttpStatusCode.Unauthorized,HttpMethod.Post,"{}")){}
 using(await Check("invalid policy transition review refused",authenticated,"/api/v1/engine-setup/policy/confirm",HttpStatusCode.Conflict,HttpMethod.Post,"{\"reviewId\":\"missing\",\"confirmationSha256\":\"invalid\",\"acceptInterruption\":true}")){}
 using(await Check("anonymous update mutation denied",anonymous,"/api/v1/administration/updates/qa-org/configure",HttpStatusCode.Unauthorized,HttpMethod.Post,"{}")){}
 using(var configuration=await Check("fresh authenticated configuration",authenticated,"/api/v1/configuration",HttpStatusCode.OK)){
  if(configuration.RootElement.GetProperty("organizations").GetArrayLength()!=0||configuration.RootElement.GetProperty("hubs").GetArrayLength()!=0)throw new InvalidOperationException("Business defaults were created");
 }
 using(var caps=await Check("authenticated capabilities",authenticated,"/api/v1/administration/capabilities",HttpStatusCode.OK)){
  if(caps.RootElement.GetProperty("schema").GetInt32()!=1||caps.RootElement.GetProperty("features").GetArrayLength()<9)throw new InvalidOperationException("Missing operations");
  foreach(var feature in caps.RootElement.GetProperty("features").EnumerateArray())if(feature.GetProperty("qualification").GetString()!="unverified")throw new InvalidOperationException("Invented qualification");
 }
 using(var session=await Check("actual administrator identity",authenticated,"/api/v1/admin/session",HttpStatusCode.OK)){
  if(session.RootElement.GetProperty("administratorId").GetString()!="qa-admin"||!session.RootElement.GetProperty("authenticated").GetBoolean())throw new InvalidOperationException("Incorrect actor");
 }
 using(var authority=await Check("fresh authority state is empty",authenticated,"/api/v1/policy-authoring/state",HttpStatusCode.OK))if(authority.RootElement.GetProperty("authorities").GetArrayLength()!=0||Directory.Exists(Path.Combine(root,"policy-authority")))throw new InvalidOperationException("Read created an authority");
 using(var context=await Check("policy context advertises seven day maximum",authenticated,"/api/v1/policy-authoring/context",HttpStatusCode.OK,HttpMethod.Post,"{}"))
  if(context.RootElement.GetProperty("maximumApprovalSeconds").GetInt32()!=14400||context.RootElement.GetProperty("maximumPolicySeconds").GetInt32()!=604800||context.RootElement.GetProperty("trustInstalled").GetBoolean())throw new InvalidOperationException("Policy validity context mismatch");
 using(await Check("invalid certificate selection refused before store access",authenticated,"/api/v1/engine-setup/server-certificates/select",HttpStatusCode.BadRequest,HttpMethod.Post,"{\"sha256\":\"invalid\"}",true)){}
 const string serverRequests = "/api/v1/engine-setup/server-certificates/requests";
 using (await Check("anonymous certificate request inventory denied",anonymous,serverRequests,HttpStatusCode.Unauthorized)) { }
 using (var emptyRequests=await Check("initial server certificate requests empty",authenticated,serverRequests,HttpStatusCode.OK))
     if (emptyRequests.RootElement.GetProperty("requests").GetArrayLength()!=0) throw new InvalidOperationException("Unexpected certificate request");
 if (OperatingSystem.IsWindows())
 {
     string requestId=Guid.NewGuid().ToString("D");
     string invalidRequest=JsonSerializer.Serialize(new { requestId, dnsName="*.example.test" });
     using (await Check("anonymous certificate request creation denied",anonymous,serverRequests,HttpStatusCode.Unauthorized,HttpMethod.Post,invalidRequest,true)) { }
     using (await Check("wildcard certificate request refused before generating key",authenticated,serverRequests,HttpStatusCode.BadRequest,HttpMethod.Post,invalidRequest,true)) { }
     using (await Check("issued certificate cannot be installed for a missing request",authenticated,serverRequests+"/"+requestId+"/certificate",
         HttpStatusCode.NotFound,HttpMethod.Post,"{\"certificateBase64\":\"AA==\"}",true)) { }
     if (Directory.Exists(Path.Combine(root,"server-certificate-requests"))) throw new InvalidOperationException("Refused requests created state");
 }
 if(Directory.Exists(Path.Combine(root,"selected-server-certificates")))throw new InvalidOperationException("Invalid input created certificate state");
 string next=JsonSerializer.Serialize(new{schemaVersion=1,revision=0,organizations=new[]{new{id="qa-org",name="Explicit independent QA organization"}},hubs=Array.Empty<object>(),addressPools=Array.Empty<object>(),routes=Array.Empty<object>(),acl=Array.Empty<object>(),transports=Array.Empty<object>(),modules=Array.Empty<object>(),pkiProviders=Array.Empty<object>(),trustAnchors=Array.Empty<object>()});
 using(await Check("configuration requires audit",authenticated,"/api/v1/configuration",HttpStatusCode.BadRequest,HttpMethod.Put,next,match:"0")){}
 using(var stored=await Check("explicit fixture organization saved",authenticated,"/api/v1/configuration",HttpStatusCode.OK,HttpMethod.Put,next,true,"0"))if(stored.RootElement.GetProperty("revision").GetInt32()!=1)throw new InvalidOperationException("Revision not advanced");
 const string disabledSigner = """{"source":"disabled","certificateSha256":null}""";
 using (var signer = await Check("signer starts disabled", authenticated, passwordSigner, HttpStatusCode.OK))
     if (signer.RootElement.GetProperty("revision").GetInt32() != 0 || signer.RootElement.GetProperty("signerAvailable").GetBoolean())
         throw new InvalidOperationException("Absent signer configuration was activated");
 using (await Check("signer update requires audit", authenticated, passwordSigner, HttpStatusCode.BadRequest,
     HttpMethod.Put, disabledSigner, match: "0")) { }
 using (await Check("signer update requires revision", authenticated, passwordSigner, HttpStatusCode.BadRequest,
     HttpMethod.Put, disabledSigner, audit: true)) { }
 using (await Check("unknown org signer update denied", authenticated, passwordSigner.Replace("qa-org", "other-org"),
     HttpStatusCode.NotFound, HttpMethod.Put, disabledSigner, true, "0")) { }
 using (await Check("commercial signer missing without fallback", authenticated, passwordSigner, HttpStatusCode.Conflict,
     HttpMethod.Put, """{"source":"commercial_native","certificateSha256":null}""", true, "0")) { }
 using (var signer = await Check("administrator updates signer at exact revision", authenticated, passwordSigner,
     HttpStatusCode.OK, HttpMethod.Put, disabledSigner, true, "0"))
     if (signer.RootElement.GetProperty("revision").GetInt32() != 1)
         throw new InvalidOperationException("Signer update revision was not observed");
 using (await Check("stale signer update denied", authenticated, passwordSigner, HttpStatusCode.Conflict,
     HttpMethod.Put, disabledSigner, true, "0")) { }
 if(OperatingSystem.IsWindows())
 {
     using var refused=await Check("ordinary management process cannot enable startup",authenticated,automaticStartupPath,
         HttpStatusCode.Conflict,HttpMethod.Put,"{\"organizationId\":\"qa-org\",\"enabled\":true}",true);
     if(refused.RootElement.GetProperty("error").GetString()!="automatic_management_start_required")
         throw new InvalidOperationException("An interactive management process could delegate engine startup");
     using var disabled=await Check("startup disable without delegation is idempotent",authenticated,automaticStartupPath,
         HttpStatusCode.OK,HttpMethod.Put,"{\"organizationId\":\"qa-org\",\"enabled\":false}",true);
     if(disabled.RootElement.GetProperty("enabled").GetBoolean()||File.Exists(Path.Combine(root,"engine-automatic-start.json")))
         throw new InvalidOperationException("Disabling startup created a startup delegation");
 }
 if (OperatingSystem.IsWindows())
 {
     const string preparePath = "/api/v1/engine-setup/provision/prepare";
     string publicCertificate = Path.Combine(root,"setup-fixture.cer");
     using var setupKey = RSA.Create(2048);
     var setupRequest = new CertificateRequest("CN=setup.example.test",setupKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
     using var setupCertificate = setupRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddHours(1));
     using (var file = DirectoryAuthenticationStore.PrivateFile(publicCertificate)) file.Write(setupCertificate.RawData);
     string PrepareSetup(string managed, bool addExplicitPolicy = false)
     {
         var body = new Dictionary<string,object> { ["operationId"]=Guid.NewGuid().ToString("D"),["organizationId"]="qa-org",
             ["bindAddress"]="127.0.0.1",["port"]=443,["allowedPeers"]=Array.Empty<string>(),["serverCertificatePath"]=publicCertificate,
             ["reason"]=fixtureAuditReason,["managedProtection"]=managed };
         if (addExplicitPolicy) body["policy"] = new Dictionary<string,string>();
         return JsonSerializer.Serialize(body);
     }
     using (var noHub = await Check("first managed setup requires a hub",authenticated,preparePath,HttpStatusCode.Conflict,
         HttpMethod.Post,PrepareSetup("initial_local"),true,"1"))
         if (noHub.RootElement.GetProperty("error").GetString() != "initial_protection_requires_hub")
             throw new InvalidOperationException("New protection was considered without a hub");
     using (var absent = await Check("existing managed setup never creates protection",authenticated,preparePath,HttpStatusCode.Conflict,
         HttpMethod.Post,PrepareSetup("existing"),true,"1"))
         if (absent.RootElement.GetProperty("error").GetString() != "setup_protection_selection_required")
             throw new InvalidOperationException("Unverified trust was assumed for managed setup");
     using (var mixed = await Check("managed setup rejects explicit policy override",authenticated,preparePath,HttpStatusCode.BadRequest,
         HttpMethod.Post,PrepareSetup("initial_local",addExplicitPolicy:true),true,"1"))
         if (mixed.RootElement.GetProperty("error").GetString() != "invalid_managed_protection_selection")
             throw new InvalidOperationException("Managed setup accepted manual policy material");
     using (await Check("stale managed preparation rejected",authenticated,preparePath,HttpStatusCode.Conflict,
         HttpMethod.Post,PrepareSetup("initial_local"),true,"0")) { }
     if (Directory.Exists(Path.Combine(root,"policy-authority")) || Directory.EnumerateDirectories(root,"engine-preparation-*").Any())
         throw new InvalidOperationException("Refused preparations created protected state");
     string policyRoot = Path.Combine(root,"policy-authority");
     string authorities = Path.Combine(policyRoot,"authorities");
     string[] candidates = ["fixture-old", "fixture-current"];
     StorageSecurity.EnsurePrivateDirectory(policyRoot);
     StorageSecurity.EnsurePrivateDirectory(authorities);
     try
     {
         foreach (string id in candidates)
         {
             string candidate = Path.Combine(authorities,id);
             StorageSecurity.EnsurePrivateDirectory(candidate);
             using var entry = DirectoryAuthenticationStore.PrivateFile(Path.Combine(candidate,"authority.json"));
             JsonSerializer.Serialize(entry,new { version="kermaria-authority-catalog-v1", organizationId="qa-org", authorityId=id, createdBy="qa-admin" });
         }
         using var ambiguous = await Check("managed setup refuses multiple scoped authorities even if one is unavailable",authenticated,
             preparePath,HttpStatusCode.Conflict,HttpMethod.Post,PrepareSetup("existing"),true,"1");
         if (ambiguous.RootElement.GetProperty("error").GetString() != "setup_protection_selection_required")
             throw new InvalidOperationException("Managed setup tried to choose an authority from an ambiguous catalog");
     }
     finally
     {
         foreach (string id in candidates)
         {
             string candidate = Path.Combine(authorities,id);
             if (!Directory.Exists(candidate)) continue;
             File.Delete(Path.Combine(candidate,"authority.json"));
             Directory.Delete(candidate);
         }
         Directory.Delete(authorities);
         Directory.Delete(policyRoot);
     }
     File.Delete(publicCertificate);
 }
 using(await Check("stale revision refused",authenticated,"/api/v1/configuration",HttpStatusCode.Conflict,HttpMethod.Put,next,true,"0")){}
 using(await Check("configured diagnostics read",authenticated,"/api/v1/administration/diagnostics",HttpStatusCode.OK)){}
 using(var protocols=await Check("compiled protocols remain visible with unknown runtime",authenticated,"/api/v1/administration/protocols",HttpStatusCode.OK)){
  if(protocols.RootElement.GetProperty("runtimeAvailable").GetBoolean())throw new InvalidOperationException("Unobserved listeners invented");
  var organization = protocols.RootElement.GetProperty("organizations").EnumerateArray().Single();
  if (organization.GetProperty("state").GetString() != "unconfigured" || organization.GetProperty("data").ValueKind != JsonValueKind.Null)
      throw new InvalidOperationException("Missing engine connection was presented as observed");
 }
 using(var clients=await Check("missing session observation remains unconfigured",authenticated,"/api/v1/administration/clients",HttpStatusCode.OK)){
  string text=clients.RootElement.GetRawText();if(text.Contains("\"connected\""))throw new InvalidOperationException("Unobserved connection invented");
 }
 if (File.Exists(Path.Combine(root, "engine-connections.lock"))) throw new InvalidOperationException("Read created engine connection state");
 using(await Check("HA unqualified explicit refusal",authenticated,"/api/v1/administration/ha",HttpStatusCode.ServiceUnavailable)){}
 using(await Check("AD users unconfigured",authenticated,"/api/v1/directory-authentication/qa-org/users?query=qa",HttpStatusCode.ServiceUnavailable)){}
 const string localAccounts = "/api/v1/local-hub-accounts/qa-org/qa-hub";
 const string localApplication = localAccounts + "/application";
 using (await Check("anonymous local accounts denied", anonymous, localAccounts, HttpStatusCode.Unauthorized)) { }
 using (await Check("anonymous local policy observation denied", anonymous, localApplication, HttpStatusCode.Unauthorized)) { }
 using (await Check("unknown hub returns no accounts", authenticated, localAccounts, HttpStatusCode.NotFound)) { }
 using (await Check("unknown hub returns no application state", authenticated, localApplication, HttpStatusCode.NotFound)) { }
 const string trafficApplication = "/api/v1/hubs/qa-org/qa-hub/traffic-rules/application";
 const string bridgeOptions = "/api/v1/hubs/qa-org/qa-hub/bridge-options";
 const string automaticRenewal = "/api/v1/engine-setup/policy/automatic-renewal";
 const string checkpointProvider = "/api/v1/engine-setup/provision/checkpoint-provider";
 const string policyRecovery = "/api/v1/engine-setup/policy/recovery";
 using (await Check("anonymous ACL application denied", anonymous, trafficApplication, HttpStatusCode.Unauthorized)) { }
 using (await Check("unknown hub returns no ACL application", authenticated, trafficApplication, HttpStatusCode.NotFound)) { }
 using (await Check("anonymous bridge options denied", anonymous, bridgeOptions, HttpStatusCode.Unauthorized)) { }
 using (await Check("unknown hub returns no bridge options", authenticated, bridgeOptions, HttpStatusCode.NotFound)) { }
 using (await Check("anonymous automatic renewal status denied", anonymous, automaticRenewal, HttpStatusCode.Unauthorized)) { }
 using (await Check("anonymous checkpoint provider discovery denied", anonymous, checkpointProvider, HttpStatusCode.Unauthorized)) { }
 using (var provider = await Check("empty installation does not invent a checkpoint provider", authenticated, checkpointProvider, HttpStatusCode.OK))
     if (provider.RootElement.GetProperty("available").GetBoolean())
         throw new InvalidOperationException("A checkpoint provider was displayed without configuration");
 using (var recovery = await Check("fresh installation reports no indexed policy change in flight", authenticated, policyRecovery, HttpStatusCode.OK))
     if (recovery.RootElement.GetProperty("indexedPolicyChange").ValueKind != JsonValueKind.Null)
         throw new InvalidOperationException("A fresh installation shows an indexed policy change");
 string armRenewal = JsonSerializer.Serialize(new { organizationId = "qa-org", authorityId = "qa-authority", enabled = true });
 using (await Check("anonymous automatic renewal enable refused", anonymous, automaticRenewal,
     HttpStatusCode.Unauthorized, HttpMethod.Put, armRenewal, true)) { }
 using (var renewal = await Check("fresh installation has no automatic renewal delegation", authenticated, automaticRenewal, HttpStatusCode.OK))
     if (renewal.RootElement.GetProperty("state").GetString() != "not_configured" ||
         renewal.RootElement.GetProperty("canConfigure").GetBoolean() || renewal.RootElement.GetProperty("requiresServiceRestart").GetBoolean())
         throw new InvalidOperationException("Fresh installation activated renewal automatically");
 using (await Check("automatic renewal requires installed managed custody", authenticated, automaticRenewal,
     HttpStatusCode.Conflict, HttpMethod.Put, armRenewal, true)) { }
 if (File.Exists(Path.Combine(root, "automatic-renewal.json")))
     throw new InvalidOperationException("Unqualified authority could provision automatic renewal");
 var product = new ConfigurationStore(root);
 var current = product.Read();
 product.Commit(current with { Hubs = [new("qa-hub", "qa-org"), new("qa-other", "qa-org")] },
     current.Revision, "qa-admin", "isolated hub accounts fixture");
 const string radius = "/api/v1/hubs/qa-org/qa-hub/radius";
 using (await Check("anonymous RADIUS settings read refused", anonymous, radius, HttpStatusCode.Unauthorized)) { }
 using (var freshRadius = await Check("RADIUS unset on a new hub", authenticated, radius, HttpStatusCode.OK))
     if (freshRadius.RootElement.GetProperty("revision").GetString() != "0" ||
         freshRadius.RootElement.GetProperty("settings").ValueKind != JsonValueKind.Null)
         throw new InvalidOperationException("An unconfigured hub has a RADIUS provider");
 using (await Check("RADIUS configuration requires an existing hub", authenticated,
     "/api/v1/hubs/qa-org/no-hub/radius", HttpStatusCode.NotFound)) { }
 using (await Check("RADIUS settings reject unknown password fields", authenticated, radius, HttpStatusCode.BadRequest, HttpMethod.Put,
     "{\"settings\":null,\"password\":\"fixture\"}", true, "0")) { }
 using (await Check("RADIUS transport test requires a saved provider", authenticated, radius + "/verify-transport",
     HttpStatusCode.Conflict, HttpMethod.Post, null, true, "0")) { }
 using (var acl = await Check("ACL requires a linked engine", authenticated, trafficApplication, HttpStatusCode.OK))
     if (acl.RootElement.GetProperty("state").GetString() != "not_configured")
         throw new InvalidOperationException("Unconfigured ACL status was not distinguished");
 const string exportProfile = "/api/v1/hubs/qa-org/qa-hub/users/local:11111111111111111111111111111111/profile";
 string profileInput = JsonSerializer.Serialize(new { mode = "l2", serverAddress = "192.0.2.11",
     serverName = "vpn.example.test", adapterName = "Fixture VPN" });
 using (await Check("anonymous hub profile export refused", anonymous, exportProfile, HttpStatusCode.Unauthorized,
     HttpMethod.Post, profileInput, true)) { }
 using (var unavailable = await Check("hub profile requires the observed engine", authenticated, exportProfile,
     HttpStatusCode.Conflict, HttpMethod.Post, profileInput, true))
     if (unavailable.RootElement.GetProperty("error").GetString() != "profile_engine_unavailable")
         throw new InvalidOperationException("A hub profile was offered without an engine observation");
 const string prepareCurrent = "/api/v1/policy-authoring/local-rights/prepare-current";
 var groupChange = new { groupId = "staff", accounts = new[]
     { new { subjectId = "local:" + new string('a', 32), previousModes = Array.Empty<string>(), nextModes = new[] { "l2" } } } };
 using (var mixedGroup = await Check("group rights cannot include an ACL edit", authenticated, prepareCurrent,
     HttpStatusCode.BadRequest, HttpMethod.Post, JsonSerializer.Serialize(new
     { organizationId = "qa-org", hubId = "qa-hub", accountRevision = "0", group = groupChange, aclConfigurationRevision = 2 }), true))
     if (mixedGroup.RootElement.GetProperty("error").GetString() != "invalid_local_group_rights")
         throw new InvalidOperationException("Scoped group application accepted an unrelated ACL edit.");
 using (var unobservedGroup = await Check("group rights require an observed engine", authenticated, prepareCurrent,
     HttpStatusCode.Conflict, HttpMethod.Post, JsonSerializer.Serialize(new
     { organizationId = "qa-org", hubId = "qa-hub", accountRevision = "0", group = groupChange }), true))
     if (unobservedGroup.RootElement.GetProperty("error").GetString() != "local_rights_engine_unavailable")
         throw new InvalidOperationException("Scoped group application proceeded without an observed engine.");
 string revokeSubject = "local:" + new string('a', 32);
 string revokeWithOtherChange = JsonSerializer.Serialize(new { organizationId = "qa-org", hubId = "qa-hub",
     accountRevision = "0", revokeLocalSubjectId = revokeSubject, aclConfigurationRevision = product.Read().Revision });
 using (var invalidRevocation = await Check("single-account withdrawal refuses a simultaneous ACL change", authenticated, prepareCurrent,
     HttpStatusCode.BadRequest, HttpMethod.Post, revokeWithOtherChange, true))
     if (invalidRevocation.RootElement.GetProperty("error").GetString() != "invalid_local_revocation")
         throw new InvalidOperationException("The revocation endpoint accepted an unrelated change.");
 string revokeSelection = JsonSerializer.Serialize(new { organizationId = "qa-org", hubId = "qa-hub",
     accountRevision = "0", revokeLocalSubjectId = revokeSubject });
 using (var unavailableRevocation = await Check("single-account withdrawal requires an observed engine", authenticated, prepareCurrent,
     HttpStatusCode.Conflict, HttpMethod.Post, revokeSelection, true))
     if (unavailableRevocation.RootElement.GetProperty("error").GetString() != "local_rights_engine_unavailable")
         throw new InvalidOperationException("The revocation endpoint prepared unsigned runtime state.");
 const string confirmRights = "/api/v1/policy-authoring/local-rights/confirm";
 string unapprovedStart = JsonSerializer.Serialize(new { confirmationSha256 = new string('a', 64), startWhenStopped = true });
 using (var refusal = await Check("local restart requires application consent", authenticated, confirmRights,
     HttpStatusCode.BadRequest, HttpMethod.Post, unapprovedStart, true))
     if (refusal.RootElement.GetProperty("error").GetString() != "local_rights_application_consent_required")
         throw new InvalidOperationException("Local restart did not require explicit application consent");
 string missingRightsReview = JsonSerializer.Serialize(new { confirmationSha256 = new string('a', 64), applyToEngine = true, startWhenStopped = true });
 using (await Check("local restart cannot be queued without a live reviewed policy", authenticated, confirmRights,
     HttpStatusCode.Conflict, HttpMethod.Post, missingRightsReview, true)) { }
 if (File.Exists(Path.Combine(root, "confirmed-rights-application.json")))
     throw new InvalidOperationException("An unreviewed restart created a durable rights application");
 using (var unavailable = await Check("bridge options require observed engine policy", authenticated, bridgeOptions, HttpStatusCode.Conflict))
     if (unavailable.RootElement.GetProperty("error").GetString() != "bridge_engine_unavailable")
         throw new InvalidOperationException("Unobserved engine was presented as a source of bridge options");
 string unboundBridge = JsonSerializer.Serialize(new { organizationId = "qa-org", hubId = "qa-hub", accountRevision = "0",
     bridge = new { hubId = "qa-hub", vlanId = 55, interfaceId = Guid.NewGuid().ToString("D"),
         acknowledgedClientPorts = new[] { 7 }, acknowledgedNetworkConnection = true } });
 using (await Check("bridge preparation requires the reviewed policy digest", authenticated, prepareCurrent,
     HttpStatusCode.BadRequest, HttpMethod.Post, unboundBridge, true)) { }
 string aclSelection = JsonSerializer.Serialize(new { organizationId = "qa-org", hubId = "qa-hub",
     accountRevision = "0", aclConfigurationRevision = product.Read().Revision });
 using (await Check("anonymous ACL application preparation denied", anonymous, prepareCurrent,
     HttpStatusCode.Unauthorized, HttpMethod.Post, aclSelection, true)) { }
 using (var refusal = await Check("ACL-only application cannot proceed without engine", authenticated, prepareCurrent,
     HttpStatusCode.Conflict, HttpMethod.Post, aclSelection, true))
     if (refusal.RootElement.GetProperty("error").GetString() != "local_rights_engine_unavailable")
         throw new InvalidOperationException("ACL preparation reported the wrong missing-engine condition");
 async Task CheckPendingApplication(string expectedRevision)
 {
     using var reply = await Check("local policy pending at account revision " + expectedRevision, authenticated, localApplication, HttpStatusCode.OK);
     var observation = reply.RootElement;
     if (observation.GetProperty("desiredRevision").GetString() != expectedRevision ||
         observation.GetProperty("state").GetString() != "pending" ||
         observation.GetProperty("observationState").GetString() != "not_configured" ||
         observation.GetProperty("reason").GetString() != "engine_policy_unavailable" ||
         observation.GetProperty("policyRevision").ValueKind != JsonValueKind.Null ||
         observation.GetProperty("policySha256").ValueKind != JsonValueKind.Null ||
         observation.GetProperty("differences").GetArrayLength() != 0)
         throw new InvalidOperationException("Unreachable engine was presented as a confirmed policy");
 }
 await CheckPendingApplication("0");
 string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(18));
 var groups = new[] { new LocalHubGroup("allow", "Fixture allow", ["l2", "l3"], []),
     new LocalHubGroup("deny", "Fixture deny", [], ["l3"]) };
 var account = new LocalHubAccountInput("fixture-user", true, ["allow", "deny"], [], [], password);
 var webJson = new JsonSerializerOptions(JsonSerializerDefaults.Web);
 string change = JsonSerializer.Serialize(new LocalHubAccountChange(groups, [account]), webJson);
 using (await Check("local accounts require reason", authenticated, localAccounts, HttpStatusCode.BadRequest, HttpMethod.Put, change, match:"0")) { }
 string subject;
 using (var saved = await Check("local account and groups applied", authenticated, localAccounts, HttpStatusCode.OK, HttpMethod.Put, change, true, "0"))
 {
     var view = saved.RootElement.Deserialize<LocalHubAccountsView>(webJson)!;
     var entry = view.Accounts.Single();
     subject = entry.SubjectId;
     if (view.Revision != "1" || !LocalHubAccounts.ValidSubjectId(subject) ||
         !entry.Effective.Single(x => x.Mode == "l2").Allowed ||
         entry.Effective.Single(x => x.Mode == "l3") is not { Allowed: false, Sources: ["group:deny:deny", "group:allow:allow"] } ||
         saved.RootElement.GetRawText().Contains(password, StringComparison.Ordinal) ||
         saved.RootElement.GetRawText().Contains("passwordHash", StringComparison.OrdinalIgnoreCase))
         throw new InvalidOperationException("Unexpected effective rights or sensitive account response");
 }
 using (var reloaded = await Check("local accounts persisted while the engine is unavailable", authenticated, localAccounts, HttpStatusCode.OK))
 {
     var view = reloaded.RootElement.Deserialize<LocalHubAccountsView>(webJson)!;
     if (view.Revision != "1" || view.Accounts.Single().SubjectId != subject ||
         !view.Groups.Select(group => group.Id).SequenceEqual(groups.Select(group => group.Id)))
         throw new InvalidOperationException("Applied account changes disappeared after reloading");
 }
 await CheckPendingApplication("1");
 // Exercise the comparison with explicit engine response fixtures. It must
 // distinguish matching rights, missing rights and a signed grant to remove.
 var describe = typeof(CommercialIdentityApi).GetMethod("DescribeLocalPolicy",
     System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static) ?? throw new InvalidOperationException();
 var observationType = describe.GetParameters()[1].ParameterType;
 JsonElement CompareRights(object[] grants)
 {
     byte[] wire = JsonSerializer.SerializeToUtf8Bytes(new
     {
         version = 1, mode = "COMMERCIAL", source = "engine", organization = "qa-org", hub = "qa-hub",
         policyRevision = "3", policySha256 = new string('c', 64), grants
     }, webJson);
     var engineObservation = JsonSerializer.Deserialize(wire, observationType, webJson) ?? throw new InvalidOperationException();
     var comparison = describe.Invoke(null, [new LocalHubAccounts(root).Read("qa-org", "qa-hub"), engineObservation]) ?? throw new InvalidOperationException();
     return JsonSerializer.SerializeToElement(comparison, comparison.GetType(), webJson);
 }
 var grant = new { subjectId = subject, allowedModes = new[] { "l2" } };
 var exact = CompareRights([grant]);
 if (exact.GetProperty("state").GetString() != "applied" ||
     exact.GetProperty("policyRevision").GetString() != "3" || exact.GetProperty("differences").GetArrayLength() != 0)
     throw new InvalidOperationException("Matching signed rights stayed pending");
 var missing = CompareRights([]);
 if (missing.GetProperty("state").GetString() != "pending" ||
     missing.GetProperty("differences").EnumerateArray().Single().GetProperty("change").GetString() != "add")
     throw new InvalidOperationException("Missing rights were reported as applied");
 var extra = CompareRights([grant, new { subjectId = "local:" + new string('b', 32), allowedModes = new[] { "l2" } }]);
 if (extra.GetProperty("state").GetString() != "pending" ||
     extra.GetProperty("differences").EnumerateArray().Single().GetProperty("change").GetString() != "remove")
     throw new InvalidOperationException("An obsolete signed right was reported as applied");
 results.Add(new { name = "local signed-rights comparison: matching, missing and obsolete", kind = "wire_fixture", accepted = true });
 using (await Check("local accounts stale revision denied", authenticated, localAccounts, HttpStatusCode.Conflict, HttpMethod.Put, change, true, "0")) { }
 var directory = new LocalHubAccounts(root);
 if (!directory.HasEnabledAccount("qa-org") || directory.HasEnabledAccount("qa-other-org") ||
     directory.Verify("qa-org", "qa-hub", "FIXTURE-USER", password, "l2") != subject ||
     directory.Verify("qa-org", "qa-hub", "fixture-user", password, "l3") is not null ||
     directory.Verify("qa-org", "qa-other", "fixture-user", password, "l2") is not null ||
     directory.Verify("qa-org", "qa-hub", "fixture-user", "incorrect fixture password", "l2") is not null ||
     File.ReadAllText(Path.Combine(root, "local-hub-accounts.json")).Contains(password, StringComparison.Ordinal))
     throw new InvalidOperationException("Password, hub or group boundary failed");
 byte[] engineToken = Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
 try
 {
     using (var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token"))) { file.Write(engineToken); file.Flush(true); }
     async Task<JsonDocument> Broker(int layer, string hub, bool validToken = true)
     {
         var body = JsonSerializer.SerializeToUtf8Bytes(new { token = validToken ? Encoding.ASCII.GetString(engineToken) : new string('0',64),
             organizationId = "qa-org", hubId = hub, layer, username = @"local\fixture-user", password }, webJson);
         try { return JsonDocument.Parse(await CommercialDirectoryAuthenticationApi.VerifyPipeRequest(body, product, root)); }
         finally { CryptographicOperations.ZeroMemory(body); }
     }
     using var denied = await Broker(2, "qa-hub", false);
     using var foreign = await Broker(2, "qa-foreign");
     using var accepted = await Broker(2, "qa-hub");
     if (denied.RootElement.GetProperty("authenticated").GetBoolean() ||
         foreign.RootElement.GetProperty("authenticated").GetBoolean() ||
         !accepted.RootElement.GetProperty("authenticated").GetBoolean() || accepted.RootElement.GetProperty("subjectId").GetString() != subject)
         throw new InvalidOperationException("Local broker identity or token/scope validation failed");
     string disable = JsonSerializer.Serialize(new LocalHubAccountChange(groups, [account with { Password = null, Enabled = false }]), webJson);
     using var disabled = await Check("local account disabled and identity preserved", authenticated, localAccounts, HttpStatusCode.OK, HttpMethod.Put, disable, true, "1");
     var updated = disabled.RootElement.Deserialize<LocalHubAccountsView>(webJson)!.Accounts.Single();
     if (updated.SubjectId != subject || updated.Effective.Any(mode => mode.Allowed) || directory.HasEnabledAccount("qa-org") ||
         directory.Verify("qa-org", "qa-hub", "fixture-user", password, "l2") is not null)
         throw new InvalidOperationException("Disabled local account retained access");
     string certPin = new('a', 64), newPin = new('b', 64);
     const string dualPath = "/api/v1/local-hub-accounts/qa-org/qa-other";
     string revision = directory.Read("qa-org", "qa-other").Revision;
     var combinedAccounts = new[] { "both-proofs", "no-cert", "wrong-cert", "wrong-password" }.Select(name =>
         new LocalHubAccountInput(name, true, [], ["l2"], [], password, AuthenticationType: "certificate_password",
             ClientCertificateSha256: JsonSerializer.SerializeToElement(certPin))).ToArray();
     string incomplete = JsonSerializer.Serialize(new LocalHubAccountChange([], [combinedAccounts[0] with { ClientCertificateSha256 = default }]), webJson);
     using (await Check("dual proof account requires a certificate", authenticated, dualPath,
         HttpStatusCode.BadRequest, HttpMethod.Put, incomplete, true, revision)) { }
     using var combinedReply = await Check("certificate and password accounts stored through the hub API", authenticated,
         dualPath, HttpStatusCode.OK, HttpMethod.Put, JsonSerializer.Serialize(new LocalHubAccountChange([], combinedAccounts), webJson), true, revision);
     var dual = combinedReply.RootElement.Deserialize<LocalHubAccountsView>(webJson)!;
     if (dual.Accounts.Length != 4 || dual.Accounts.Any(value => value.AuthenticationType != "certificate_password" || value.ClientCertificateSha256 != certPin))
         throw new InvalidOperationException("Dual proof account lost its configured public certificate");
     async Task<JsonDocument> CombinedLogin(string user, string passwordInput, string? verifiedCertificate)
     {
         var body = JsonSerializer.SerializeToUtf8Bytes(new
         {
             token = Encoding.ASCII.GetString(engineToken), organizationId = "qa-org", hubId = "qa-other", layer = 2,
             username = "local\\" + user, password = passwordInput, clientCertificateSha256 = verifiedCertificate
         });
         try { return JsonDocument.Parse(await CommercialDirectoryAuthenticationApi.VerifyPipeRequest(body, product, root)); }
         finally { CryptographicOperations.ZeroMemory(body); }
     }
     using var both = await CombinedLogin("both-proofs", password, certPin);
     using var absentCert = await CombinedLogin("no-cert", password, null);
     using var otherCert = await CombinedLogin("wrong-cert", password, newPin);
     using var otherPassword = await CombinedLogin("wrong-password", "incorrect-fixture-secret", certPin);
     if (!both.RootElement.GetProperty("authenticated").GetBoolean() ||
         new[] { absentCert, otherCert, otherPassword }.Any(value => value.RootElement.GetProperty("authenticated").GetBoolean()))
         throw new InvalidOperationException("Certificate and password account did not require both proofs");
     var acceptedProof = new ConfigurationStore.LocalAuthorizationCheck("qa-other",
         both.RootElement.GetProperty("subjectId").GetString()!, 2, both.RootElement.GetProperty("sessionEpoch").GetString()!);
     if (!product.CheckLocalAuthorizations("qa-org", [acceptedProof], null, () => true)[0])
         throw new InvalidOperationException("Dual proof session could not be confirmed");
     var rotated = combinedAccounts.Select(row => row with { Password = null,
         ClientCertificateSha256 = JsonSerializer.SerializeToElement(row.Username == "both-proofs" ? newPin : certPin) }).ToArray();
     using (await Check("certificate can rotate while retaining the account password", authenticated, dualPath, HttpStatusCode.OK,
         HttpMethod.Put, JsonSerializer.Serialize(new LocalHubAccountChange([], rotated), webJson), true, dual.Revision)) { }
     if (product.CheckLocalAuthorizations("qa-org", [acceptedProof], null, () => true)[0])
         throw new InvalidOperationException("Rotating the certificate did not revoke its authenticated session");
     var signedAccount = new LocalHubAccountInput("issued-cert", true, [], ["l2"], [], AuthenticationType: "signed_certificate",
         SignedCertificate: JsonSerializer.SerializeToElement(new HubSignedCertificateIdentity(certPin, "Fixture Client"), webJson));
     string afterRotation = directory.Read("qa-org", "qa-other").Revision;
     using var signedReply = await Check("signed certificate account saved without a leaf certificate or password", authenticated,
         dualPath, HttpStatusCode.OK, HttpMethod.Put, JsonSerializer.Serialize(new LocalHubAccountChange([], [.. rotated, signedAccount]), webJson), true, afterRotation);
     var issued = signedReply.RootElement.Deserialize<LocalHubAccountsView>(webJson)!.Accounts.Single(row => row.Username == "issued-cert");
     if (issued.AuthenticationType != "signed_certificate" || issued.ClientCertificateSha256 is not null ||
         issued.SignedCertificate != new HubSignedCertificateIdentity(certPin, "Fixture Client"))
         throw new InvalidOperationException("Signed certificate account was not represented by its issuer and common name");
     using var wrongChannel = await CombinedLogin("issued-cert", password, certPin);
     if (wrongChannel.RootElement.GetProperty("authenticated").GetBoolean())
         throw new InvalidOperationException("Account that requires signed-certificate admission was accepted by the password broker");
     Console.WriteLine("PASS broker requires both proofs and revokes the previous certificate assignment");
 }
 finally { CryptographicOperations.ZeroMemory(engineToken); }
 var beforeDelete = product.Read();
 try
 {
     product.Commit(beforeDelete with { Hubs = [new("qa-other", "qa-org")] }, beforeDelete.Revision, "qa-admin", "orphan test");
     throw new InvalidOperationException("Local accounts can survive deletion and recreation of their parent hub");
 }
 catch (InvalidDataException) { }
 Console.WriteLine("PASS local hub accounts: authenticated API, scoped passwords, group deny, stable identity and protected broker");
 using var wrongOrigin=new HttpClient{BaseAddress=new Uri(url)};wrongOrigin.DefaultRequestHeaders.Authorization=new AuthenticationHeaderValue("Bearer",Encoding.ASCII.GetString(secret));wrongOrigin.DefaultRequestHeaders.Add("Origin","http://untrusted.invalid");
 using(await Check("foreign origin denied",wrongOrigin,"/api/v1/administration/capabilities",HttpStatusCode.Forbidden)){}
 var summary=new{schema="kermaria-commercial-auth-loopback-test-v1",passed=results.Count,httpChecks,wireFixtures=results.Count-httpChecks,tests=results,scope="Local Windows authenticated HTTP component tests and strict wire DTO fixtures",nativeSrv25=false,machineOwnedFixtureSupported=machineOwnedFiles,vpnTrafficQualified=false};
 File.WriteAllText(".codex/softether-equivalence-20261117/auth-tests-result.json",JsonSerializer.Serialize(summary,new JsonSerializerOptions{WriteIndented=true}));
 Console.WriteLine("PASS "+results.Count+" local component checks (HTTP and strict wire fixtures); no native VPN claim");
}finally{CryptographicOperations.ZeroMemory(secret);await app.StopAsync();await app.DisposeAsync();}
