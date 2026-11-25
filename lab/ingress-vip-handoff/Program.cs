using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Kermaria.Configuration;
using Kermaria.ServerProduction;
using Kermaria.TcpIngress;

if (args is ["--pki-self-test", var selfTestRoot])
{
    await LabPki.SelfTestAsync(Path.GetFullPath(selfTestRoot));
    return;
}

bool configurationAuthority = args.Length == 10 && args[9] == "--scm-configuration";
bool partitionAuthority = args.Length == 10 && args[9] == "--scm-partition";
bool productManagement = configurationAuthority || partitionAuthority || args.Length == 10 && args[9] == "--scm-management";
if (!OperatingSystem.IsWindows() || (args.Length != 9 && !productManagement) || args[0] != "--lab-only" ||
    args[1] != "--node" || args[2] is not ("a" or "b") || args[3] != "--root" ||
    args[5] != "--run" || !Guid.TryParseExact(args[6], "D", out var run) || run == Guid.Empty ||
    args[7] != "--interface" || !Guid.TryParseExact(args[8], "D", out var interfaceId) || interfaceId == Guid.Empty)
    throw new InvalidOperationException("Explicit LAB_ONLY node, root, run and interface are required.");
string node = args[2], peerNode = node == "a" ? "b" : "a";
string expectedMachine = node == "a" ? "KVP-SPEED8-CLI" : "KVP-WIN-GW";
string root = Path.GetFullPath(args[4]);
string expectedRoot = Path.Combine(@"C:\LAB_ONLY", "KVP-VIP-HANDOFF-" + run.ToString("D"));
using var identity = WindowsIdentity.GetCurrent();
if (Environment.MachineName != expectedMachine || identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true ||
    !string.Equals(root, expectedRoot, StringComparison.OrdinalIgnoreCase) || !Directory.Exists(root))
    throw new InvalidOperationException("Incorrect lab guest, LocalSystem identity, or prepared run root.");
string roles = Path.Combine(root, "roles");
StorageSecurity.Verify(root, false);
var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(x => Guid.TryParse(x.Id, out var id) && id == interfaceId);
var proofIp = IPAddress.Parse(node == "a" ? "198.18.90.2" : "198.18.90.1");
var peerProofIp = IPAddress.Parse(node == "a" ? "198.18.90.1" : "198.18.90.2");
if (adapter.OperationalStatus != OperationalStatus.Up || !adapter.GetIPProperties().UnicastAddresses.Any(x => x.Address.Equals(proofIp)))
    throw new InvalidOperationException("The selected interface lacks the required existing proof address.");

var fixtureIp = IPAddress.Parse(node == "a" ? "192.0.2.11" : "192.0.2.12");
var fixture = new CommercialIngressVip(fixtureIp.ToString(), 24, interfaceId);
var vip = new CommercialIngressVip("192.0.2.23", 24, interfaceId);
var cluster = (configurationAuthority ? "cfg-" : "vip-") + run.ToString("N");
HaRoleTopology topology = new(cluster, 1, node, peerNode, "a", "a");
HaIngressVip? component = null;
ProductServices? product = null;
ConfigurationScenario? configuration = null;
PartitionScenario? partition = null;
if (!productManagement)
{
    if (Directory.Exists(roles) || File.Exists(roles)) throw new InvalidOperationException("The role directory must be new for this run.");
    StorageSecurity.EnsurePrivateDirectory(roles, machineOwned: true);
    var authority = new HaRoleAuthority(roles, topology);
    component = new HaIngressVip(authority, roles, vip.IdentitySha256, interfaceId,
        new(ct => WindowsHaAddress.Observe(vip, ct), ct => WindowsHaAddress.Assign(vip, ct), ct => WindowsHaAddress.Withdraw(vip, ct)));
}
IngressVipAdmissionScope? scope = null;
Guid? Activation() => scope is { } current ? IngressVipAdmission.ReadActivation(current) : null;
var ping = Encoding.ASCII.GetBytes(productManagement ? "{}" : "KVP-VIP-HANDOFF-PING-v1");
var pong = productManagement ? null : Encoding.ASCII.GetBytes("KVP-VIP-HANDOFF-PONG-v1");
using var startup = new CancellationTokenSource(TimeSpan.FromMinutes(2));
using var lifetime = new CancellationTokenSource();
bool fixtureAliasReserved = false;
long? stopSequence = null;
LabPki? pki = null;
Task? publisherTask = null, supervisorTask = null, echoTask = null;
using var backend = new TcpListener(IPAddress.Loopback, 0);
var listening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var boundRelay = Channel.CreateUnbounded<IPEndPoint>();
try
{
    if (!configurationAuthority)
    {
        if (await WindowsHaAddress.Observe(fixture, startup.Token) != IngressVipPresence.Absent ||
            await WindowsHaAddress.Observe(vip, startup.Token) != IngressVipPresence.Absent)
            throw new InvalidOperationException("Fixture and VIP addresses must both be absent before startup.");
        // The parent reserves this absent address for the run. Compensate even if Windows
        // issues the assignment but fails before acknowledging it.
        fixtureAliasReserved = true;
        await WindowsHaAddress.Assign(fixture, startup.Token);
    }
    pki = new LabPki(root, node, run, machineStores: productManagement);
    await pki.WaitForPeerAsync(startup.Token);
    var peer = pki.Client(new IPEndPoint(peerProofIp, 49473));
    if (component is not null)
    {
        await component.InitializeAsync(startup.Token);
        var publisher = pki.Publisher(new IPEndPoint(proofIp, 49473), (frame, ct) =>
            frame.AsSpan().SequenceEqual(ping) ? Task.FromResult(pong) : component.PublishProofAsync(frame, ct));
        publisherTask = publisher.RunAsync(_ => listening.TrySetResult(), lifetime.Token);
        await listening.Task.WaitAsync(startup.Token);
    }
    else
    {
        var pins = pki.MachinePins();
        product = await ProductServices.StartAsync(root, node, run, interfaceId, proofIp, peerProofIp,
            pins.LocalServerPin, pins.LocalClientPin, pins.PeerServerPin, pins.PeerClientPin, startup.Token,
            configurationAuthority, partitionAuthority);
        roles = product.AuthorityDirectory;
        if (configurationAuthority) configuration = new ConfigurationScenario(product, node);
        else if (partitionAuthority) partition = new PartitionScenario(product, node, peer, proofIp, peerProofIp);
        else _ = await ProductTransitionAsync(product, "initialize", startup.Token);
    }
    if (!configurationAuthority)
    {
        scope = new IngressVipAdmissionScope(roles, cluster, 1, node, vip.IdentitySha256);
        backend.Start();
        echoTask = EchoAsync(backend, node == "a" ? (byte)'a' : (byte)'b', lifetime.Token);
        var target = new Backend("lab-echo", (IPEndPoint)backend.LocalEndpoint);
        supervisorTask = VipIngressSupervisor.RunAsync(Activation, (activation, ct) =>
        {
            var options = new IngressOptions(new(IPAddress.Parse("192.0.2.23"), 49475), [target], 3,
                TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(4),
                AdmissionAllowed: () => Activation() == activation);
            var ingress = new Ingress(options, () => new("lab-echo", [new("lab-echo", true, DateTimeOffset.UtcNow)]));
            return ingress.RunAsync(ep => boundRelay.Writer.TryWrite(ep), ct);
        }, lifetime.Token);
    }
    // Peers initialize independently; ready means our authenticated publisher is listening,
    // not that the peer has already completed startup.
    var ready = partition is not null ? await partition.InitializeAsync(startup.Token) :
        configuration is not null ? await configuration.InitializeAsync(startup.Token) : await SnapshotAsync();
    await WriteJsonAsync(Path.Combine(root, "ready.json"), new { ok = true, node, run, proof = proofIp.ToString(), fixture = configurationAuthority ? null : fixtureIp.ToString(), port = 49473,
        managementPid = product?.ManagementPid, managementStartedUtc = product?.ManagementStartedUtc,
        fixtureRelayPid = configurationAuthority ? (int?)null : Environment.ProcessId, fixtureRunnerPid = Environment.ProcessId, observed = ready });
    using var commands = new CancellationTokenSource(TimeSpan.FromMinutes(5));
    long sequence = 1;
    while (!commands.IsCancellationRequested)
    {
        string path = Path.Combine(root, $"command-{sequence}.txt");
        if (!File.Exists(path))
        {
            if (publisherTask?.IsCompleted == true || supervisorTask?.IsCompleted == true || echoTask?.IsCompleted == true)
                throw new InvalidOperationException("A required fixture task stopped unexpectedly.");
            try { await Task.Delay(100, commands.Token); } catch (OperationCanceledException) { break; }
            continue;
        }
        string command = await File.ReadAllTextAsync(path, commands.Token);
        object? detail = null;
        bool ok = false, stopRequested = false;
        string? errorType = null, error = null;
        try
        {
            if (configuration is not null && command != "stop")
            {
                detail = await configuration.ExecuteAsync(command, commands.Token);
                ok = true;
            }
            else if (partition is not null && command.StartsWith("partition-", StringComparison.Ordinal))
            {
                detail = await partition.ExecuteAsync(command, commands.Token);
                if (command == "partition-acquire-owner")
                    _ = await boundRelay.Reader.ReadAsync(commands.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(12), commands.Token);
                if (command == "partition-stop-owner" &&
                    (await WindowsHaAddress.Observe(vip, commands.Token) != IngressVipPresence.Absent || Activation() is not null))
                    throw new InvalidOperationException("VIP or relay admission remained active during the SCM stop.");
                ok = true;
            }
            else switch (command)
            {
                case "acquire":
                    await VerifyPeerAsync(peer, ping, pong, commands.Token);
                    detail = product is null
                        ? await component!.AcquireAsync(peer, () => publisherTask?.IsCompleted == false, commands.Token)
                        : await ProductTransitionAsync(product, "acquire", commands.Token);
                    _ = await boundRelay.Reader.ReadAsync(commands.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(12), commands.Token);
                    ok = true;
                    break;
                case "expect-refused":
                    if (node != "b") throw new InvalidOperationException("expect-refused is only valid on node b.");
                    await VerifyPeerAsync(peer, ping, pong, commands.Token);
                    if (product is not null)
                    {
                        var (status, body) = await product.TransitionAsync("acquire", commands.Token);
                        if (status != 409 || body.GetProperty("error").GetString() != "ingress_vip_transition_refused")
                            throw new InvalidOperationException("The product API did not return an acquisition refusal.");
                        await VerifyPeerAsync(peer, ping, pong, commands.Token);
                        detail = new { status, error = "ingress_vip_transition_refused", authenticatedPeerBeforeAndAfter = true };
                        ok = true;
                        break;
                    }
                    try { await component!.AcquireAsync(peer, () => publisherTask?.IsCompleted == false, commands.Token); }
                    catch (InvalidOperationException refusal) when (refusal.Message == "Peer exclusion for this operation is unverified.")
                    {
                        await VerifyPeerAsync(peer, ping, pong, commands.Token);
                        detail = new { exception = refusal.GetType().FullName, message = refusal.Message, authenticatedPeerBeforeAndAfter = true };
                        ok = true;
                        break;
                    }
                    throw new InvalidOperationException("Acquire unexpectedly succeeded; the permit remains active until release or shutdown.");
                case "release":
                    detail = product is null ? await component!.ReleaseAsync(commands.Token) :
                        await ProductTransitionAsync(product, "release", commands.Token);
                    ok = true;
                    break;
                case "probe-a": case "probe-b":
                    char expected = command[^1];
                    if (expected == node[0]) throw new InvalidOperationException("A probe must originate on the opposite node.");
                    using (var socket = new TcpClient(new IPEndPoint(fixtureIp, 0)))
                    {
                        await socket.ConnectAsync(IPAddress.Parse("192.0.2.23"), 49475, commands.Token);
                        var stream = socket.GetStream();
                        await stream.WriteAsync(new byte[] { 0x51 }, commands.Token);
                        byte[] response = new byte[1];
                        await stream.ReadExactlyAsync(response, commands.Token);
                        detail = new { source = ((IPEndPoint)socket.Client.LocalEndPoint!).Address.ToString(), reply = (char)response[0], expected };
                        if (response[0] != (byte)expected) throw new InvalidOperationException("Unexpected relay holder reply.");
                        ok = true;
                    }
                    break;
                case "stop": stopRequested = true; break;
                default: throw new InvalidOperationException("Unknown command; exact command text is required.");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        { errorType = ex.GetType().FullName; error = ex.Message; }
        if (stopRequested)
        {
            // A successful stop is published only after the finally cleanup below.
            stopSequence = sequence;
            break;
        }
        object? observed = null;
        string? observationError = null;
        try { if (!configurationAuthority && command != "partition-stop-owner") observed = await SnapshotAsync(); }
        catch (Exception failure) { ok = false; observationError = failure.Message; }
        await WriteJsonAsync(Path.Combine(root, $"result-{sequence}.json"), new { ok, node, run, sequence, command, detail, errorType, error, observed, observationError });
        sequence++;
    }
}
finally
{
    // Preserve the stop result until all effects, including the owned fixture alias, have been withdrawn.
    Exception? cleanupError = null;
    try
    {
        if (product is not null) await product.DisposeAsync();
        if (component is not null) await component.StopAsync();
    }
    catch (Exception ex) { cleanupError = ex; }
    lifetime.Cancel();
    backend.Stop();
    foreach (var task in new[] { publisherTask, supervisorTask, echoTask })
        if (task is not null) try { await task; } catch (OperationCanceledException) { } catch (Exception ex) { cleanupError ??= ex; }
    if (fixtureAliasReserved)
        try { using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(25)); await WindowsHaAddress.Withdraw(fixture, cleanup.Token); }
        catch (Exception ex) { cleanupError ??= ex; }
    if (pki is not null)
    {
        try
        {
            if (productManagement && !ProductServices.ManagementAbsent())
                throw new InvalidOperationException("The management service is still registered; retain its machine PKI for scoped recovery.");
            await pki.DisposeAsync();
        }
        catch (Exception ex) { cleanupError = cleanupError is null ? ex : new AggregateException(cleanupError, ex); }
    }
    if (stopSequence is { } seq)
    {
        object? observation = null;
        try
        {
            if (configurationAuthority && product is not null && cleanupError is null)
            {
                var state = new HaRoleAuthority(roles, topology).Read(HaExclusiveRole.Configuration);
                observation = new { state, managementRegistrationAbsent = ProductServices.ManagementAbsent(), historySha256 = product.PersistedHistorySha256() };
            }
            else if (product is null) observation = await SnapshotAsync();
            else if (cleanupError is null)
            {
                var durable = new HaRoleAuthority(roles, topology).Read(HaExclusiveRole.IngressVip);
                var presence = await WindowsHaAddress.Observe(vip, CancellationToken.None);
                if (presence != IngressVipPresence.Absent || Activation() is not null)
                    throw new InvalidOperationException("VIP presence or admission remained active after management stopped.");
                observation = Snapshot(durable.Phase, durable.Epoch, durable.Holder, false, presence, false);
            }
        }
        catch (Exception ex) { cleanupError ??= ex; }
        await WriteJsonAsync(Path.Combine(root, $"result-{seq}.json"), new { ok = cleanupError is null, node, run, sequence = seq, command = "stop", detail = new { cleanupComplete = cleanupError is null }, errorType = cleanupError?.GetType().FullName, error = cleanupError?.Message,
            observed = observation });
    }
    if (cleanupError is not null) throw new InvalidOperationException("Fixture shutdown failed.", cleanupError);
}

async Task<object> SnapshotAsync()
{
    if (product is null)
    {
        var observed = await component!.ObserveAsync(CancellationToken.None);
        return Snapshot(observed.State?.Phase, observed.State?.Epoch, observed.State?.Holder,
            observed.LocalPermit, observed.Presence, observed.RelayAdmissionPublished);
    }
    var body = await product.ObserveAsync(CancellationToken.None);
    var state = body.GetProperty("state");
    if (!body.GetProperty("journalInitialized").GetBoolean() || !body.GetProperty("peerListenerRunning").GetBoolean())
        throw new InvalidOperationException("The product authority or its peer listener is unavailable.");
    return Snapshot((HaLocalRolePhase)state.GetProperty("phase").GetInt32(), state.GetProperty("epoch").GetUInt64(),
        state.GetProperty("holder").GetString(), body.GetProperty("localPermit").GetBoolean(),
        Enum.Parse<IngressVipPresence>(body.GetProperty("presence").GetString()!, ignoreCase: true),
        body.GetProperty("relayAdmissionPublished").GetBoolean());
}

static object Snapshot(HaLocalRolePhase? phase, ulong? epoch, string? holder, bool localPermit,
    IngressVipPresence? presence, bool relayAdmission) => new
{
    phase = phase?.ToString(), epoch, holder, localPermit, presence = presence?.ToString(), relayAdmission
};

static async Task<JsonElement> ProductTransitionAsync(ProductServices product, string operation, CancellationToken ct)
{
    var (status, body) = await product.TransitionAsync(operation, ct);
    if (status != 200) throw new InvalidOperationException($"Product VIP {operation} returned HTTP {status}.");
    return body;
}

static async Task VerifyPeerAsync(RemoteRoleEvidenceClient peer, byte[] ping, byte[]? pong, CancellationToken ct)
{
    var reply = await peer.QueryAsync(ping, ct);
    if (pong is null ? reply is not null : reply is null || !reply.AsSpan().SequenceEqual(pong))
        throw new InvalidDataException("Authenticated peer proof endpoint did not answer the fixture challenge.");
}
static async Task EchoAsync(TcpListener listener, byte marker, CancellationToken ct)
{
    try
    {
        while (!ct.IsCancellationRequested)
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            try
            {
                byte[] input = new byte[1];
                await client.GetStream().ReadExactlyAsync(input, ct);
                await client.GetStream().WriteAsync(new[] { marker }, ct);
            }
            catch (IOException) { /* A client disconnected before completing its relay. */ }
        }
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
}
static async Task WriteJsonAsync(string path, object value)
{
    string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
    try { await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(value)); File.Move(temp, path, false); }
    finally { if (File.Exists(temp)) File.Delete(temp); }
}
