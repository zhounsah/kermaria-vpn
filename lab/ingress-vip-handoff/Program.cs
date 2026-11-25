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

if (!OperatingSystem.IsWindows() || args.Length != 9 || args[0] != "--lab-only" ||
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
if (Directory.Exists(roles) || File.Exists(roles)) throw new InvalidOperationException("The role directory must be new for this run.");
StorageSecurity.EnsurePrivateDirectory(roles, machineOwned: true);
var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(x => Guid.TryParse(x.Id, out var id) && id == interfaceId);
var proofIp = IPAddress.Parse(node == "a" ? "198.18.90.2" : "198.18.90.1");
var peerProofIp = IPAddress.Parse(node == "a" ? "198.18.90.1" : "198.18.90.2");
if (adapter.OperationalStatus != OperationalStatus.Up || !adapter.GetIPProperties().UnicastAddresses.Any(x => x.Address.Equals(proofIp)))
    throw new InvalidOperationException("The selected interface lacks the required existing proof address.");

var fixtureIp = IPAddress.Parse(node == "a" ? "192.0.2.11" : "192.0.2.12");
var fixture = new CommercialIngressVip(fixtureIp.ToString(), 24, interfaceId);
var vip = new CommercialIngressVip("192.0.2.23", 24, interfaceId);
var cluster = "vip-" + run.ToString("N");
var authority = new HaRoleAuthority(roles, new(cluster, 1, node, peerNode, "a", "a"));
var service = new HaIngressVip(authority, roles, vip.IdentitySha256, interfaceId,
    new(ct => WindowsHaAddress.Observe(vip, ct), ct => WindowsHaAddress.Assign(vip, ct), ct => WindowsHaAddress.Withdraw(vip, ct)));
var scope = new IngressVipAdmissionScope(roles, cluster, 1, node, vip.IdentitySha256);
Guid? Activation() => IngressVipAdmission.ReadActivation(scope);
var ping = Encoding.ASCII.GetBytes("KVP-VIP-HANDOFF-PING-v1");
var pong = Encoding.ASCII.GetBytes("KVP-VIP-HANDOFF-PONG-v1");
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
    if (await WindowsHaAddress.Observe(fixture, startup.Token) != IngressVipPresence.Absent ||
        await WindowsHaAddress.Observe(vip, startup.Token) != IngressVipPresence.Absent)
        throw new InvalidOperationException("Fixture and VIP addresses must both be absent before startup.");
    // The parent reserves this absent address for the run. Compensate even if Windows
    // issues the assignment but fails before acknowledging it.
    fixtureAliasReserved = true;
    await WindowsHaAddress.Assign(fixture, startup.Token);
    pki = new LabPki(root, node, run);
    await service.InitializeAsync(startup.Token);
    await pki.WaitForPeerAsync(startup.Token);
    var peer = pki.Client(new IPEndPoint(peerProofIp, 49473));
    var publisher = pki.Publisher(new IPEndPoint(proofIp, 49473), (frame, ct) =>
        frame.AsSpan().SequenceEqual(ping) ? Task.FromResult<byte[]?>(pong) : service.PublishProofAsync(frame, ct));
    publisherTask = publisher.RunAsync(_ => listening.TrySetResult(), lifetime.Token);
    await listening.Task.WaitAsync(startup.Token);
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
    // Peers initialize independently; ready means our authenticated publisher is listening,
    // not that the peer has already completed startup.
    await WriteJsonAsync(Path.Combine(root, "ready.json"), new { ok = true, node, run, proof = proofIp.ToString(), fixture = fixtureIp.ToString(), port = 49473, observed = await SnapshotAsync() });
    using var commands = new CancellationTokenSource(TimeSpan.FromMinutes(5));
    long sequence = 1;
    while (!commands.IsCancellationRequested)
    {
        string path = Path.Combine(root, $"command-{sequence}.txt");
        if (!File.Exists(path))
        {
            if (publisherTask.IsCompleted || supervisorTask.IsCompleted || echoTask.IsCompleted)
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
            switch (command)
            {
                case "acquire":
                    await VerifyPeerAsync(peer, ping, pong, commands.Token);
                    detail = await service.AcquireAsync(peer, () => !publisherTask.IsCompleted, commands.Token);
                    _ = await boundRelay.Reader.ReadAsync(commands.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(12), commands.Token);
                    ok = true;
                    break;
                case "expect-refused":
                    if (node != "b") throw new InvalidOperationException("expect-refused is only valid on node b.");
                    await VerifyPeerAsync(peer, ping, pong, commands.Token);
                    try { await service.AcquireAsync(peer, () => !publisherTask.IsCompleted, commands.Token); }
                    catch (InvalidOperationException refusal) when (refusal.Message == "Peer exclusion for this operation is unverified.")
                    {
                        await VerifyPeerAsync(peer, ping, pong, commands.Token);
                        detail = new { exception = refusal.GetType().FullName, message = refusal.Message, authenticatedPeerBeforeAndAfter = true };
                        ok = true;
                        break;
                    }
                    throw new InvalidOperationException("Acquire unexpectedly succeeded; the permit remains active until release or shutdown.");
                case "release": detail = await service.ReleaseAsync(commands.Token); ok = true; break;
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
        await WriteJsonAsync(Path.Combine(root, $"result-{sequence}.json"), new { ok, node, run, sequence, command, detail, errorType, error, observed = await SnapshotAsync() });
        sequence++;
    }
    async Task<object> SnapshotAsync()
    {
        var observation = await service.ObserveAsync(CancellationToken.None);
        return new { phase = observation.State?.Phase.ToString(), epoch = observation.State?.Epoch, holder = observation.State?.Holder,
            localPermit = observation.LocalPermit, presence = observation.Presence?.ToString(), relayAdmission = observation.RelayAdmissionPublished };
    }
}
finally
{
    // Preserve the stop result until all effects, including the owned fixture alias, have been withdrawn.
    Exception? cleanupError = null;
    try { await service.StopAsync(); } catch (Exception ex) { cleanupError = ex; }
    lifetime.Cancel();
    backend.Stop();
    foreach (var task in new[] { publisherTask, supervisorTask, echoTask })
        if (task is not null) try { await task; } catch (OperationCanceledException) { } catch (Exception ex) { cleanupError ??= ex; }
    if (fixtureAliasReserved)
        try { using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(25)); await WindowsHaAddress.Withdraw(fixture, cleanup.Token); }
        catch (Exception ex) { cleanupError ??= ex; }
    if (pki is not null)
        try { await pki.DisposeAsync(); } catch (Exception ex) { cleanupError ??= ex; }
    if (stopSequence is { } seq)
    {
        IngressVipObservation? observation = null;
        try { observation = await service.ObserveAsync(CancellationToken.None); } catch (Exception ex) { cleanupError ??= ex; }
        await WriteJsonAsync(Path.Combine(root, $"result-{seq}.json"), new { ok = cleanupError is null, node, run, sequence = seq, command = "stop", detail = new { cleanupComplete = cleanupError is null }, errorType = cleanupError?.GetType().FullName, error = cleanupError?.Message,
            observed = observation is null ? null : new { phase = observation.State?.Phase.ToString(), epoch = observation.State?.Epoch, holder = observation.State?.Holder, localPermit = observation.LocalPermit, presence = observation.Presence?.ToString(), relayAdmission = observation.RelayAdmissionPublished } });
    }
    if (cleanupError is not null) throw new InvalidOperationException("Fixture shutdown failed.", cleanupError);
}

static async Task VerifyPeerAsync(RemoteRoleEvidenceClient peer, byte[] ping, byte[] pong, CancellationToken ct)
{
    var reply = await peer.QueryAsync(ping, ct);
    if (reply is null || !reply.AsSpan().SequenceEqual(pong)) throw new InvalidDataException("Authenticated peer proof endpoint did not answer the fixture challenge.");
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
