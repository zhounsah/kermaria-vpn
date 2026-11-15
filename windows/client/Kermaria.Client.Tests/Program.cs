using System.IO.Pipes;
using System.IO;
using System.Text;
using System.Text.Json;
using Kermaria.Client;
using Kermaria.Agent;

if (args.Contains("--driver-identity-contract"))
{
    DriverDataV2LabTests.RunIdentityContract();
    DriverControlLabTests.Run();
    return;
}

if (args.Contains("--commercial-neutral-client"))
{
    await CommercialNeutralClientTests.RunAsync();
    return;
}

if (args.Contains("--l2-io-metrics"))
{
    DriverIoMetricsLabTests.Run();
    return;
}

if (args.Contains("--l2-data-v2"))
{
    DriverIoMetricsLabTests.Run();
    await DriverDataV2LabTests.RunAsync();
    await DriverFrameEndpointLabTests.RunAsync();
    await BatchCodecLabTests.RunAsync();
    await BatchPumpLabTests.RunAsync();
    await ServiceIntegration03Tests.RunPumpTestsAsync();
    return;
}

if (args.Contains("--initial-window-bounds"))
{
    InitialWindowBoundsTests.Run();
    Console.WriteLine("Dimensions initiales WPF : OK (calculs locaux, sans interface native).");
    return;
}

if (args.Contains("--core-v01-pilot-ui"))
{
    await PilotUiTests.RunAsync();
    Console.WriteLine("IPC pilote / WPF Core V0.1 : OK (doubles et pipe local, sans SCM/NDIS).");
    return;
}

if (args.Contains("--sprint12-7-inventory-contract"))
{
    await ProviderInventoryContractTests.RunAsync();
    return;
}

if (args.Contains("--sprint12-7-provider-catalog"))
{
    await ProviderCatalogTests.RunAsync();
    return;
}

if (args.Contains("--sprint12-2-supervisor"))
{
    await AlwaysOnSprint122Tests.RunAsync();
    return;
}

if (args.Contains("--sprint12-2-backoff"))
{
    ReconnectBackoffSprint122Tests.Run();
    return;
}

if (args.Contains("--sprint11-2-readonly-routes"))
{
    var routes = new WindowsRouteApi().List();
    if (routes.Length == 0) throw new Exception("Table IPv4 vide ou illisible");
    Console.WriteLine($"Lecture native seule : {routes.Length} routes IPv4");
    return;
}

if (args.Contains("--sprint11-2-network"))
{
    NetworkChangeSetTests.Run();
    return;
}

if (args.Contains("--sprint11-certificate-identity"))
{
    LabServiceSessionTests.CertificateIdentityTests();
    Console.WriteLine("Identités de certificat LAB_ONLY : OK");
    return;
}

if (args.Contains("--phase10d-control-probe"))
{
    LabKernelControlProbeTests.Run();
    return;
}
if (args.Contains("--phase10d-pump-liveness"))
{
    await Phase10DServiceLabTests.RunAsync();
    return;
}
if (args.Contains("--phase10d-service"))
{
    await Phase10DServiceLabTests.RunAsync();
    await ReadinessAckLabTests.RunAsync();
    await ServiceIntegration03Tests.RunPumpTestsAsync();
    return;
}
if (args.Contains("--phase10e-revoke-diagnostic"))
{
    SessionOrchestratorLabTests.TestRevokeDiagnostics();
    await SessionOrchestratorLabTests.TestEarlyRevokeAsync();
    await SessionQuarantineLabTests.RunAsync();
    return;
}
if (args.Contains("--phase10-service-recovery"))
{
    await ServiceRecoveryFenceLabTests.RunAsync();
    return;
}
if (args.Contains("--phase10-ack-target"))
{
    await ReadinessAckLabTests.RunAsync();
    await ReadinessContractLabTests.RunAsync();
    await ReadinessServicePathTests.RunAsync();
    await SessionQuarantineLabTests.RunAsync();
    return;
}
if (args.Contains("--phase10-ipc-lifetime"))
{
    await DriverEndpointLifetimeLabTests.RunAsync();
    await DriverFrameEndpointLabTests.RunAsync();
    await ReadinessServicePathTests.RunAsync();
    return;
}
if (args.Contains("--phase10-transport-lifetime"))
{
    await TransportLifetimeLabTests.RunAsync();
    return;
}
if (args.Contains("--phase10-contract-03"))
{
    await ReadinessContractLabTests.RunAsync();
    return;
}
if (args.Contains("--phase10-service-03"))
{
    QuicAdmissionV3LabTests.Run();
    await ServiceIntegration03Tests.RunPumpTestsAsync();
    await ReadinessContractLabTests.RunAsync();
    await ReadinessServicePathTests.RunAsync();
    await SessionQuarantineLabTests.RunAsync();
    await SessionOrchestratorLabTests.RunAsync();
    await SessionLeaseProtocolLabTests.RunAsync();
    await LabServiceSessionTests.RunAsync();
    DriverControlLabTests.Run();
    return;
}
if (args.Length == 4 && args[0] == "--phase10-real-local-03")
{
    await ServiceIntegration03Tests.RunRealLocalAsync(args[1], int.Parse(args[2]), args[3] == "no-ack", args[3] == "loss");
    return;
}

if (args.Contains("--phase10-access"))
{
    DriverProtocolLabTests.Run();
    await FrameBridgeLabTests.RunAsync();
    await DriverFrameEndpointLabTests.RunAsync();
    return;
}

if (args.Contains("--probe"))
{
    var value = await Agent.ReadSnapshotAsync();
    if (value.Mode != "LAB_ONLY" || value.VpnState != "disconnected") throw new Exception("invalid process snapshot");
    return;
}
NetworkChangeSetTests.Run();
static void Assert(bool condition, string message) { if (!condition) throw new Exception(message); }
Assert(MainWindow.TranslateState("Down", false) == "Inactif", "French adapter state");
Assert(MainWindow.TranslateState("NotPresent", true) == "Not present", "English adapter state");
Assert(MainWindow.TranslateState("unexpected", false) == "Inconnu", "unknown adapter state");
var invalidResponse = await MainWindow.ReadAgentOrUnavailableAsync(() => Task.FromException<AgentSnapshot>(new InvalidDataException("invalid challenge or snapshot")));
Assert(invalidResponse is null, "invalid response must show unavailable, not escape UI handler");
var validResponse = new AgentSnapshot("LAB_ONLY", "disconnected", Array.Empty<AdapterInfo>());
Assert(await MainWindow.ReadAgentOrUnavailableAsync(() => Task.FromResult(validResponse)) == validResponse, "valid response must remain available");
foreach (var english in new[] { false, true })
{
    Assert(MainWindow.AgentDetail(false, english) != MainWindow.AgentDetail(true, english), "detail must reflect availability");
    Assert(MainWindow.AgentAdminDetail(false, english) != MainWindow.AgentAdminDetail(true, english), "administration must reflect availability");
}
Assert(MainWindow.AgentAdminDetail(true, false).Contains("lecture seule") && MainWindow.AgentDetail(true, false).Contains("ne surveille pas"), "inventory must not imply engine or driver observation");
Assert(MainWindow.AgentStatus(true, false) == "État VPN inconnu" && MainWindow.AgentStatus(false, false) == "Agent indisponible", "availability must not imply VPN state");
Assert(MainWindow.AgentStatus(true, true) == "VPN state unknown", "English VPN state must remain unknown");
Console.WriteLine("OK: invalid IPC response and availability text");
using (var monitor = new ConnectivityMonitor())
{
    var initial = monitor.Current;
    var changes = new List<bool>();
    monitor.Changed += changes.Add;
    monitor.Observe(initial);
    monitor.Observe(!initial);
    monitor.Observe(!initial);
    monitor.Observe(initial);
    Assert(changes.SequenceEqual(new[] { !initial, initial }), "connectivity changes must be deduplicated");
    monitor.Dispose();
    monitor.Observe(!initial);
    Assert(changes.Count == 2, "disposed monitor must stop");
}
Assert((await EndpointResolver.ResolveAsync("localhost", CancellationToken.None)).Length > 0, "localhost lookup");
try { await EndpointResolver.ResolveAsync("bad host/", CancellationToken.None); throw new Exception("invalid hostname accepted"); }
catch (ArgumentException) { }
var plan = new ReconnectPlan(new[] { "lab-a.invalid", "lab-b.invalid" });
Assert(plan.Next(false) is null, "offline must not schedule");
Assert(plan.Next(true)?.Endpoint == "lab-a.invalid", "first endpoint");
Assert(plan.Next(true)?.Endpoint == "lab-b.invalid", "failover endpoint");
for (var i = 0; i < 100; i++) Assert(plan.Next(true)?.Delay <= TimeSpan.FromSeconds(60), "bounded delay");
plan.Reset();
Assert(plan.Next(true)?.Delay == TimeSpan.FromSeconds(1), "reset");
Assert(new ReconnectPlan(Array.Empty<string>()).Next(true) is null, "empty endpoints");
using var stop = new CancellationTokenSource();
var server = Agent.RunAsync(stop.Token);
var snapshot = await Agent.ReadSnapshotAsync();
Assert(snapshot.Mode == "LAB_ONLY" && snapshot.VpnState == "disconnected", "state must be disconnected");
string? oldChallenge = null;
foreach (var requestKind in new[] { "replay", "unknown", "malformed", "oversized" })
{
    await using var pipe = new NamedPipeClientStream(".", "KermariaVpnLabReadOnlyV1", PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    await pipe.ConnectAsync(3000);
    using var reader = new StreamReader(pipe, Encoding.UTF8, false, 1024, true);
    var challenge = await reader.ReadLineAsync() ?? throw new Exception("missing challenge");
    var request = requestKind switch {
        "replay" => JsonSerializer.Serialize(new Request(1, new string('0', 64), "inventory")),
        "unknown" => JsonSerializer.Serialize(new Request(1, challenge, "connect")),
        "oversized" => new string('x', 16384),
        _ => "{"
    };
    if (oldChallenge is not null) Assert(challenge != oldChallenge, "challenge reused");
    oldChallenge = challenge;
    try
    {
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(request + "\n"));
        Assert(await reader.ReadLineAsync() is null, requestKind + " was not rejected");
    }
    catch (IOException) when (requestKind == "oversized") { }
}
snapshot = await Agent.ReadSnapshotAsync();
Assert(snapshot.VpnState == "disconnected", "agent must survive invalid requests");
stop.Cancel();
try { await server; } catch (OperationCanceledException) { }
try { await Agent.ReadSnapshotAsync(); throw new Exception("unavailable agent accepted"); }
catch (OperationCanceledException) { }
Console.WriteLine("OK: inventory, replay, unknown operation, malformed message, recovery, cancellation, unavailable agent");


var testDir = Path.Combine(Path.GetTempPath(), "kvp-profiles-" + Guid.NewGuid().ToString("N"));
try
{
    var path = Path.Combine(testDir, "profiles.json");
    var store = new ProfileStore(path);
    Assert(store.Load().Count == 0, "missing profiles should be empty");
    store.Save(new[] { new VpnProfile("Bureau", "vpn.example.invalid", "backup.example.invalid", true) });
    var loaded = store.Load();
    Assert(loaded.Count == 1 && loaded[0].AutoConnect && loaded[0].SecondaryEndpoint == "backup.example.invalid", "profile roundtrip");
    foreach (var invalid in new[] {
        new[] { new VpnProfile("", "vpn.example.invalid", "", false) },
        new[] { new VpnProfile("x", "https://bad/", "", false) },
        new[] { new VpnProfile("x", "one.invalid", "", false), new VpnProfile("X", "two.invalid", "", false) }
    })
    {
        try { store.Save(invalid); throw new Exception("invalid profile accepted"); } catch (InvalidDataException) { }
        Assert(store.Load().Single().Name == "Bureau", "invalid update must preserve existing profiles");
    }
    File.WriteAllText(path, "{");
    try { store.Load(); throw new Exception("corrupt store accepted"); } catch (JsonException) { }
    File.WriteAllText(path, new string('x', 65537));
    try { store.Load(); throw new Exception("oversized store accepted"); } catch (InvalidDataException) { }
    store.Save(Array.Empty<VpnProfile>());
    Assert(store.Load().Count == 0, "profile removal");
}
finally { if (Directory.Exists(testDir)) Directory.Delete(testDir, true); }
Console.WriteLine("OK: profile persistence, validation, corruption and removal");

// A non-SYSTEM server cannot impersonate the LAB_ONLY service to the WPF client.
using (var fakeStop = new CancellationTokenSource())
{
    var fake = Agent.RunAsync(fakeStop.Token, service: true);
    try { await Agent.ReadSnapshotAsync(service: true); throw new Exception("non-SYSTEM server accepted"); }
    catch (IOException) { }
    catch (UnauthorizedAccessException) { } // ACL rejection at Connect is also fail-closed.
    fakeStop.Cancel();
    try { await fake; } catch (OperationCanceledException) { }
}
Console.WriteLine("OK: untrusted service identity rejected");

// SCM transition logic tested without installing or starting a Windows service.
var lifecycle = new ServiceLifecycle();
var states = new List<string>();
lifecycle.Stop(() => states.Add("STOP_PENDING"), () => states.Add("cancel"));
Assert(!lifecycle.Start(new TaskCompletionSource().Task, () => states.Add("RUNNING")), "stop before running");
Assert(states.SequenceEqual(new[] { "STOP_PENDING", "cancel" }), "running after stop");
var failedLifecycle = new ServiceLifecycle();
var reported = false;
try { failedLifecycle.Start(Task.FromException(new IOException("initial failure")), () => reported = true); throw new Exception("initial failure swallowed"); }
catch (IOException) { }
Assert(!reported, "failed agent reported running");
var finishedLifecycle = new ServiceLifecycle();
var finishedStates = new List<string>();
finishedLifecycle.Finish(() => finishedStates.Add("STOPPED"));
finishedLifecycle.Stop(() => finishedStates.Add("STOP_PENDING"), () => { });
Assert(finishedStates.SequenceEqual(new[] { "STOPPED" }), "stop after stopped");
Assert(new ServiceLifecycle().Run(Task.FromException(new IOException("initial failure")), () => throw new Exception("unexpected RUNNING"), CancellationToken.None) == 1064, "initial failure must produce a nonzero SCM exit code");
Assert(new ServiceLifecycle().Run(Task.CompletedTask, () => throw new Exception("unexpected RUNNING"), CancellationToken.None) == 1064, "already stopped agent must fail startup");
var unexpectedlyStopped = new TaskCompletionSource();
Assert(new ServiceLifecycle().Run(unexpectedlyStopped.Task, () => unexpectedlyStopped.SetResult(), CancellationToken.None) == 1064, "unexpected agent termination must fail service");
using (var normalStop = new CancellationTokenSource())
{
    var stoppedAgent = new TaskCompletionSource();
    Assert(new ServiceLifecycle().Run(stoppedAgent.Task, () => { normalStop.Cancel(); stoppedAgent.SetResult(); }, normalStop.Token) == 0, "requested stop must succeed");
}
for (var iteration = 0; iteration < 1000; iteration++)
{
    var concurrent = new ServiceLifecycle();
    var observed = new List<string>();
    var start = Task.Run(() => concurrent.Start(new TaskCompletionSource().Task, () => observed.Add("RUNNING")));
    var halt = Task.Run(() => concurrent.Stop(() => observed.Add("STOP_PENDING"), () => { }));
    await Task.WhenAll(start, halt);
    Assert(observed.Last() == "STOP_PENDING", "concurrent RUNNING after STOP_PENDING");
}
Console.WriteLine("OK: serialized SCM state transitions and initial failure propagation (no SCM installation)");

// The service pipe uses FirstPipeInstance: collision must fault startup, not claim RUNNING.
await using (var occupied = new NamedPipeServerStream("KermariaVpnLabServiceReadOnlyV1", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous))
{
    using var collisionStop = new CancellationTokenSource();
    var collision = Agent.RunAsync(collisionStop.Token, service: true);
    var collisionRunning = false;
    var exit = new ServiceLifecycle().Run(collision, () => collisionRunning = true, CancellationToken.None);
    Assert(exit != 0 && !collisionRunning, "pipe creation failure must fail startup");
}
Console.WriteLine("OK: oversized request recovery and occupied service pipe fails closed");
Assert(Agent.SerializeSnapshot(new AgentSnapshot("LAB_ONLY", "disconnected", Array.Empty<AdapterInfo>())).Length > 0, "small snapshot serializes");
try
{
    Agent.SerializeSnapshot(new AgentSnapshot("LAB_ONLY", "disconnected", new[] { new AdapterInfo(new string('é', 16384), "Up") }));
    throw new Exception("oversized inventory accepted");
}
catch (InvalidDataException) { }
Console.WriteLine("OK: bounded inventory and unexpected service termination");

IAdapterProvider provider = new UnavailableAdapterProvider();
foreach (var size in new[] { 60, 1518 })
    Assert((await provider.OpenAsync(new AdapterOpenRequest(Guid.NewGuid(), size), CancellationToken.None)).Failure == AdapterOpenFailure.DriverAndEngineNotAvailable, "provider must not claim an adapter is open");
foreach (var request in new[] { new AdapterOpenRequest(Guid.Empty, 60), new AdapterOpenRequest(Guid.NewGuid(), 59), new AdapterOpenRequest(Guid.NewGuid(), 1519), new AdapterOpenRequest(Guid.NewGuid(), int.MaxValue) })
    Assert((await provider.OpenAsync(request, CancellationToken.None)).Failure == AdapterOpenFailure.InvalidRequest, "invalid adapter request must be refused");
using (var cancelled = new CancellationTokenSource())
{
    cancelled.Cancel();
    try { await provider.OpenAsync(new AdapterOpenRequest(Guid.NewGuid(), 60), cancelled.Token); throw new Exception("cancelled open accepted"); }
    catch (OperationCanceledException) { }
}
Console.WriteLine("OK: adapter provider refuses unavailable driver and engine, invalid bounds and cancellation");

ServiceShutdownTests.Run();

await ServicePipeAclTests.RunAsync();

DriverProtocolLabTests.Run();
await ReadinessContractLabTests.RunAsync();
await Phase10DServiceLabTests.RunAsync();
await ReadinessAckLabTests.RunAsync();
await ReadinessServicePathTests.RunAsync();
await ServiceIntegration03Tests.RunPumpTestsAsync();
await SessionQuarantineLabTests.RunAsync();
await ServiceRecoveryFenceLabTests.RunAsync();
await FrameBridgeLabTests.RunAsync();

await QuicFrameCodecLabTests.RunAsync();
await QuicTransportLabTests.RunAsync();
await TransportLifetimeLabTests.RunAsync();
QuicAdmissionV3LabTests.Run();
await SessionOrchestratorLabTests.RunAsync();
await SessionLeaseProtocolLabTests.RunAsync();
await SessionLeaseRenewalLabTests.RunAsync();
await LabServiceSessionTests.RunAsync();
DriverControlLabTests.Run();
LabKernelControlProbeTests.Run();
await DriverFrameEndpointLabTests.RunAsync();
await DriverEndpointLifetimeLabTests.RunAsync();
await PilotUiTests.RunAsync();
