using System.Net;
using Kermaria.Agent;
if (args is ["--client-control-access"])
{
    ClientControlAccessTests.Run();
    return;
}
if (args.Contains("--transport-loopback-benchmark"))
{
    await TransportLoopbackBenchmark.RunAsync();
    return;
}
if (args.Contains("--direct-session-status"))
{
    await DirectSessionStatusTests.RunAsync();
    return;
}
if (args.Contains("--client-machine-policy"))
{
    ClientMachinePolicyTests.Run();
    await ClientMachinePolicyTests.RunStateAsync();
    return;
}
if (args is ["--separate-client-revocation", var separateClientScratch])
{
    await SeparateClientRevocationTests.RunAsync(Path.GetFullPath(separateClientScratch));
    return;
}
if (args is ["--import-exported-hub-profile", var exportedProfile])
{
    CommercialProfileImportTests.ImportExportedHubProfile(Path.GetFullPath(exportedProfile));
    return;
}
if (args.Contains("--direct-ethernet"))
{
    await DirectEthernetContractTests.Run();
    return;
}
if (args.Contains("--commercial-profile-import-native"))
{
    CommercialProfileImportTests.RunNative();
    return;
}
if (args.Contains("--commercial-profile-import"))
{
    CommercialProfileImportTests.Run();
    return;
}
if (args.Contains("--connection-snapshot"))
{
    ConnectionSnapshotTests.Run();
    return;
}
if (args.Contains("--profile-trust-root"))
{
    ProfileTrustRootTests.Run();
    return;
}
if (args.Contains("--canonical-root"))
{
    CanonicalRootTests.Run();
    return;
}
if (args.Contains("--managed-shutdown"))
{
    await ManagedShutdownTests.Run();
    return;
}
if (args.Contains("--alwayson-binding"))
{
    AlwaysOnNativeBindingTests.Run();
    return;
}
if (args.Contains("--managed-alwayson-revocation"))
{
    await ManagedAlwaysOnRevocationTests.RunAsync();
    return;
}
if (args.Contains("--managed-local"))
{
    ManagedLocalConnectionTests.Run();
    await MtuStartupTests.RunAsync();
    return;
}
if (args.Contains("--mac-selection"))
{
    MacSelectionTests.Run();
    return;
}
if (args.Contains("--tap-quic"))
{
    await TapWindows6QuicBridgeLabTests.RunAsync();
    return;
}
if (args.Contains("--tap-frames"))
{
    await TapWindows6FrameTransportTests.RunAsync();
    return;
}
if (args.Length == 4 && args[0] == "--tap-native")
{
    await TapNativeAccessChecks.RunAsync(Guid.Parse(args[1]), IPAddress.Parse(args[2]), IPAddress.Parse(args[3]));
    return;
}
if (args.Length == 4 && args[0] == "--wintun-native")
{
    await WintunNativeChecks.RunAsync(args[1], IPAddress.Parse(args[2]), IPAddress.Parse(args[3]));
    return;
}
if (args.Contains("--native-socket-binding"))
{
    NativeSocketBindingTests.Run();
    return;
}
if (args.Contains("--multiprotocol"))
{
    MultiprotocolSessionTests.Run();
    return;
}

if (args.Contains("--rc1-pnp-safety"))
{
    await Rc1PnpSafetyTests.RunAsync();
    await Rc1PnpRecoveryTests.RunAsync();
    return;
}
if (args.Contains("--native-grants"))
{
    NativeGrantTests.Run();
    return;
}
if (args.Contains("--protocol-selection"))
{
    ProtocolSelectionTests.Run();
    await ActiveTlsSelectionTests.RunAsync();
    return;
}
if (args.Contains("--quic-throughput"))
{
    await NativeQuicThroughput.Run();
    return;
}
if (args.Contains("--data-path"))
{
    DataPathTests.Run(args.Contains("--benchmark-readonly"));
    return;
}
await ServiceArchitectureTests.Run();

if (args.Length == 2 && args[0] == "--manifest-json")
{
    using var input = File.OpenRead(args[1]);
    var (document, profiles) = PilotProfilesLab.Parse(input);
    if (document.Version != 2 || document.Revision <= 0 || profiles.Count != 1 || profiles[0].Id != "client-1")
        throw new InvalidDataException("Manifeste Core v2 inattendu");
    Console.WriteLine("PASS: manifeste public v2 parsé par l'agent Windows (sans installation)");
    return;
}

PilotProfilePortTests.Run();
PilotProfileListTests.Run();
ClientControlAccessTests.Run();

const string sid = "S-1-5-21-1-2-3-1001";
var identity = new AuthorizedSessionProfileLab(1, Enumerable.Repeat((byte)1, 16).ToArray(),
    [2, 0, 0, 0, 0, 1], "org", "hub", 1, 1);
var settings = new LabServiceSettings(identity,
    new IPEndPoint(IPAddress.Parse("198.18.10.3"), 0),
    new IPEndPoint(IPAddress.Parse("198.18.10.1"), 443),
    "server", new byte[32], new byte[32], ActiveTrialEnabled: true);
var profile = new PilotProfile("A", "A", new HashSet<string> { sid }, settings);
var missingEnrollment = profile with { Id = "missing-" + Guid.NewGuid().ToString("N") };
if (PilotProfilesLab.MachineReadiness(missingEnrollment) != "unavailable")
    throw new Exception("Profil sans clé CNG ni état d'enrôlement annoncé prêt");
PilotRequest Request(string operation, Guid? command = null, Guid? session = null) =>
    new(1, new string('A', 64), Guid.NewGuid(), operation, "A", command, session);
AcceptedSessionLab Proof(ulong expires) => new(new FrameBridgeBinding(
    Convert.ToHexString(settings.Profile.InstanceId), "org", "hub", new string('A', 32), 1), 1, expires);
void Check(bool condition, string reason) { if (!condition) throw new Exception(reason); }

async Task Exercise(bool accept)
{
    var observerReady = new TaskCompletionSource<Action<string>>(TaskCreationOptions.RunContinuationsAsynchronously);
    async Task Session(LabServiceSettings _, Action<string> observer, CancellationToken stop)
    {
        observerReady.SetResult(observer);
        try { await Task.Delay(Timeout.Infinite, stop); } catch (OperationCanceledException) { }
        observer("final_revoke_acknowledged");
    }
    var controller = new PilotControllerLab([profile], _ => { }, Session, _ => "ready");
    var start = controller.Handle(sid, Request("connect", Guid.NewGuid()));
    Check(start.result == "accepted" && start.state == "Connecting" && start.sessionId is not null,
        "Connexion prématurée");
    var report = await observerReady.Task.WaitAsync(TimeSpan.FromSeconds(5));
    report("readiness stage=acknowledged session=forged generation=1 admission=1");
    Check(controller.Handle(sid, Request("status")).state == "Connecting", "Texte diagnostique accepté comme preuve");
    controller.ObserveAccepted(settings, Proof(accept
        ? (ulong)DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()
        : (ulong)DateTimeOffset.UtcNow.AddMinutes(-1).ToUnixTimeSeconds()));
    var observed = controller.Handle(sid, Request("status"));
    Check(observed.state == (accept ? "Connected" : "Quarantine"), "Admission structurée mal classée");
    if (accept)
    {
        Check(controller.Handle(sid, Request("disconnect", Guid.NewGuid(), start.sessionId)).state == "Disconnecting",
            "Déconnexion non engagée");
        for (var n = 0; n < 100 && controller.Handle(sid, Request("status")).state != "Disconnected"; n++)
            await Task.Delay(10);
        Check(controller.Handle(sid, Request("status")).state == "Disconnected", "Drainage non observé");
    }
    else
    {
        Check(observed.errorCode == "effective_policy_unavailable", "Expiration non refusée");
        try { await controller.StopAsync(); } catch (IOException) { }
    }
}

await Exercise(true);
await Exercise(false);
Console.WriteLine("OK: le service LAB_ONLY exige une admission structurée et refuse un ACK diagnostique ou expiré (doubles, sans NDIS).");
