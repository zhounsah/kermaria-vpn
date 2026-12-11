using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Client;
using Kermaria.Agent;

// LAB_ONLY: pilot mode can bind the NDIS miniport and open a QUIC session on explicit IPC connect.
if (args.Length == 2 && args[0] == "--tap-lab-once")
{
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    try { await TapWindows6LabStart.RunAsync(args[1], stop.Token); }
    catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    return;
}
if (args.Length == 4 && args[0] == "--reenrollment-csr" && args[2] == "--organization")
{
    Console.WriteLine("CSR public : " + MachineEnrollmentLab.RequestReenrollment(args[1], args[3]));
    return;
}
if (args.Length == 5 && args[0] == "--reenrollment-complete" && args[3] == "--organization")
{
    MachineEnrollmentLab.CompleteReenrollment(args[1], args[2], args[4]);
    Console.WriteLine("Réenrôlement L2 terminé ; manifeste actualisé pour le miniport observé.");
    return;
}
if (args.Length == 2 && args[0] == "--enrollment-csr")
{
    Console.WriteLine("CSR public : " + MachineEnrollmentLab.RequestCsr(args[1]));
    return;
}
if (args.Length == 5 && args[0] == "--enrollment-install" && args[3] == "--organization")
{
    MachineEnrollmentLab.Install(args[1], args[2], args[4]);
    Console.WriteLine("Certificat public installé et lié à la clé machine.");
    return;
}
if (args.Length == 4 && args[0] == "--import-pilot-manifest" && args[2] == "--organization")
{
    MachineManifestLab.Import(args[1], args[3]);
    Console.WriteLine("Manifeste LAB_ONLY installé ; le service applique la révision après libération de la session.");
    return;
}
if (args.Length == 2 && args[0] == "--validate-pilot-profiles")
{
    var profiles = PilotProfilesLab.Load(args[1]);
    Console.WriteLine(JsonSerializer.Serialize(profiles.Select(p => new { p.Id, p.DisplayName, readiness = PilotProfilesLab.MachineReadiness(p) })));
    return;
}
if (args.SequenceEqual(new[] { "--process-lab" }))
{
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    var task = Agent.RunAsync(stop.Token);
    // Pipe creation happens synchronously before the first incomplete await.
    if (task.IsCompleted) { await task; throw new InvalidOperationException("Agent stopped before process startup"); }
    Console.WriteLine("LAB_ONLY process ready");
    var input = Console.In.ReadLineAsync();
    if (await Task.WhenAny(task, input) == task)
    {
        try { await task; } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        if (!stop.IsCancellationRequested) throw new InvalidOperationException("Agent stopped unexpectedly");
    }
    stop.Cancel();
    try { await task; } catch (OperationCanceledException) { }
    return;
}
if (args.SequenceEqual(new[] { "--service-l3-active" })) { Scm.RunL3Active(); return; }
if (args.SequenceEqual(new[] { "--initialize-managed-adapters" }))
{
    ManagedAdapterService.Initialize();
    Console.WriteLine("Journal de gestion machine provisionné.");
    return;
}
if (args.SequenceEqual(new[] { "--service-tunnel" })) { Scm.RunL3Active(true); return; }
if (args.SequenceEqual(new[] { "--service-l3-lab" })) { Scm.RunL3(); return; }
// --service-lab-tunnel : meme session LAB_ONLY, mais enregistree sous le nom
// canonique KermariaVpnTunnel. C est le nom dont le pilote construit le SID
// autorise lorsqu il est compile en service de tunnel gere ; sous l ancien nom
// KermariaVpnLabAgent, le noyau refuse chaque IRP et le service ne peut meme
// pas s attacher au SCM. Les deux autres modes sont inchanges.
if (!args.SequenceEqual(new[] { "--service-lab" }) && !args.SequenceEqual(new[] { "--service-lab-pilot" })
    && !args.SequenceEqual(new[] { "--service-lab-tunnel" }))
    throw new ArgumentException("LAB_ONLY mode required");
if (args[0] == "--service-lab-tunnel") Scm.RunLabTunnel();
else Scm.Run(args[0] == "--service-lab-pilot");

static class Scm
{
    const string Name = "KermariaVpnLabAgent", L3Name = "KermariaVpnL3LabClient";
    static string serviceName = Name;
    static bool l3Mode, l3ActiveMode;
    const uint OwnProcess = 0x10, StartPending = 2, StopPending = 3, Running = 4, Stopped = 1;
    static readonly CancellationTokenSource Stop = new();
    static readonly ServiceLifecycle Lifecycle = new();
    static readonly ServiceMain MainDelegate = ServiceMainCallback;
    static readonly Handler HandlerDelegate = Control;
    static IntPtr statusHandle;
    static bool machinePilot;
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Entry { public string? name; public ServiceMain? callback; }
    [StructLayout(LayoutKind.Sequential)]
    struct Status { public uint type, state, accepted, win32Exit, serviceExit, checkpoint, waitHint; }
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate void ServiceMain(uint argc, IntPtr argv);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate uint Handler(uint control, uint eventType, IntPtr eventData, IntPtr context);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool StartServiceCtrlDispatcher(Entry[] table);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr RegisterServiceCtrlHandlerEx(string name, Handler callback, IntPtr context);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetServiceStatus(IntPtr handle, ref Status status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr RegisterEventSource(string? server, string source);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ReportEvent(IntPtr source, ushort type, ushort category, uint id, IntPtr sid, ushort count, uint size, string[] strings, IntPtr data);
    [DllImport("advapi32.dll")] static extern bool DeregisterEventSource(IntPtr source);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
    static void RequireConfiguredStart()
    {
        IntPtr manager = OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT
        if (manager == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
        try
        {
            IntPtr service = OpenService(manager, serviceName, 1); // SERVICE_QUERY_CONFIG
            if (service == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
            try
            {
                _ = QueryServiceConfig(service, IntPtr.Zero, 0, out uint needed);
                if (needed is < 8 or > 65536) throw new InvalidDataException("Configuration SCM inaccessible");
                IntPtr buffer = Marshal.AllocHGlobal(checked((int)needed));
                try
                {
                    if (!QueryServiceConfig(service, buffer, needed, out _)) throw new System.ComponentModel.Win32Exception();
                    if (!L3ActiveScmPolicy.ValidStartType(l3ActiveMode, Marshal.ReadInt32(buffer, 4), L3ActiveProfiles.CanonicalService)) throw new InvalidDataException("Type de démarrage SCM inattendu");
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }
    static string Detail(Exception error)
    {
        var text = $"failed: {error.GetType().Name}: {error.Message}";
        for (var inner = error.InnerException; inner is not null; inner = inner.InnerException)
            text += $" <- {inner.GetType().Name}: {inner.Message}";
        return text.Length <= 512 ? text : text[..512];
    }
    static void Log(string name, string result) => WriteEvent(JsonSerializer.Serialize(new { timestamp = DateTimeOffset.UtcNow, mode = l3ActiveMode ? "ACTIVE_CANDIDATE" : "LAB_ONLY", event_name = name, result }));
    static void WriteEvent(string text)
    {
        var source = RegisterEventSource(null, "Application");
        if (source != IntPtr.Zero) { ReportEvent(source, 4, 0, 0, IntPtr.Zero, 1, 0, new[] { text }, IntPtr.Zero); DeregisterEventSource(source); }
    }
    static void Set(uint state, uint error = 0)
    {
        var status = new Status { type = OwnProcess, state = state, accepted = state == Running ? 5u : 0, win32Exit = error, waitHint = state is StartPending or StopPending ? 30000u : 0 };
        if (!SetServiceStatus(statusHandle, ref status)) throw new System.ComponentModel.Win32Exception();
    }
    public static void Run(bool useMachinePilot)
    {
        machinePilot = useMachinePilot;
        if (!StartServiceCtrlDispatcher(new[] { new Entry { name = Name, callback = MainDelegate }, new Entry() })) throw new System.ComponentModel.Win32Exception();
    }
    // Session LAB_ONLY ordinaire, enregistree sous le nom canonique du tunnel.
    // Seul le nom change : le reste du cycle de vie est celui de Run.
    public static void RunLabTunnel()
    {
        serviceName = Kermaria.ServiceProtocol.ServiceNames.Tunnel;
        if (!StartServiceCtrlDispatcher(new[] { new Entry { name = serviceName, callback = MainDelegate }, new Entry() }))
            throw new System.ComponentModel.Win32Exception();
    }

    public static void RunL3()
    {
        serviceName = L3Name; l3Mode = true;
        if (!StartServiceCtrlDispatcher(new[] { new Entry { name = serviceName, callback = MainDelegate }, new Entry() })) throw new System.ComponentModel.Win32Exception();
    }
    public static void RunL3Active(bool canonical=false)
    {
        if (canonical)
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!identity.IsSystem) throw new UnauthorizedAccessException("Exécution SCM sous SYSTEM requise");
        }
        serviceName = canonical?Kermaria.ServiceProtocol.ServiceNames.Tunnel:"KermariaVpnL3ActiveClient"; l3Mode = true; l3ActiveMode = true;
        L3ActiveSession.RequirePolicyService=canonical;
        L3ActiveProfiles.CanonicalService=canonical;
        if (!StartServiceCtrlDispatcher(new[] { new Entry { name = serviceName, callback = MainDelegate }, new Entry() })) throw new System.ComponentModel.Win32Exception();
    }
    static uint Control(uint control, uint eventType, IntPtr data, IntPtr context)
    {
        if (control is 1 or 5) { try { Lifecycle.Stop(() => Set(StopPending), Stop.Cancel); } catch { return 1; } }
        return 0;
    }
    static async Task RunActiveTunnelAsync(CancellationToken stop)
    {
        if (!L3ActiveSession.RequirePolicyService)
        {
            await L3ActiveControlPipe.RunAsync(WriteEvent, stop);
            return;
        }

        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var management = ManagedAdapterService.RunIfConfiguredAsync(result => Log("managed_adapter_channel", result), lifetime.Token);
        try
        {
            await L3ActiveControlPipe.RunAsync(WriteEvent, stop);
        }
        finally
        {
            await lifetime.CancelAsync();
            await management;
        }
    }

    static void ServiceMainCallback(uint argc, IntPtr argv)
    {
        statusHandle = RegisterServiceCtrlHandlerEx(serviceName, HandlerDelegate, IntPtr.Zero);
        if (statusHandle == IntPtr.Zero) return;
        uint error = 0;
        try
        {
            Set(StartPending); Agent.AuditSink = WriteEvent; Log("service_start", "starting");
            if (l3Mode)
            {
                RequireConfiguredStart();
                var l3Task = l3ActiveMode ? RunActiveTunnelAsync(Stop.Token) : L3ControlPipeLab.RunAsync(WriteEvent, Stop.Token);
                error = Lifecycle.Run(l3Task, () => { Set(Running); Log("l3_service_start", "running"); }, Stop.Token, l3ActiveMode ? TimeSpan.FromSeconds(30) : null);
                if (error != 0) Log("l3_service_failure", "failed");
                return;
            }
            var diagnostic = Environment.GetEnvironmentVariable("KVPN_LAB_CONTROL_SELFTEST");
            if (diagnostic is not null)
            {
                if (diagnostic != "LAB_ONLY") throw new InvalidOperationException("Invalid LAB_ONLY diagnostic opt-in");
                Set(Running);
                if (!LabKernelControlProbe.Run(result => Log("kernel_ipc_probe", result))) error = 1064;
                return;
            }
            var pilot = machinePilot ? "LAB_ONLY" : Environment.GetEnvironmentVariable("KVPN_LAB_PILOT");
            if (pilot is not null)
            {
                if (pilot != "LAB_ONLY") throw new InvalidOperationException("Activation du pilotage invalide");
                // Pilot mode never reads or starts the legacy environment session.
                var profilePath = machinePilot
                    ? MachineManifestLab.ProfilePath
                    : Environment.GetEnvironmentVariable("KVPN_LAB_PILOT_PROFILE_FILE") ?? "";
                var (document, profiles) = PilotProfilesLab.LoadVersioned(profilePath);
                if (machinePilot && document.Version != 2) throw new InvalidDataException("Manifeste versionné requis");
                using var journal = machinePilot ? new ProtectedNetworkJournal(MachineManifestLab.DirectoryPath) : null;
                NetworkChangeManager? network = journal is null ? null : new NetworkChangeManager(
                    new NetworkBackendRouter(new WindowsIpv4RouteBackend(new WindowsRouteApi(), (identity, index) => {
                        var matches = PilotMiniports.Discover().Where(p =>
                            string.Equals(p.PnpId, identity, StringComparison.OrdinalIgnoreCase) && p.InterfaceIndex == index).ToArray();
                        if (matches.Length != 1) throw new InvalidDataException("Identité d'adaptateur réseau non confirmée");
                    }), new WindowsNrptBackend(new UnavailableNrptApi())), journal);
                // Any uncertain residual change prevents the service from reporting ready.
                network?.ReconcileAndRollback();
                // Only the authenticated effective-policy transport may authorize L3 changes.
                PilotControllerLab? controller = null;
                bool CurrentManifestStillAuthorizes(PilotProfile expected)
                {
                    try
                    {
                        var (candidate, acceptedProfiles) = PilotProfilesLab.LoadVersioned(profilePath);
                        // A changed manifest is adopted only by the normal revision
                        // transition after cleanup. Never recover using its old snapshot.
                        return candidate.Revision == document.Revision && candidate.Organization == document.Organization &&
                            JsonSerializer.Serialize(candidate) == JsonSerializer.Serialize(document) &&
                            acceptedProfiles.Any(x => x.Id == expected.Id && x.AuthorizedSids.SetEquals(expected.AuthorizedSids));
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException)
                    { return false; }
                }
                async Task RunChecked(LabServiceSettings settings, Action<string> report, CancellationToken token)
                {
                    var matches = controller!.ProfilesSnapshot().Where(p => ReferenceEquals(p.Settings, settings)).ToArray();
                    if (matches.Length != 1) throw new InvalidDataException("Profil de session absent ou ambigu");
                    PilotProfileSnapshotGuard.BeforeOpeningSession(() => CurrentManifestStillAuthorizes(matches[0]), report);
                    MachineEnrollmentLab.ValidateProfile(matches[0]);
                    await LabServiceSession.RunOnceAsync(settings, report, token, accepted => controller.ObserveAccepted(settings, accepted)).ConfigureAwait(false);
                }
                controller = new PilotControllerLab(profiles, WriteEvent, run: RunChecked, readiness: PilotProfilesLab.MachineReadiness, network: network,
                    effectiveNetworkPolicy: machinePilot ? EffectiveL3ClientLab.Fetch : null,
                    requireAcceptedProof: true, recoveryAuthorization: CurrentManifestStillAuthorizes);
                void Refresh()
                {
                    try
                    {
                        var (candidate, replacement) = PilotProfilesLab.LoadVersioned(profilePath);
                        MachineManifestLab.CheckTransition(candidate, document, document.Organization!);
                        if (controller.ReplaceProfiles(replacement))
                        {
                            document = candidate;
                            Log("manifest_reload", "applied");
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or ArgumentException)
                    { /* unchanged, invalid or inaccessible: retain the last accepted snapshot */ }
                }
                var pilotTask = RunPilotAsync(profiles, controller, Stop.Token, machinePilot ? Refresh : null, machinePilot);
                error = Lifecycle.Run(pilotTask, () => { Set(Running); Log("service_start", "running"); }, Stop.Token);
                if (error != 0) Log("service_failure", "failed");
                return;
            }
            var settings = LabServiceSettings.Read(Environment.GetEnvironmentVariable);
            if (settings is not null) throw new InvalidDataException("Session de service sans profil machine enrôlé refusée");
            var revokeTimeout = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var task = LabServiceSupervisor.RunAsync(settings,
                token => Agent.RunAsync(token, service: true),
                (config, token) => LabServiceSession.RunOnceAsync(config, result => {
                    if (result == "early_revoke_pending_timeout") revokeTimeout.TrySetResult();
                    Log("lab_session", result);
                }, token),
                Stop.Token, revokeTimeout.Task, report: result => Log("lab_session", result));
            error = Lifecycle.Run(task, () => { Set(Running); Log("service_start", "running"); }, Stop.Token);
            if (error != 0) Log("service_failure", "failed");
        }
        // Sans le type et le message, un echec de demarrage est indiagnosticable :
        // le service sort en 1064 sans dire pourquoi. Les messages leves ici sont
        // des libelles de configuration, jamais des secrets ; la longueur est bornee.
        catch (Exception ex) { error = 1064; Log("service_failure", Detail(ex)); }
        finally { Log("service_stop", error == 0 ? "stopped" : "failed"); try { Lifecycle.Finish(() => Set(Stopped, error)); } catch { } }
    }

    static async Task RunPilotAsync(IReadOnlyList<PilotProfile> profiles, PilotControllerLab controller, CancellationToken stop, Action? refresh, bool machinePilot)
    {
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var inventory = Agent.RunAsync(cancel.Token, service: true);
        var commands = PilotPipeLab.RunAsync(profiles, controller, WriteEvent, cancel.Token, refresh);
        // Until 12.1 supplies protected policy and identity adapters, this worker
        // is alive but cannot issue connection or network commands.
        var alwaysOn = machinePilot
            ? new AlwaysOnSupervisor(new UnavailableAlwaysOnPlatform(), new HttpsAlwaysOnChallenge(), reason => Log("always_on", reason),
                new AlwaysOnRevisionJournal(MachineManifestLab.DirectoryPath, directory =>
                {
                    if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(directory) || directory.StartsWith(@"\\", StringComparison.Ordinal) ||
                        new DriveInfo(Path.GetPathRoot(directory)!).DriveType != DriveType.Fixed)
                        throw new InvalidDataException("Répertoire Always On non local");
                    PilotProfilesLab.CheckDirectory(new DirectoryInfo(directory));
                    foreach (var name in AlwaysOnRevisionJournal.FileNames)
                    {
                        var file = new FileInfo(Path.Combine(directory, name));
                        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
                            throw new InvalidDataException("Journal Always On absent ou redirigé");
                        PilotProfilesLab.CheckAcl(file.GetAccessControl());
                    }
                }), trust: null).RunAsync(cancel.Token)
            : Task.Delay(Timeout.Infinite, cancel.Token);
        if (machinePilot) Log("always_on", "policy_provider_unavailable");
        try
        {
            var stopped = Task.Delay(Timeout.Infinite, stop);
            var first = await Task.WhenAny(inventory, commands, alwaysOn, stopped).ConfigureAwait(false);
            if (first != stopped && !stop.IsCancellationRequested) { await first.ConfigureAwait(false); throw new IOException("Composant du service arrêté"); }
        }
        finally
        {
            cancel.Cancel();
            await controller.StopAsync().ConfigureAwait(false);
            try { await Task.WhenAll(inventory, commands, alwaysOn).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        }
    }
}
