using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;
using Kermaria.Update;

if (args.SequenceEqual(new[] { "--request-reboot-active" }))
{
    Console.WriteLine(RebootControl.RequestActive());
    return;
}

bool activeInitialization = args.Length == 1 && args[0] is "--initialize-catalog-active" or "--initialize-journal-active" or "--initialize-inventory-active";
var machineDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", activeInitialization ? "ActiveUpdate" : "Update");
if (args.SequenceEqual(new[] { "--initialize-catalog" }) || args.SequenceEqual(new[] { "--initialize-catalog-active" }))
{
    var config = PipelineConfigurationBridge.InitializeCatalog(machineDirectory, activeInitialization);
    Console.WriteLine(config);
    return;
}
if (args.SequenceEqual(new[] { "--initialize-journal" }) || args.SequenceEqual(new[] { "--initialize-journal-active" }))
{
    var config = UpdateServiceConfiguration.Load(machineDirectory);
    using var key = UpdateServiceConfiguration.ImportKey(config.MetadataPublicKey);
    ReplayJournal.Provision(machineDirectory, ReplayJournal.Binding(config.ClientId, new Uri(config.Origin), key.ExportSubjectPublicKeyInfo()));
    Console.WriteLine("Journal initialisé ; aucune consultation ni installation effectuée.");
    return;
}
if (args.SequenceEqual(new[] { "--initialize-inventory" }) || args.SequenceEqual(new[] { "--initialize-inventory-active" }))
{
    var config = UpdateServiceConfiguration.Load(machineDirectory);
    MachineInventoryReporter.Provision(machineDirectory,
        MachineInventoryReporter.Binding(config.ClientId, new Uri(config.Origin), config.ClientCertificateSha256));
    Console.WriteLine("Journal d'inventaire initialisé ; aucun relevé envoyé.");
    return;
}
bool newService = args.SequenceEqual(new[] { "--service-updater" });
if (newService) throw new NotSupportedException("Updater désactivé dans cette installation vide ; un module compatible doit être configuré explicitement.");
bool activeService = newService || args.SequenceEqual(new[] { "--service-l3-active" });
if (!activeService && !args.SequenceEqual(new[] { "--service" })) throw new ArgumentException("Invocation de service invalide");
Scm.Run(activeService, newService);

// SCM process. The separate LAB helper performs installation after this service exits.
static class Scm
{
    static string Name = "KermariaVpnUpdate";
    static bool Active;
    const uint OwnProcess = 0x10, Stopped = 1, StartPending = 2, StopPending = 3, Running = 4;
    static readonly CancellationTokenSource Stop = new();
    static readonly ServiceMain MainDelegate = ServiceMainCallback;
    static readonly Handler HandlerDelegate = Control;
    static IntPtr handle;
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Entry { public string? name; public ServiceMain? callback; }
    [StructLayout(LayoutKind.Sequential)]
    struct Status { public uint type, state, accepted, win32Exit, serviceExit, checkpoint, waitHint; }
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate void ServiceMain(uint argc, IntPtr argv);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate uint Handler(uint control, uint eventType, IntPtr eventData, IntPtr context);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool StartServiceCtrlDispatcher(Entry[] table);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr RegisterServiceCtrlHandlerEx(string name, Handler callback, IntPtr context);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetServiceStatus(IntPtr handle, ref Status status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern IntPtr RegisterEventSource(string? server, string source);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern bool ReportEvent(IntPtr source, ushort type, ushort category, uint id, IntPtr sid, ushort count, uint size, string[] strings, IntPtr data);
    [DllImport("advapi32.dll")] static extern bool DeregisterEventSource(IntPtr source);

    public static void Run(bool active, bool newService)
    {
        Active = active; Name = newService ? "KermariaVpnUpdater" : active ? "KermariaVpnL3ActiveUpdate" : "KermariaVpnUpdate";
        if (!StartServiceCtrlDispatcher(new[] { new Entry { name = Name, callback = MainDelegate }, new Entry() }))
            throw new Win32Exception();
    }
    static void Set(uint state, uint error = 0)
    {
        var status = new Status { type = OwnProcess, state = state, accepted = state == Running ? 5u : 0,
            win32Exit = error, waitHint = state is StartPending or StopPending ? 10000u : 0 };
        if (!SetServiceStatus(handle, ref status)) throw new Win32Exception();
    }
    static void Log(string state)
    {
        var source = RegisterEventSource(null, "Application");
        if (source == IntPtr.Zero) return;
        try { ReportEvent(source, 4, 0, 0, IntPtr.Zero, 1, 0, new[] { JsonSerializer.Serialize(new { service = Name, update_state = state }) }, IntPtr.Zero); }
        finally { DeregisterEventSource(source); }
    }
    static uint Control(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        if (control is 1 or 5) { try { Set(StopPending); Stop.Cancel(); } catch { return 1; } }
        return 0;
    }
    static void ServiceMainCallback(uint argc, IntPtr argv)
    {
        handle = RegisterServiceCtrlHandlerEx(Name, HandlerDelegate, IntPtr.Zero);
        if (handle == IntPtr.Zero) return;
        uint error = 0;
        try
        {
            Set(StartPending);
            var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", Active ? "ActiveUpdate" : "Update");
            Set(Running);
            UpdateWorker.RunAsync(directory, Log, Stop.Token, Active).GetAwaiter().GetResult();
        }
        catch { error = 1064; }
        finally { try { Set(Stopped, error); } catch { } }
    }
}
