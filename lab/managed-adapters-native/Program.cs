using System.Management;
using System.Security.AccessControl;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.ManagedAdapters;

// Explicit LAB_ONLY entry point. Never launched by the installed product.
if (args.Length != 3 || args[0] != "LAB_ONLY" || !Guid.TryParse(args[1], out var guest))
    throw new ArgumentException("Usage : LAB_ONLY UUID-SMBIOS répertoire-protégé");
L3ServiceLab.ValidateCurrentGuest(guest);
var directory = Path.GetFullPath(args[2]);
void CheckDirectory(string path) => PilotProfilesLab.CheckDirectory(new DirectoryInfo(path));
void CheckFile(string path) => PilotProfilesLab.CheckAcl(new FileInfo(path).GetAccessControl());
CheckDirectory(directory);
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(120));
var scope = new MachineScope("org-native-lab", "managed-native-lab", Guid.NewGuid());
var card = new ManagedAdapter(Guid.NewGuid(), 1, "Kermaria LAB geree", AdapterKind.L3);
var desired = new DesiredConfiguration(1, scope, 1, [card], [], null,
    new(true, false, false, false, false), null);
var baseline = Inventory();
var events = new List<object>();
using var journal = new ManagedMachineJournal(directory, scope, CheckDirectory, CheckFile, initialize: true);
using var executor = new ManagedWintunExecutor(journal, scope, guest, new(null), code => events.Add(new { audit = code }));
async Task<ObservedState> Apply(DesiredConfiguration configuration)
{
    journal.AcceptConfiguration(configuration);
    var op = new ManagedOperation(1, scope, Guid.NewGuid(), configuration.Revision,
        OperationKind.ApplyConfiguration, null, null, false, DateTimeOffset.UtcNow.AddMinutes(2));
    var receipt = journal.Begin(op, DateTimeOffset.UtcNow);
    if (!receipt.MayStart) throw new InvalidOperationException("Ordre non réservé");
    var entry = journal.Read().Operations.Single(item => item.Operation.Id == op.Id);
    var result = await executor.ExecuteAsync(entry, timeout.Token);
    journal.Complete(result);
    events.Add(new { revision = configuration.Revision, result.Status, result.ErrorCode });
    if (result.Status != OperationStatus.Applied) throw new InvalidOperationException(result.ErrorCode);
    var observed = await executor.ObserveAsync(journal.Read(), timeout.Token);
    if (observed.Status != ApplicationStatus.Applied) throw new InvalidOperationException("Observation non appliquée");
    return observed;
}
try
{
    var created = (await Apply(desired)).Adapters.Single();
    if (created.Status != AdapterStatus.Present || created.WindowsInterfaceId is not Guid id || created.WindowsName != card.Name)
        throw new InvalidOperationException("Création native non confirmée");
    RequireBaseline(baseline);
    events.Add(new { stage = "created", windows_id = id, name = created.WindowsName });
    var renamed = (await Apply(desired with { Revision = 2, Adapters = [card with { Name = "Kermaria LAB renommee" }] })).Adapters.Single();
    if (renamed.WindowsInterfaceId != id || renamed.WindowsName != "Kermaria LAB renommee")
        throw new InvalidOperationException("Renommage natif non confirmé");
    RequireBaseline(baseline);
    var removed = await Apply(desired with { Revision = 3, Adapters = [] });
    if (removed.Adapters.Length != 0 || Inventory().Any(item => item.Id == id))
        throw new InvalidOperationException("Retrait natif non confirmé");
    RequireBaseline(baseline);
    if (Inventory().Length != baseline.Length) throw new InvalidOperationException("Inventaire final divergent");
    events.Add(new { stage = "removed", windows_id = id, baseline_preserved = true });
    Console.WriteLine(JsonSerializer.Serialize(new { mode = "LAB_ONLY", outcome = "PASS", guest, events,
        scope = "native_adapter_lifecycle_only", vpn_data_qualified = false }));
}
catch
{
    Console.WriteLine(JsonSerializer.Serialize(new { mode = "LAB_ONLY", outcome = "FAIL", guest, events }));
    throw;
}
finally { await executor.StopSessionsAsync(); }

static (Guid Id, string Name)[] Inventory()
{
    using var search = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT InterfaceGuid,Name FROM MSFT_NetAdapter");
    using var rows = search.Get();
    return rows.Cast<ManagementObject>().Select(row =>
    {
        using (row) return (Guid.Parse((string)row["InterfaceGuid"]), (string)row["Name"]);
    }).ToArray();
}
static void RequireBaseline((Guid Id, string Name)[] baseline)
{
    var current = Inventory();
    if (baseline.Any(item => !current.Contains(item)))
        throw new InvalidOperationException("Interface préexistante modifiée");
}
