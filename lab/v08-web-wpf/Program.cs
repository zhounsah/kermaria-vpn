using System.Diagnostics;
using System.IO;
using System.Drawing.Imaging;
using System.Management;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Windows.Automation;

// Native UI test. No fake service, injected response, UI mock or direct Connect IPC.
// Run in the existing interactive lab session via an Interactive scheduled task.
if (args.Length is < 3 or > 4 || args[0] is not ("inspect" or "connect" or "disconnect" or "enroll" or "enroll-service"))
    throw new ArgumentException("inspect|connect|disconnect <client.exe> <evidence-directory>");
using (var query = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct"))
using (var rows = query.Get())
{
    if (Environment.MachineName != "KVP-SPEED8-CLI" || rows.Cast<ManagementObject>().Single()["UUID"] is not string uuid ||
        Guid.Parse(uuid) != Guid.Parse("ad8b4d49-9fc3-420a-885f-636d2980675c"))
        throw new UnauthorizedAccessException("Speed8 client exclusivement.");
}
var executable = Path.GetFullPath(args[1]);
var evidence = Path.GetFullPath(args[2]);
const string labRoot = @"C:\LAB_ONLY\speed8-tunnel-20261112\";
if (!(executable.StartsWith(labRoot, StringComparison.OrdinalIgnoreCase) ||
      string.Equals(executable, @"C:\Program Files\Kermaria VPN\Kermaria.L3Active.Client.exe", StringComparison.OrdinalIgnoreCase)) ||
    !evidence.StartsWith(labRoot, StringComparison.OrdinalIgnoreCase) ||
    Path.GetFileName(executable) != "Kermaria.L3Active.Client.exe")
    throw new UnauthorizedAccessException("Chemins de laboratoire explicites requis.");
Directory.CreateDirectory(evidence);
if (args[0] == "enroll-service")
{
    if (args.Length != 4 || !Path.GetFullPath(args[3]).StartsWith(labRoot, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Fichier de laboratoire requis.");
    var bundle = JsonSerializer.Deserialize<Kermaria.ManagedAdapters.ManagedEnrollmentBundle>(File.ReadAllBytes(args[3]), new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? throw new InvalidDataException();
    bundle.Validate(DateTimeOffset.UtcNow);
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
    string json = await Kermaria.ServiceProtocol.LocalServicePipe.Exchange(Kermaria.ServiceProtocol.ServiceNames.Supervisor,
        Kermaria.ServiceProtocol.ServiceNames.ControlPipe,
        challenge => Kermaria.L3Active.Client.ActiveProtocol.Request("EnrollManagedMachine", challenge, null, enrollment: bundle), timeout.Token);
    var response = Kermaria.L3Active.Client.ActiveProtocol.Parse(json, "EnrollManagedMachine");
    File.WriteAllText(Path.Combine(evidence, "enroll-service.json"), JsonSerializer.Serialize(new {
        source = "native_supervisor_mtls_bootstrap", mode = "LAB_ONLY", utc = DateTimeOffset.UtcNow,
        response.Result, response.State, passed = response.Result == "accepted", wpfButtonTested = false
    }, new JsonSerializerOptions { WriteIndented = true }));
    Environment.ExitCode = response.Result == "accepted" ? 0 : 1;
    return;
}
var started = DateTimeOffset.UtcNow;
string? failure = null;
string stage = "starting";
string[] texts = [];
try
{
    var candidates = Process.GetProcessesByName("Kermaria.L3Active.Client");
    using var process = candidates.Length == 1 ? candidates[0] : candidates.Length == 0
        ? Process.Start(new ProcessStartInfo(executable) { UseShellExecute = false }) ?? throw new IOException("WPF absent")
        : throw new InvalidOperationException("Plusieurs instances WPF");
    if (!string.Equals(process.MainModule?.FileName, executable, StringComparison.OrdinalIgnoreCase))
        throw new InvalidOperationException("Processus WPF d'une autre livraison.");
    if (candidates.Length == 1) { using var activate = Process.Start(new ProcessStartInfo(executable) { UseShellExecute = false }); }
    stage = "waiting_for_window";
    AutomationElement? window = null;
    await Until(() =>
    {
        process.Refresh();
        if (process.HasExited) throw new IOException("WPF arrêté");
        window = AutomationElement.RootElement.FindFirst(TreeScope.Children,
            new AndCondition(new PropertyCondition(AutomationElement.ProcessIdProperty, process.Id),
                new PropertyCondition(AutomationElement.NameProperty, "Kermaria VPN")));
        return window is not null;
    }, 20);
    string[] ReadTexts() => window!.FindAll(TreeScope.Descendants,
        new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
        .Cast<AutomationElement>().Select(item => item.Current.Name).Where(value => !string.IsNullOrWhiteSpace(value)).ToArray();
    if (args[0] == "enroll")
    {
        if (args.Length != 4 || !Path.GetFullPath(args[3]).StartsWith(labRoot, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Fichier de rattachement de laboratoire requis.");
        AutomationElement Button(string name) => window!.FindFirst(TreeScope.Descendants, new AndCondition(
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
            new PropertyCondition(AutomationElement.NameProperty, name))) ?? throw new InvalidOperationException("Bouton absent : " + name);
        stage = "opening_identity";
        ((InvokePattern)Button("Enrôlement / Identité").GetCurrentPattern(InvokePattern.Pattern)).Invoke();
        AutomationElement? attach = null;
        await Until(() => { attach = Button("Rattacher ce poste à la console"); return attach.Current.IsEnabled; }, 20);
        ((InvokePattern)attach!.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
        stage = "waiting_for_file_picker";
        AutomationElement? picker = null;
        await Until(() => {
            picker = AutomationElement.RootElement.FindFirst(TreeScope.Descendants, new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window),
                new PropertyCondition(AutomationElement.NameProperty, "Fichier d’enrôlement Kermaria VPN")));
            return picker is not null;
        }, 15);
        stage = "selecting_enrollment_file";
        var fileBox = picker!.FindFirst(TreeScope.Descendants, new PropertyCondition(AutomationElement.AutomationIdProperty, "1148"));
        var edit = fileBox?.Current.ControlType == ControlType.Edit ? fileBox : fileBox?.FindFirst(TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit));
        edit ??= picker.FindFirst(TreeScope.Descendants, new AndCondition(
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit),
            new PropertyCondition(AutomationElement.NameProperty, "Nom du fichier :")));
        if (edit is null) throw new InvalidOperationException("Champ de fichier du dialogue absent.");
        ((ValuePattern)edit.GetCurrentPattern(ValuePattern.Pattern)).SetValue(Path.GetFullPath(args[3]));
        var open = picker.FindFirst(TreeScope.Descendants, new AndCondition(
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
            new PropertyCondition(AutomationElement.AutomationIdProperty, "1"))) ?? throw new InvalidOperationException("Bouton Ouvrir absent.");
        ((InvokePattern)open.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
        stage = "waiting_for_authenticated_enrollment";
        await Until(() => { texts = ReadTexts(); return texts.Any(text => text.StartsWith("Enrôlement authentifié enregistré.", StringComparison.Ordinal)); }, 50);
    }
    else if (args[0] != "inspect")
    {
        AutomationElement? button = null;
        string label = args[0] == "connect" ? "Connecter" : "Déconnecter";
        await Until(() =>
        {
            button = window!.FindFirst(TreeScope.Descendants, new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                new PropertyCondition(AutomationElement.NameProperty, label)));
            texts = ReadTexts();
            return button is not null && button.Current.IsEnabled;
        }, 45);
        ((InvokePattern)button!.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
        await Until(() =>
        {
            texts = ReadTexts();
            return texts.Contains(args[0] == "connect" ? "Connecté" : "Déconnecté", StringComparer.Ordinal) &&
                (args[0] != "connect" || texts.Contains("QUIC/UDP") && Array.IndexOf(texts, "Adresses VPN actives du poste") is int index && index >= 0 && index + 1 < texts.Length && texts[index + 1].Contains("10.254.88.2"));
        }, 80);
    }
    else
        await Until(() => { texts = ReadTexts(); return texts.Contains("Profil de connexion") && (texts.Contains("Connecté") || texts.Contains("Déconnecté")); }, 20);
    var rectangle = window!.Current.BoundingRectangle;
    using var bitmap = new System.Drawing.Bitmap((int)rectangle.Width, (int)rectangle.Height);
    using (var graphics = System.Drawing.Graphics.FromImage(bitmap))
        graphics.CopyFromScreen((int)rectangle.X, (int)rectangle.Y, 0, 0, bitmap.Size);
    bitmap.Save(Path.Combine(evidence, args[0] + ".png"), ImageFormat.Png);
}
catch (Exception error) { failure = error.GetType().Name + ": " + error.Message; }
var result = new
{
    mode = "LAB_ONLY", source = "native_wpf_uia", startedAt = started, completedAt = DateTimeOffset.UtcNow,
    operation = args[0], passed = failure is null, failure, stage, texts,
    interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(item => item.Name.Contains("Kermaria Speed8", StringComparison.Ordinal))
        .Select(item => new { item.Id, item.Name, status = item.OperationalStatus.ToString(),
            addresses = item.GetIPProperties().UnicastAddresses.Select(address => address.Address.ToString()).ToArray() }).ToArray()
};
File.WriteAllText(Path.Combine(evidence, args[0] + ".json"), JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
Environment.ExitCode = failure is null ? 0 : 1;

static async Task Until(Func<bool> condition, int seconds)
{
    var timer = Stopwatch.StartNew();
    while (timer.Elapsed < TimeSpan.FromSeconds(seconds))
    {
        if (condition()) return;
        await Task.Delay(500);
    }
    throw new TimeoutException("Résultat WPF attendu non observé.");
}
