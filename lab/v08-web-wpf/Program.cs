using System.Diagnostics;
using System.IO;
using System.Drawing.Imaging;
using System.Management;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Windows.Automation;

// Native UI test. No fake service, injected response, UI mock or direct Connect IPC.
// Run in the existing interactive lab session via an Interactive scheduled task.
if (args.Length != 3 || args[0] is not ("inspect" or "connect" or "disconnect"))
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
var started = DateTimeOffset.UtcNow;
string? failure = null;
string[] texts = [];
try
{
    var candidates = Process.GetProcessesByName("Kermaria.L3Active.Client");
    using var process = candidates.Length == 1 ? candidates[0] : candidates.Length == 0
        ? Process.Start(new ProcessStartInfo(executable) { UseShellExecute = false }) ?? throw new IOException("WPF absent")
        : throw new InvalidOperationException("Plusieurs instances WPF");
    if (!string.Equals(process.MainModule?.FileName, executable, StringComparison.OrdinalIgnoreCase))
        throw new InvalidOperationException("Processus WPF d'une autre livraison.");
    AutomationElement? window = null;
    await Until(() =>
    {
        process.Refresh();
        if (process.HasExited) throw new IOException("WPF arrêté");
        window = AutomationElement.RootElement.FindFirst(TreeScope.Children,
            new PropertyCondition(AutomationElement.ProcessIdProperty, process.Id));
        return window is not null;
    }, 20);
    string[] ReadTexts() => window!.FindAll(TreeScope.Descendants,
        new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Text))
        .Cast<AutomationElement>().Select(item => item.Current.Name).Where(value => !string.IsNullOrWhiteSpace(value)).ToArray();
    if (args[0] != "inspect")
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
    operation = args[0], passed = failure is null, failure, texts,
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
