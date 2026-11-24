using System.Xml.Linq;

int checks = 0;
void Assert(bool condition, string message) { checks++; if (!condition) throw new Exception(message); }
void Reject(Action action) { try { action(); } catch (Exception e) when (e is InvalidDataException or InvalidOperationException) { checks++; return; } throw new Exception("Expected refusal"); }
string root = @"C:\Program Files\Kermaria VPN\Server";
string host = Path.Combine(root, "host", "Kermaria.ServerProduction.Host.exe");
Assert(ExplicitServiceGuard.SamePath(ExplicitServiceGuard.ParseExecutable('"' + host + '"' + " --ingress --config x"), host), "quoted host");
Assert(ExplicitServiceGuard.SamePath(ExplicitServiceGuard.ParseExecutable(@"C:\host\app.exe --service"), @"c:\HOST\app.exe"), "unquoted host");
Assert(!ExplicitServiceGuard.SamePath(host, @"C:\Other\Kermaria.ServerProduction.Host.exe"), "different installation");
foreach (string command in new[] { "", " ", host + " --service", '"' + host, '"' + host + "\"suffix", @"%ProgramFiles%\host.exe", @"\\server\share\host.exe", @"C:\PROGRA~1\host.exe", "host.exe" })
    Reject(() => ExplicitServiceGuard.ParseExecutable(command));
ExplicitServiceGuard.Enforce("service", false, 1); checks++;
foreach (uint state in new uint[] { 0, 2, 3, 4, 5, 6, 7 }) Reject(() => ExplicitServiceGuard.Enforce("service", false, state));
foreach (uint state in new uint[] { 1, 4 }) Reject(() => ExplicitServiceGuard.Enforce("service", true, state));
XNamespace w = "http://wixtoolset.org/schemas/v4/wxs";
var xml = XDocument.Load(args[0]);
var sequence = xml.Descendants(w + "InstallExecuteSequence").Single();
var uninstall = sequence.Elements(w + "Custom").Single(e => (string?)e.Attribute("Action") == "CheckExplicitServicesForUninstall");
Assert((string?)uninstall.Attribute("Before") == "InstallValidate" && (string?)uninstall.Attribute("Condition") == "REMOVE~=\"ALL\" AND NOT UPGRADINGPRODUCTCODE", "uninstall sequence");
var preflight = sequence.Elements(w + "Custom").Single(e => (string?)e.Attribute("Action") == "CheckServerFilesReady");
Assert((string?)preflight.Attribute("Before") == "InstallValidate" && (string?)preflight.Attribute("Condition") == "NOT (REMOVE~=\"ALL\")", "preflight sequence");
Assert(!xml.Descendants(w + "ServiceInstall").Any(e => ((string?)e.Attribute("Name")) is "KermariaVpnTcpIngress" or "KermariaVpnIngressObservation"), "no explicit service installation");
Assert(!xml.Descendants(w + "ServiceControl").Any(e => ((string?)e.Attribute("Name")) is "KermariaVpnTcpIngress" or "KermariaVpnIngressObservation"), "no explicit service control");
Console.WriteLine($"{checks} guard and WiX assertions passed");
