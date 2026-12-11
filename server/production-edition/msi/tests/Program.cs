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
var preflight = sequence.Elements(w + "Custom").Single(e => (string?)e.Attribute("Action") == "CheckServerFilesReady");
Assert((string?)preflight.Attribute("Before") == "InstallValidate" && (string?)preflight.Attribute("Condition") == "NOT (REMOVE~=\"ALL\")", "preflight sequence");
XElement Action(string name) => xml.Descendants(w + "CustomAction").Single(e => (string?)e.Attribute("Id") == name);
XElement Schedule(string name) => sequence.Elements(w + "Custom").Single(e => (string?)e.Attribute("Action") == name);
const string fullRemoval = "REMOVE~=\"ALL\" AND NOT UPGRADINGPRODUCTCODE";
foreach (var (name, phase) in new[] { ("RestoreFullServerUninstall", "rollback"), ("PrepareFullServerUninstall", "deferred"), ("CommitFullServerUninstall", "commit") })
{
    Assert((string?)Action(name).Attribute("Execute") == phase && (string?)Action(name).Attribute("Impersonate") == "no", name + " phase");
    Assert((string?)Schedule(name).Attribute("Condition") == fullRemoval, name + " leaves upgrade data intact");
}
Assert((int)Schedule("RestoreFullServerUninstall").Attribute("Sequence")! < (int)Schedule("PrepareFullServerUninstall").Attribute("Sequence")!, "rollback scheduled before service stop");
Assert((string?)Schedule("CommitFullServerUninstall").Attribute("After") == "RemoveFiles" &&
    (string?)Action("CommitFullServerUninstall").Attribute("Return") == "check", "owned cleanup after removal with checked result");
Assert((string?)Schedule("RejectFullServerUninstallWithoutRollback").Attribute("Before") == "InstallInitialize" &&
    (string?)Schedule("RejectFullServerUninstallWithoutRollback").Attribute("Condition") == "RollbackDisabled AND " + fullRemoval,
    "commit custom action cannot silently be skipped");
string native = Path.Combine(root, "native-gateway", "Kermaria.NativeGateway.Host.exe");
Assert(OwnedServerUninstallServices.IsOwnedCommand(root, "KermariaVpnNativeGateway", $"\"{native}\" --config C:\\Fixture\\host.json"), "registered native service owns its exact executable");
Assert(!OwnedServerUninstallServices.IsOwnedCommand(root, "charon-svc", @"C:\ThirdParty\strongSwan\charon-svc.exe"), "third-party generic daemon preserved");
const string maintenance = "NOT (REMOVE~=\"ALL\") AND (Installed OR WIX_UPGRADE_DETECTED)";
foreach (var (name, phase) in new[] { ("RestoreKermariaServerServices", "rollback"), ("StopKermariaServerServices", "deferred"),
    ("RestoreServerEnginePackageBinding", "rollback"), ("BindInstalledServerEnginePackage", "deferred"), ("ClearServerServiceJournal", "commit") })
{
    Assert((string?)Action(name).Attribute("Execute") == phase && (string?)Action(name).Attribute("Impersonate") == "no", name + " phase");
    Assert((string?)Schedule(name).Attribute("Condition") == maintenance, name + " applies only to existing installations");
}
var flush = sequence.Element(w + "InstallExecute")!;
Assert((string?)flush.Attribute("Condition") == maintenance, "early script runs only for maintenance");
Assert((int)Schedule("RestoreKermariaServerServices").Attribute("Sequence")! < (int)Schedule("StopKermariaServerServices").Attribute("Sequence")! &&
    (int)Schedule("StopKermariaServerServices").Attribute("Sequence")! < (int)flush.Attribute("Sequence")!, "rollback and stop precede script execution");
Assert((string?)xml.Descendants(w + "MajorUpgrade").Single().Attribute("Schedule") == "afterInstallExecute", "old package removed after stop script");
Assert((string?)Schedule("VerifyInstalledServerFiles").Attribute("After") == "InstallFiles", "file integrity checked after installation");
Assert((string?)Schedule("RestoreServerEnginePackageBinding").Attribute("After") == "InstallServices" &&
    (string?)Schedule("BindInstalledServerEnginePackage").Attribute("After") == "RestoreServerEnginePackageBinding" &&
    (string?)Schedule("ClearServerServiceJournal").Attribute("After") == "BindInstalledServerEnginePackage",
    "register management, schedule binding rollback, update binding, then clear at commit");
foreach (string name in new[] { "BindInstalledServerEnginePackage", "RestoreServerEnginePackageBinding" })
    Assert(((string?)Action(name).Attribute("ExeCommand"))?.EndsWith(" [ProductCode] $(var.ManagementSha256)") == true,
        name + " uses the verified management executable from this transaction");
Assert(!xml.Descendants(w + "ServiceInstall").Any(e => ((string?)e.Attribute("Name")) is "KermariaVpnTcpIngress" or "KermariaVpnIngressObservation"), "no explicit service installation");
Assert(!xml.Descendants(w + "ServiceControl").Any(e => ((string?)e.Attribute("Name")) is "KermariaVpnTcpIngress" or "KermariaVpnIngressObservation"), "no explicit service control");
const string management = "KermariaVpnServerManagement";
var managementService = xml.Descendants(w + "ServiceInstall").Single();
Assert((string?)managementService.Attribute("Name") == management && (string?)managementService.Attribute("Start") == "auto" &&
    (string?)managementService.Attribute("Account") == "LocalSystem", "only management is installed automatically at Windows boot");
var serviceControl = xml.Descendants(w + "ServiceControl").Single();
Assert((string?)serviceControl.Attribute("Name") == management && (string?)serviceControl.Attribute("Start") == "install" &&
    (string?)serviceControl.Attribute("Stop") == "both" && (string?)serviceControl.Attribute("Remove") == "uninstall" &&
    (string?)serviceControl.Attribute("Wait") == "yes", "start management during installation or repair and wait for SCM");
XNamespace util = "http://wixtoolset.org/schemas/v4/wxs/util";
var recovery = managementService.Element(util + "ServiceConfig");
Assert((string?)recovery?.Attribute("FirstFailureActionType") == "restart" &&
    (string?)recovery?.Attribute("SecondFailureActionType") == "restart" &&
    (string?)recovery?.Attribute("ThirdFailureActionType") == "none" &&
    (string?)recovery?.Attribute("RestartServiceDelayInSeconds") == "60" &&
    (string?)recovery?.Attribute("ResetPeriodInDays") == "1", "bounded SCM recovery for management");
Console.WriteLine($"{checks} guard and WiX assertions passed");
