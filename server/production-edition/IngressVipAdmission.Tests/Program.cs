using System.Diagnostics;
using Kermaria.Configuration;
using Kermaria.ServerProduction;

if (!OperatingSystem.IsWindows()) throw new Exception("Windows required");
var scope = new IngressVipAdmissionScope(args[0], "cluster", 7, "node", new string('a', 64));
if (args.Length > 1)
{
    using var admission = IngressVipAdmission.Publish(scope, false);
    Console.WriteLine("READY");
    Console.Out.Flush();
    Console.ReadLine();
    return;
}
void Check(bool value, string message) { if (!value) throw new Exception(message); }
Check(IngressVipAdmission.VipIdentity("192.0.2.10", 24) == "a75858d15148cd9b3a27ef025fd3c428934a8dd78530e0c6938b3bb60d74b2ac", "VIP identity differs");
StorageSecurity.EnsurePrivateDirectory(scope.Directory);
Check(IngressVipAdmission.ReadActivation(scope, false) is null, "absent accepted");
Process Start()
{
    var start = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardInput = true, UseShellExecute = false };
    start.ArgumentList.Add(typeof(IngressVipAdmissionScope).Assembly.Location);
    start.ArgumentList.Add(scope.Directory);
    start.ArgumentList.Add("child");
    var process = Process.Start(start) ?? throw new Exception("child start failed");
    Check(process.StandardOutput.ReadLine() == "READY", "child publish failed");
    return process;
}
using (var child = Start())
{
    var first = IngressVipAdmission.ReadActivation(scope, false);
    Check(first.HasValue && first != Guid.Empty, "active not detected");
    Parallel.For(0, 48, _ => Check(IngressVipAdmission.ReadActivation(scope, false) == first,
        "concurrent readers must not close the active gate"));
    try { File.Delete(Path.Combine(scope.Directory, "ha-v1-ingress-vip.admission")); throw new Exception("replacement allowed"); } catch (IOException) { }
    Check(IngressVipAdmission.ReadActivation(scope with { Generation = 8 }, false) is null, "generation accepted");
    Check(IngressVipAdmission.ReadActivation(scope with { LocalNode = "other" }, false) is null, "node accepted");
    Check(IngressVipAdmission.ReadActivation(scope with { ClusterId = "other" }, false) is null, "cluster accepted");
    Check(IngressVipAdmission.ReadActivation(scope with { VipSha256 = new string('b', 64) }, false) is null, "VIP accepted");
    try { using var conflict = IngressVipAdmission.Publish(scope, false); throw new Exception("duplicate accepted"); }
    catch (InvalidOperationException) { }
    child.Kill(); child.WaitForExit();
    Check(IngressVipAdmission.ReadActivation(scope, false) is null, "stale accepted after death");
    using var replacement = Start();
    var second = IngressVipAdmission.ReadActivation(scope, false);
    Check(second.HasValue && second != first, "nonce not rotated");
    replacement.StandardInput.WriteLine(); replacement.WaitForExit();
    Check(IngressVipAdmission.ReadActivation(scope, false) is null, "stale accepted after dispose");
}
string path = Path.Combine(scope.Directory, "ha-v1-ingress-vip.admission");
using (var corrupt = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) corrupt.WriteByte(1);
Check(IngressVipAdmission.ReadActivation(scope, false) is null, "corrupt accepted");
Console.WriteLine("Ingress VIP admission interprocess checks passed");
