using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Numerics;
using Kermaria.ServerTls;

// A process-control fixture only: no TLS listener, engine readiness or VPN state.
if (args.SequenceEqual(["--fixture-exit-on-stop"]))
{
    int value = Console.OpenStandardInput().ReadByte();
    Environment.ExitCode = value == 1 ? 0 : 3;
    return;
}
if (args.SequenceEqual(["--fixture-hang"])) { await Task.Delay(TimeSpan.FromSeconds(30)); return; }
if (args.Length == 4 && args[0] == "--verify-signed-engine")
{
    var config = new HostConfig("kermaria-server-tls-host-v1", "LAB_ONLY", args[1], args[2], args[3],
        @"C:\external-data\engine.json", @"C:\external-data\logs", 5, 3);
    using (config.LockAndVerifyBinary()) { }
    bool badHash = false, badSigner = false;
    try { using var value = (config with { EngineSha256 = new string('0', 64) }).LockAndVerifyBinary(); } catch (InvalidDataException) { badHash = true; }
    try { using var value = (config with { SignerSha256 = new string('0', 64) }).LockAndVerifyBinary(); } catch (InvalidDataException) { badSigner = true; }
    if (!badHash || !badSigner) throw new Exception("Invalid signature/hash pin accepted");
    Console.WriteLine("PASS actual signed engine digest, WinVerifyTrust and signer pin; wrong pins rejected without executing engine");
    return;
}
void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
void Refuse(Action action) { try { action(); } catch (Exception e) when (e is InvalidDataException or JsonException) { return; } throw new Exception("expected refusal"); }
var configuration = new HostConfig("kermaria-server-tls-host-v1", "LAB_ONLY", @"C:\Program Files\Kermaria VPN Server LAB\engine\kvp-server-tls-windows.exe",
    new string('a', 64), new string('b', 64), @"C:\ProgramData\KermariaVPN\ServerLab\engine.json", @"C:\ProgramData\KermariaVPN\ServerLab\logs", 5, 3);
HostConfig Parse(HostConfig value) => HostConfig.Parse(JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
_ = Parse(configuration);
Refuse(() => Parse(configuration with { Scope = "PRODUCTION" }));
Refuse(() => Parse(configuration with { EnginePath = @"C:\test\kvp-server-active.exe" }));
Refuse(() => Parse(configuration with { EngineConfig = @"\\host\share\engine.json" }));
Refuse(() => Parse(configuration with { EngineSha256 = "short" }));
Refuse(() => Parse(configuration with { EngineConfig = @"C:\Program Files\Kermaria VPN Server LAB\engine\state.json" }));
Refuse(() => Parse(configuration with { LogDirectory = @"C:\Program Files\Kermaria VPN Server LAB" }));
Refuse(() => Parse(configuration with { ShutdownSeconds = 1000 }));
Refuse(() => HostConfig.Parse(Encoding.UTF8.GetBytes("{\"schema\":\"x\",\"schema\":\"y\"}")));
Refuse(() => HostConfig.Parse(Encoding.UTF8.GetBytes("[]")));
var info = configuration.ProcessInfo();
Check(info.ArgumentList.SequenceEqual(["--run-service", configuration.EngineConfig]) && !info.UseShellExecute && info.RedirectStandardInput, "strict process contract");
Check(ChildProtocol.Ready("{\"event\":\"ready\",\"mode\":\"TLS_CNG_LAB_ONLY\"}"u8), "ready event");
foreach (var line in new[] { "[]", "42", "not-json", "{\"event\":\"ready\",\"mode\":\"ACTIVE_CANDIDATE\"}", "{\"event\":\"ready\",\"mode\":\"TLS_CNG_LAB_ONLY\",\"event\":\"ready\"}" })
    Check(!ChildProtocol.Ready(Encoding.UTF8.GetBytes(line)), "invalid readiness accepted");
Console.WriteLine("PASS configuration, explicit TLS service arguments and readiness discrimination (fixtures)");

using (var rsa = RSA.Create(2048))
{
    var request = new CertificateRequest("CN=IN_MEMORY_CRL_FIXTURE_NO_AUTHORIZATION", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.KeyCertSign, true));
    using var issuer = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
    var now = DateTimeOffset.UtcNow;
    var crl = new CertificateRevocationListBuilder().Build(issuer, BigInteger.One, now.AddMinutes(2), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
    Check(TrustWatch.NextUpdate(crl, now) > now, "valid CRL metadata");
    Refuse(() => TrustWatch.NextUpdate(crl, now.AddMinutes(3)));
}
Console.WriteLine("PASS CRL validity supervision metadata; signature remains enforced by Rust/CryptoAPI");

ProcessStartInfo Fixture(string mode) {
    var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true };
    if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) start.ArgumentList.Add(typeof(HostConfig).Assembly.Location.Replace("Kermaria.ServerTls.Host.dll", "Kermaria.ServerTls.Tests.dll"));
    start.ArgumentList.Add(mode); return start;
}
using (var job = Job.Create())
using (var process = Process.Start(Fixture("--fixture-exit-on-stop"))!)
{
    Job.Assign(job, process);
    async Task<int> Exit() { await process.WaitForExitAsync(); return process.ExitCode; }
    bool killed = false;
    await ChildProtocol.StopAsync(process.StandardInput.BaseStream, Exit(), Task.CompletedTask,
        () => { killed = true; job.Dispose(); }, TimeSpan.FromSeconds(3), default);
    Check(!killed && process.ExitCode == 0, "clean stop");
}
Console.WriteLine("PASS actual Windows child process, explicit stop byte and clean exit; no engine fixture");
using (var job = Job.Create())
using (var process = Process.Start(Fixture("--fixture-hang"))!)
{
    Job.Assign(job, process);
    async Task<int> Exit() { await process.WaitForExitAsync(); return process.ExitCode; }
    bool killed = false;
    try { await ChildProtocol.StopAsync(process.StandardInput.BaseStream, Exit(), Task.CompletedTask,
        () => { killed = true; job.Dispose(); }, TimeSpan.FromMilliseconds(150), default); throw new Exception("timeout accepted"); }
    catch (OperationCanceledException) { }
    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3));
    Check(killed && process.HasExited, "job did not kill unresponsive process");
}
Console.WriteLine("PASS unresponsive Windows child terminated by kill-on-close job after bounded stop");
