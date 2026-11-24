using Kermaria.ServerProduction;
using System.Text.Json;
using System.Diagnostics;
using Kermaria.ServerTls;
using Kermaria.ProductionMigration;

if (args.SequenceEqual(["--job-fixture"])) { await Task.Delay(TimeSpan.FromSeconds(30)); return; }

var now = DateTimeOffset.UtcNow;
var good = new ProductionConfig("kermaria-production-engine-host-v1", "PRODUCTION_TARGET_CANDIDATE", "1.0.0", "Windows Server 2025 x64", "KERMARIA-SRV-25.home.bzh", @"C:\release\engine\kvp-server-production.exe", new string('a',64), @"C:\data\engine.json", @"C:\data\receipt.json", new string('b',64), new string('c',64), now.AddHours(1), @"C:\release\guard\Kermaria.ProductionGuard.exe", new string('d',64), new string('e',64), @"C:\data\package.zip", @"C:\data\logs", 5, 3, @"C:\release\manifest.json", new string('f',64));
var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
void Accept(ProductionConfig c) => _ = ProductionConfig.Parse(JsonSerializer.SerializeToUtf8Bytes(c, options), now);
void Reject(ProductionConfig c) { try { Accept(c); } catch (InvalidDataException) { return; } throw new Exception("Unexpected acceptance"); }
Accept(good);
Reject(good with { Scope = "LAB_ONLY" });
Reject(good with { ExpiresUtc = now });
Reject(good with { ReceiptSha256 = "" });
Reject(good with { ReceiptPath = @"C:\release\receipt.json" });
Reject(good with { EnginePath = @"C:\release\engine\kvp-server-tls-windows.exe" });
Reject(good with { EngineConfig = @"\\remote\config.json" });
var ingress = new IngressConfiguration("kermaria-tcp-ingress-host-v1", "127.0.0.1", 443, "primary",
    [new("primary", "127.0.0.1", 8443, false, 9001, "test-org", 1, new string('a', 64), @"C:\test\token"),
     new("secondary", "127.0.0.1", 8444, true, 9002, "test-org", 1, new string('b', 64), @"C:\test\token2")],
    10, 4096, 10, 1000, 10000, 5000, 1000, 500, null);
var ingressBytes = JsonSerializer.SerializeToUtf8Bytes(ingress, options);
_ = IngressConfiguration.Parse(ingressBytes);
void RejectIngress(IngressConfiguration value) { try { _ = IngressConfiguration.Parse(JsonSerializer.SerializeToUtf8Bytes(value, options)); } catch (Exception e) when (e is InvalidDataException or ArgumentException or JsonException) { return; } throw new Exception("Unexpected ingress acceptance"); }
RejectIngress(ingress with { ListenPort = 0 });
RejectIngress(ingress with { PreferredBackendId = "missing" });
RejectIngress(ingress with { Backends = [ingress.Backends[0] with { TokenPath = @"C:\test\NUL.txt" }, ingress.Backends[1]] });
RejectIngress(ingress with { Backends = [ingress.Backends[0] with { TokenPath = @"C:\test\token:stream" }, ingress.Backends[1]] });
var ingressJson = System.Text.Encoding.UTF8.GetString(ingressBytes);
foreach (var invalid in new[] { ingressJson.Replace("\"listenPort\":443", "\"listenPort\":443,\"ListenPort\":443"), ingressJson.Replace("\"statusPort\":9001", "\"statusPort\":9001,\"unknown\":1") })
{
    try { _ = IngressConfiguration.Parse(System.Text.Encoding.UTF8.GetBytes(invalid)); throw new Exception("Invalid JSON accepted"); }
    catch (Exception e) when (e is InvalidDataException or JsonException) { }
}
try { using var ignored = VerifiedBinary.OpenHash(typeof(ProductionConfig).Assembly.Location, new string('0', 64)); throw new Exception("Wrong hash accepted"); }
catch (InvalidDataException) { }
try { ProductionGuard.Verify(@"C:\missing-kvp-guard-test\receipt.json", new string('0',64), "invalid-target", "server", "1.0.0", new string('0',64)); throw new Exception("Missing receipt accepted"); }
catch (InvalidDataException) { }
var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) start.ArgumentList.Add(System.Reflection.Assembly.GetExecutingAssembly().Location);
start.ArgumentList.Add("--job-fixture");
using (var job = Job.Create())
using (var child = Process.Start(start) ?? throw new Exception("Fixture process failed")) {
    Job.Assign(job, child); job.Dispose();
    await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
    if (!child.HasExited) throw new Exception("Job did not stop fixture");
}
Console.WriteLine("PASS production configuration syntax/refusal tests; no receipt or runtime qualified");
Console.WriteLine("PASS bad binary hash and missing receipt refused; Windows Job killed a local child fixture");
