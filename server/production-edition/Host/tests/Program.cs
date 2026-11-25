using Kermaria.ServerProduction;
using System.Text.Json;
using System.Diagnostics;
using System.Security.Cryptography;
using System.IO.Pipes;
using System.Reflection;
using Kermaria.ServerTls;
using Kermaria.ProductionMigration;
using Kermaria.Configuration;

if (args.SequenceEqual(["--job-fixture"])) { await Task.Delay(TimeSpan.FromSeconds(30)); return; }

// Wire fixtures only: they do not start SCM or establish a real relay.
using (var wire = new MemoryStream())
{
    await IngressRuntimeProtocol.WriteRequestAsync(wire, CancellationToken.None);
    wire.Position = 0;
    await IngressRuntimeProtocol.ReadRequestAsync(wire, CancellationToken.None);
    if (wire.Position != wire.Length) throw new Exception("Unexpected handshake length");
    wire.SetLength(0);
    await wire.WriteAsync(new byte[8]);
    wire.Position = 0;
    try { await IngressRuntimeProtocol.ReadRequestAsync(wire, CancellationToken.None); throw new Exception("Unknown request accepted"); }
    catch (InvalidDataException) { }
    wire.SetLength(0); wire.Position = 0;
    await IngressRuntimeProtocol.WriteFrameAsync(wire, null, CancellationToken.None);
    wire.Position = 0;
    if (await IngressRuntimeProtocol.ReadFrameAsync(wire, CancellationToken.None) is not null) throw new Exception("Unavailable frame was not empty");
    wire.SetLength(0); wire.Position = 0;
    var digest = new string('a', 64);
    var sample = new IngressRuntimeStatus(IngressRuntimeProtocol.Schema, digest, DateTimeOffset.UtcNow, true, true,
        "primary", 2, [new("primary", true, 1, 5), new("secondary", false, 0, null)]);
    await IngressRuntimeProtocol.WriteFrameAsync(wire, sample, CancellationToken.None);
    wire.Position = 0;
    var frame = await IngressRuntimeProtocol.ReadFrameAsync(wire, CancellationToken.None) ?? throw new Exception("Missing frame");
    var result = IngressRuntimeProtocol.Parse(frame, digest, ["primary", "secondary"], DateTimeOffset.UtcNow);
    if (result.PreferenceRevision != 2 || result.Backends[0].ActiveRelays != 1) throw new Exception("Frame changed during exchange");
    try { _ = IngressRuntimeProtocol.Parse(frame, digest, ["secondary", "primary"], DateTimeOffset.UtcNow); throw new Exception("Backend order accepted"); }
    catch (InvalidDataException) { }
    Console.WriteLine("PASS ingress runtime handshake and frame wire fixtures; no SCM or live relay");
}

// On Windows a client close after the reply yields EOF and IsConnected=false.
// The observation service must still rearm its single instance for the next reader.
if (OperatingSystem.IsWindows())
{
    string pipeName = "KermariaIngressRuntimeRearmTest-" + Guid.NewGuid().ToString("N");
    using var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
        PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
    string pipeDigest = new('b', 64);
    Func<IngressRuntimeStatus?> capture = () => new IngressRuntimeStatus(IngressRuntimeProtocol.Schema, pipeDigest,
        DateTimeOffset.UtcNow, true, true, "fixture", 1, [new("fixture", true, 0, 0)]);
    var type = typeof(IngressConfiguration).Assembly.GetType("IngressRuntimePipe", throwOnError: true)!;
    var serve = type.GetMethod("ServeAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
    var replies = (Task)serve.Invoke(null, [pipe, capture, deadline.Token])!;
    try
    {
        for (int index = 0; index < 3; index++)
        {
            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(deadline.Token);
            await IngressRuntimeProtocol.WriteRequestAsync(client, deadline.Token);
            var frame = await IngressRuntimeProtocol.ReadFrameAsync(client, deadline.Token)
                ?? throw new Exception("Runtime response disappeared after an earlier reader closed.");
            var runtime = IngressRuntimeProtocol.Parse(frame, pipeDigest, ["fixture"], DateTimeOffset.UtcNow);
            if (runtime.PreferenceRevision != 1) throw new Exception("Unexpected runtime revision.");
        }
        Console.WriteLine("PASS Windows ingress runtime pipe responds to three successive readers after EOF.");
    }
    finally
    {
        deadline.Cancel();
        try { await replies; }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
    }
}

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
if (System.Text.Encoding.UTF8.GetString(ingressBytes).Contains("dynamicPreference")) throw new Exception("Default preference must be omitted");
var dynamicIngress = ingress with { DynamicPreference = true };
var dynamicBytes = JsonSerializer.SerializeToUtf8Bytes(dynamicIngress, options);
if (!IngressConfiguration.Parse(dynamicBytes).DynamicPreference || !System.Text.Encoding.UTF8.GetString(dynamicBytes).Contains("\"dynamicPreference\":true"))
    throw new Exception("Dynamic preference opt-in not retained");
try { _ = dynamicIngress.Create([]); throw new Exception("Dynamic preference without reader accepted"); }
catch (InvalidOperationException error) when (error.Message.Contains("explicit reader")) { }
void RejectIngress(IngressConfiguration value) { try { _ = IngressConfiguration.Parse(JsonSerializer.SerializeToUtf8Bytes(value, options)); } catch (Exception e) when (e is InvalidDataException or ArgumentException or JsonException) { return; } throw new Exception("Unexpected ingress acceptance"); }
var gated = ingress with { ListenAddress = "192.0.2.22",
    VipAuthority = new IngressVipAuthorityConfig(@"C:\test\configuration-ha-authority", "cluster", 1, "a", 24) };
var parsedGated = IngressConfiguration.Parse(JsonSerializer.SerializeToUtf8Bytes(gated, options));
if (parsedGated.VipAuthority != gated.VipAuthority) throw new Exception("VIP authority not retained");
try { _ = parsedGated.Create([]); throw new Exception("VIP relay allowed without configured admission guard"); }
catch (InvalidOperationException error) when (error.Message.Contains("admission gate")) { }
RejectIngress(gated with { ListenAddress = "0.0.0.0" });
RejectIngress(gated with { ListenAddress = "192.0.2.255" });
RejectIngress(gated with { VipAuthority = gated.VipAuthority with { Generation = 0 } });
RejectIngress(gated with { VipAuthority = gated.VipAuthority with { AuthorityDirectory = @"C:\unscoped" } });
RejectIngress(ingress with { ListenPort = 0 });
RejectIngress(ingress with { PreferredBackendId = "missing" });
RejectIngress(ingress with { Backends = [ingress.Backends[0] with { TokenPath = @"C:\test\NUL.txt" }, ingress.Backends[1]] });
RejectIngress(ingress with { Backends = [ingress.Backends[0] with { TokenPath = @"C:\test\token:stream" }, ingress.Backends[1]] });
var ingressJson = System.Text.Encoding.UTF8.GetString(ingressBytes);
_ = IngressConfiguration.Parse(System.Text.Encoding.UTF8.GetBytes(ingressJson.Replace(",\"remote\":null", "")));
foreach (var invalid in new[] { ingressJson.Replace("\"listenPort\":443", "\"listenPort\":443,\"ListenPort\":443"), ingressJson.Replace("\"statusPort\":9001", "\"statusPort\":9001,\"unknown\":1") })
{
    try { _ = IngressConfiguration.Parse(System.Text.Encoding.UTF8.GetBytes(invalid)); throw new Exception("Invalid JSON accepted"); }
    catch (Exception e) when (e is InvalidDataException or JsonException) { }
}
var remote = new IngressRemoteConfig("192.0.2.20", 9443, "node.example.test", new string('c', 64), new string('d', 64), "cluster", "node", 1);
var remoteBackend = ingress.Backends[1] with { StatusPort = null, TokenPath = null, Remote = remote };
var mixed = ingress with { Backends = [ingress.Backends[0], remoteBackend] };
var mixedBytes = JsonSerializer.SerializeToUtf8Bytes(mixed, options);
_ = IngressConfiguration.Parse(mixedBytes);
var mixedJson = System.Text.Encoding.UTF8.GetString(mixedBytes).Replace("\"statusPort\":null,", "").Replace("\"tokenPath\":null,", "");
_ = IngressConfiguration.Parse(System.Text.Encoding.UTF8.GetBytes(mixedJson));
RejectIngress(mixed with { Backends = [ingress.Backends[0], remoteBackend with { StatusPort = 9002 }] });
RejectIngress(mixed with { Backends = [ingress.Backends[0], remoteBackend with { Remote = remote with { ServerSha256 = "bad" } }] });
RejectIngress(mixed with { Backends = [ingress.Backends[0], remoteBackend with { Remote = remote with { Generation = 0 } }] });
RejectIngress(mixed with { Backends = [ingress.Backends[0], remoteBackend with { Remote = remote with { EndpointAddress = "0.0.0.0" } }] });
RejectIngress(mixed with { Backends = [ingress.Backends[0], remoteBackend with { Remote = remote with { EndpointAddress = "224.0.0.1" } }] });
RejectIngress(mixed with { Backends = [ingress.Backends[0], remoteBackend with
    { Remote = remote with { EndpointAddress = remoteBackend.Address, EndpointPort = remoteBackend.Port } }] });
var observation = new ObservationConfiguration("kermaria-ingress-observation-host-v1", "192.0.2.20", 9443,
    new string('e', 64), [new string('f', 64)], 10, 1000, "cluster", "node", 1, 5000, ingress.Backends[0]);
void CheckDigestBinding(byte[] bytes, Action<byte[], string> parse)
{
    var digest = Convert.ToHexString(SHA256.HashData(bytes));
    parse(bytes, digest);
    parse(bytes, digest.ToLowerInvariant());
    void Reject(byte[] input, string hash)
    {
        try { parse(input, hash); }
        catch (InvalidDataException) { return; }
        throw new Exception("Invalid configuration digest accepted");
    }
    Reject(bytes, new string('0', 64));
    foreach (var invalid in new[] { "", new string('a', 63), new string('a', 65), new string('g', 64), " " + digest }) Reject(bytes, invalid);
    for (var i = 0; i < bytes.Length; i++)
    {
        var changed = (byte[])bytes.Clone();
        changed[i] ^= 1;
        Reject(changed, digest);
    }
    Reject([.. bytes, (byte)' '], digest);
}
CheckDigestBinding(ingressBytes, (bytes, digest) => _ = IngressConfiguration.Parse(bytes, digest));
CheckDigestBinding(JsonSerializer.SerializeToUtf8Bytes(observation, options), (bytes, digest) => _ = ObservationConfiguration.Parse(bytes, digest));
void AcceptObservation(ObservationConfiguration value) => _ = ObservationConfiguration.Parse(JsonSerializer.SerializeToUtf8Bytes(value, options));
void RejectObservation(ObservationConfiguration value) { try { AcceptObservation(value); } catch (Exception e) when (e is InvalidDataException or ArgumentException or JsonException) { return; } throw new Exception("Unexpected observation acceptance"); }
AcceptObservation(observation);
RejectObservation(observation with { AllowedClientSha256 = [] });
RejectObservation(observation with { AllowedClientSha256 = [new string('f',64), new string('F',64)] });
RejectObservation(observation with { ListenAddress = "0.0.0.0" });
RejectObservation(observation with { Backend = remoteBackend });
RejectObservation(observation with { Generation = 0 });
RejectObservation(observation with { TimeoutMs = 0 });
RejectObservation(observation with { MaxConcurrentClients = 257 });
RejectObservation(observation with { ListenAddress = observation.Backend.Address, ListenPort = observation.Backend.Port });
RejectObservation(observation with { Backend = observation.Backend with { TokenPath = @"C:\test\NUL.txt" } });
RejectObservation(observation with { ServerCertificateSha256 = "bad" });
var observationJson = System.Text.Encoding.UTF8.GetString(JsonSerializer.SerializeToUtf8Bytes(observation, options));
foreach (var invalid in new[] { observationJson.Replace("\"listenPort\":9443", "\"listenPort\":9443,\"ListenPort\":9443"), observationJson.Replace("\"timeoutMs\":1000", "\"timeoutMs\":1000,\"unknown\":1") })
{
    try { _ = ObservationConfiguration.Parse(System.Text.Encoding.UTF8.GetBytes(invalid)); throw new Exception("Invalid observation JSON accepted"); }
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
