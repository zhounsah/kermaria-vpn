using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

internal static class CommercialHaZabbixTests
{
    private const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
    internal static async Task RunAsync()
    {
        int checks = 0;
        void Check(bool value) { if (!value) throw new Exception($"Zabbix check {checks + 1} failed"); checks++; }
        var assembly = typeof(CommercialControl).Assembly;
        var settingsType = assembly.GetType("CommercialHaZabbixObservation", true)!;
        var clientType = assembly.GetType("CommercialHaZabbixClient", true)!;
        object Settings(string url = "https://fixture.invalid/api_jsonrpc.php", string? pin = null, string trigger = "112", int poll = 5000, int timeout = 1500, int age = 20000) =>
            Activator.CreateInstance(settingsType, url, pin ?? new string('a', 64), trigger, poll, timeout, age)!;
        void Validate(object settings) => settingsType.GetMethod("Validate", Hidden)!.Invoke(settings, null);
        foreach (var invalid in new[] { Settings(url: "http://fixture.invalid"), Settings(url: "https://u@fixture.invalid"),
            Settings(url: "https://fixture.invalid/?"), Settings(url: "https://fixture.invalid/#"), Settings(pin: "xyz"),
            Settings(trigger: "0"), Settings(trigger: "01"), Settings(trigger: "1/2"), Settings(trigger: "99999999999999999999"),
            Settings(poll: 0), Settings(timeout: 0), Settings(poll: 1000, timeout: 1200), Settings(age: 5010) })
        {
            try { Validate(invalid); Check(false); }
            catch (TargetInvocationException e) when (e.InnerException is InvalidDataException) { Check(true); }
        }
        Validate(Settings()); Check(true);
        string root = Path.Combine(Path.GetFullPath("../../..", AppContext.BaseDirectory), "zabbix-fixture-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(root);
        string tokenPath = Path.Combine(root, "configuration-ha-zabbix.token");
        try
        {
            File.WriteAllText(tokenPath, new string('x', 32));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tokenPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var handler = new FixtureHandler();
            using var client = (IDisposable)Activator.CreateInstance(clientType, Hidden, null, [Settings(), handler], null)!;
            var read = clientType.GetMethod("ReadProblemAsync", Hidden)!;
            async Task<bool> Read(CancellationToken stop = default) => await (Task<bool>)read.Invoke(client, [root, stop])!;
            Check(await Read()); Check(!await Read());
            Check(handler.Ids.Count == 2 && handler.Ids.Distinct().Count() == 2 && handler.RequestsValid);
            foreach (string mode in new[] { "wrong-id", "duplicate", "duplicate-trigger", "error", "missing", "extra", "wrong-trigger", "disabled", "unknown", "bad-value", "malformed", "oversize", "redirect" })
            {
                handler.Mode = mode;
                try { await Read(); Check(false); }
                catch (Exception e) when (e is InvalidDataException or JsonException or HttpRequestException or KeyNotFoundException or InvalidOperationException) { Check(true); }
            }
            handler.Mode = "delay";
            using (var stop = new CancellationTokenSource(50))
            {
                try { await Read(stop.Token); Check(false); }
                catch (OperationCanceledException) { Check(true); }
            }
            using (var shortClient = (IDisposable)Activator.CreateInstance(clientType, Hidden, null, [Settings(timeout: 100), new FixtureHandler { Mode = "delay" }], null)!)
            {
                try { await (Task<bool>)read.Invoke(shortClient, [root, CancellationToken.None])!; Check(false); }
                catch (OperationCanceledException) { Check(true); }
            }
            File.WriteAllText(tokenPath, "invalid");
            try { await Read(); Check(false); } catch (InvalidDataException) { Check(true); }
            File.Delete(tokenPath);
            try { await Read(); Check(false); } catch (Exception e) when (e is IOException or InvalidDataException) { Check(true); }

            // A pinned self-signed server must still fail platform trust validation.
            File.WriteAllText(tokenPath, new string('x', 32));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tokenPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            using RSA key = RSA.Create(2048);
            var certRequest = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); certRequest.CertificateExtensions.Add(san.Build());
            using var cert = certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
            using var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            using var serverStop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var server = Task.Run(async () =>
            {
                using var socket = await listener.AcceptTcpClientAsync(serverStop.Token);
                using var tls = new SslStream(socket.GetStream());
                try { await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, serverStop.Token); }
                catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException) { }
            });
            string pin = Convert.ToHexString(SHA256.HashData(cert.RawData));
            using var real = (IDisposable)Activator.CreateInstance(clientType, Hidden, null, [Settings($"https://localhost:{port}/", pin, timeout: 4000)], null)!;
            try { await (Task<bool>)read.Invoke(real, [root, CancellationToken.None])!; Check(false); }
            catch (HttpRequestException) { Check(true); }
            await server;
            Console.WriteLine($"PASS {checks} Zabbix transport checks (mock responses and local untrusted TLS endpoint)");
        }
        finally { File.Delete(tokenPath); Directory.Delete(root); }
    }

    private sealed class FixtureHandler : HttpMessageHandler
    {
        internal string Mode = "ok";
        internal readonly List<string> Ids = [];
        internal bool RequestsValid = true;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken stop)
        {
            using var doc = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(stop));
            var json = doc.RootElement;
            string id = json.GetProperty("id").GetString()!;
            Ids.Add(id);
            var p = json.GetProperty("params");
            RequestsValid &= request.Method == HttpMethod.Post && request.Headers.Authorization?.Scheme == "Bearer" &&
                request.Headers.Authorization.Parameter == new string('x', 32) && json.GetProperty("method").GetString() == "trigger.get" &&
                request.Headers.CacheControl is { NoCache: true, NoStore: true } &&
                p.GetProperty("triggerids").GetArrayLength() == 1 && p.GetProperty("triggerids")[0].GetString() == "112" &&
                p.GetProperty("output").EnumerateArray().Select(x => x.GetString()).SequenceEqual(new[] { "triggerid", "value", "status", "state" });
            if (Mode == "delay") await Task.Delay(Timeout.Infinite, stop);
            if (Mode == "redirect") return new HttpResponseMessage(HttpStatusCode.Redirect);
            string trigger = $"{{\"triggerid\":\"{(Mode == "wrong-trigger" ? "113" : "112")}\",\"status\":\"{(Mode == "disabled" ? "1" : "0")}\",\"state\":\"{(Mode == "unknown" ? "1" : "0")}\",\"value\":\"{(Mode == "bad-value" ? "2" : Ids.Count == 2 ? "0" : "1")}\"{(Mode == "duplicate-trigger" ? ",\"value\":\"0\"" : "")}}}";
            string result = Mode == "missing" ? "[]" : Mode == "extra" ? $"[{trigger},{trigger}]" : $"[{trigger}]";
            string body = Mode switch
            {
                "malformed" => "{", "oversize" => new string(' ', 8193),
                _ => $"{{\"jsonrpc\":\"2.0\",\"id\":\"{(Mode == "wrong-id" ? "wrong" : id)}\",\"result\":{result}{(Mode == "duplicate" ? ",\"id\":\"other\"" : "")}{(Mode == "error" ? ",\"error\":{}" : "")}}}"
            };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }
}
