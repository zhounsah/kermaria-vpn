using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

static X509Certificate2 Leaf(X509Certificate2 root, string name, string eku, bool server)
{
    using var key = RSA.Create(2048);
    var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(eku) }, true));
    if (server) { var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); request.CertificateExtensions.Add(san.Build()); }
    using var issued = request.Create(root, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
    using var withKey = issued.CopyWithPrivateKey(key);
    return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.UserKeySet);
}
static void Check(bool condition, string description) { if (!condition) throw new Exception(description); }
using var rootKey = RSA.Create(2048);
var rootRequest = new CertificateRequest("CN=Fixture CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
using var server = Leaf(root, "localhost", "1.3.6.1.5.5.7.3.1", true);
using var client = Leaf(root, "authorized", "1.3.6.1.5.5.7.3.2", false);
using var foreign = Leaf(root, "foreign", "1.3.6.1.5.5.7.3.2", false);
using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
var settings = new CheckpointCustodianSettings("kermaria-checkpoint-custodian-host-v1", "127.0.0.1", port,
    server.GetCertHashString(HashAlgorithmName.SHA256), client.GetCertHashString(HashAlgorithmName.SHA256), Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar));
int calls = 0;
bool invalidOutput = false;
var checkpoint = new { revision = 1, publication_sha256 = new string('a', 64) };
await using var app = CheckpointCustodianHost.Build(settings, server, (input, cancellationToken) =>
{
    calls++;
    using var doc = JsonDocument.Parse(input);
    string action = doc.RootElement.GetProperty("action").GetString()!;
    Check(!doc.RootElement.TryGetProperty("nonce", out _), "nonce excluded from Rust request");
    if (action == "advance")
        Check(doc.RootElement.GetProperty("request").GetProperty("expected").GetProperty("revision").GetUInt64() == 1, "Rust advance shape");
    if (invalidOutput) return Task.FromResult(Encoding.UTF8.GetBytes("{}"));
    return Task.FromResult(JsonSerializer.SerializeToUtf8Bytes(action == "read" ? (object)checkpoint : new { checkpoint, advanced = true }));
});
await app.StartAsync();
HttpClient MakeClient(X509Certificate2? identity, string host = "localhost", SslProtocols protocol = SslProtocols.Tls13)
{
    var handler = new HttpClientHandler { UseProxy = false, SslProtocols = protocol, ClientCertificateOptions = ClientCertificateOption.Manual };
    if (identity is not null) handler.ClientCertificates.Add(identity);
    handler.ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
    {
        if (cert is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return chain.Build(cert);
    };
    return new HttpClient(handler) { BaseAddress = new Uri($"https://{host}:{port}"), Timeout = TimeSpan.FromSeconds(10) };
}
async Task<HttpResponseMessage> Send(HttpClient http, string body) => await http.PostAsync("/v1/checkpoint", new StringContent(body, Encoding.UTF8, "application/json"));
string nonce = new('b', 64);
using var authorized = MakeClient(client);
using (var response = await Send(authorized, JsonSerializer.Serialize(new { action = "read", nonce })))
{
    Check(response.StatusCode == HttpStatusCode.OK, "authorized read");
    using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
    Check(body.RootElement.GetProperty("nonce").GetString() == nonce && body.RootElement.GetProperty("checkpoint").GetProperty("revision").GetUInt64() == 1, "read response");
}
// Rust serializes byte vectors as arrays, so construct those arrays explicitly.
string advance = JsonSerializer.Serialize(new { action = "advance", nonce, expected = checkpoint,
    history = new[] { new { document = new[] { 1 }, signature = new int[64] }, new { document = new[] { 2 }, signature = new int[64] } } });
using (var response = await Send(authorized, advance))
{
    Check(response.StatusCode == HttpStatusCode.OK, "authorized advance");
    using var body = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
    Check(body.RootElement.GetProperty("advanced").GetBoolean() && body.RootElement.GetProperty("nonce").GetString() == nonce, "advance response");
}
using (var response = await Send(authorized, $"{{\"action\":\"read\",\"nonce\":\"{nonce}\",\"nonce\":\"{nonce}\"}}"))
    Check(response.StatusCode == HttpStatusCode.BadRequest, "duplicate property");
using (var response = await Send(authorized, $"{{\"action\":\"read\",\"nonce\":\"{nonce}\",\"root\":\"x\"}}"))
    Check(response.StatusCode == HttpStatusCode.BadRequest, "unknown property");
using (var response = await Send(authorized, JsonSerializer.Serialize(new { action = "read", nonce = "bad" })))
    Check(response.StatusCode == HttpStatusCode.BadRequest, "invalid nonce");
using (var request = new HttpRequestMessage(HttpMethod.Post, "/v1/checkpoint"))
{
    request.Headers.ExpectContinue = true;
    request.Content = new StringContent(new string(' ', CheckpointCustodianHost.MaxBody + 1), Encoding.UTF8, "application/json");
    using var response = await authorized.SendAsync(request);
    Check(response.StatusCode == HttpStatusCode.RequestEntityTooLarge, "body size limit");
}
foreach (var identity in new X509Certificate2?[] { null, foreign })
{
    using var denied = MakeClient(identity);
    try { using var response = await Send(denied, JsonSerializer.Serialize(new { action = "read", nonce })); Check(!response.IsSuccessStatusCode, "client certificate denied"); }
    catch (HttpRequestException) { }
}
using (var wrongName = MakeClient(client, "127.0.0.1"))
{
    try { using var response = await Send(wrongName, JsonSerializer.Serialize(new { action = "read", nonce })); throw new Exception("hostname accepted"); }
    catch (HttpRequestException) { }
}
using (var oldTls = MakeClient(client, protocol: SslProtocols.Tls12))
{
    try { using var response = await Send(oldTls, JsonSerializer.Serialize(new { action = "read", nonce })); throw new Exception("TLS 1.2 accepted"); }
    catch (HttpRequestException) { }
}
Check(calls == 2, "only valid requests executed");
invalidOutput = true;
using (var response = await Send(authorized, JsonSerializer.Serialize(new { action = "read", nonce })))
    Check(response.StatusCode == HttpStatusCode.ServiceUnavailable, "invalid authority output");
await app.StopAsync();
Console.WriteLine("Checkpoint HTTPS fixture passed");
