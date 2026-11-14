using System.Net;

using System.Net.Http.Headers;

using System.Net.Http.Json;

using Microsoft.AspNetCore.Hosting.Server;

using Microsoft.AspNetCore.Hosting.Server.Features;

using Microsoft.Extensions.DependencyInjection;
if(args.SequenceEqual(new[]{"--server-edition-contract"})) { ServerEditionContractTests.Run(); return; }
if(args.SequenceEqual(new[]{"--listener-wss"})) { ListenerTransportTests.Run(); return; }
if(args.SequenceEqual(new[]{"--native-windows-policy"})) { NativeWindowsAuthorizationTests.Run(); return; }
if(args.SequenceEqual(new[]{"--native-hub-address-plan"})) { NativeHubAddressPlanTests.Run(); return; }
ActiveEngineMetadataTests.Run();
await ActiveEngineBridgeTests.Run();
await PortChangeApiTests.Run();
if(args.SequenceEqual(new[]{"--kerberos-policy"})) { NetworkComputerGroupTests.Run();return; }

if(args.Length==6&&args[0]=="--validate-adcs-native"){
    byte[] csr=File.ReadAllBytes(args[1]);
    string text=System.Text.Encoding.ASCII.GetString(csr);
    if(text.Contains("-----BEGIN",StringComparison.Ordinal)){
        text=System.Text.RegularExpressions.Regex.Replace(text,"-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----|-----END (?:NEW )?CERTIFICATE REQUEST-----|\\s","");
        csr=Convert.FromBase64String(text);
    }
    var request=System.Security.Cryptography.X509Certificates.CertificateRequest.LoadSigningRequest(csr,System.Security.Cryptography.HashAlgorithmName.SHA256,System.Security.Cryptography.X509Certificates.CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
    using var nativeLeaf=System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(File.ReadAllBytes(args[2]));
    var policy=new EnrollmentCertificateIdentityPolicy(args[3],args[4]);
    bool requestValid=policy.ValidateRequest(request,args[5],csr),certificateValid=policy.ValidateCertificate(nativeLeaf,args[5]);
    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new{nativeCertificate=true,requestValid,certificateValid,subject=nativeLeaf.Subject,issuer=nativeLeaf.Issuer}));
    if(!requestValid||!certificateValid)throw new InvalidDataException("Identité AD CS native refusée");
    return;
}

if (args.SequenceEqual(new[] { "--windows-authorization-boundary" }))
{
    WindowsLoginTests.RunAuthorizationBoundary();
    return;
}

if (args.SequenceEqual(new[] { "--windows-login-disabled" }))
{
    PreproductionCandidateTests.Run();
    await WindowsLoginTests.RunDisabledAsync();
    return;
}

if (args.SequenceEqual(new[] { "--v213-order-close" }))
{
    await V213OrderCloseTests.RunAsync();
    return;
}

ProviderAuthorityTests.Run();
NetworkAccessStoreTests.Run();
AdcsEnrollmentIdentityTests.Run();
NetworkComputerGroupTests.Run();
AdminHttpsSettingsTests.Run();
UpdateAuthorityTests.Run();
UpdateSigningTests.Run();
UpdateMachineIdentityTests.Run();
UpdateEnrollmentTests.Run();
await UpdateEnrollmentApiTests.RunAsync();
UpdateMachinePolicyTests.Run();
UpdateRenewalTests.Run();
await UpdateRenewalClientTests.RunAsync();
UpdateGroupPolicyTests.Run();
UpdatePublicationPreflightTests.Run();
UpdateMachineResultTests.Run();
UpdateMachineJournalTests.Run();
await V213OrderCloseTests.RunAsync();
MachineUpdateDeliveryTests.Run();
GroupDeliveryTests.Run();
AutomaticUpdatePolicyTests.Run();
UpdateStoreTests.Run();
UpdateApprovalTests.Run();
UpdateBootstrapTests.Run();
PreproductionCandidateTests.Run();
WindowsLoginTests.RunAuthorizationBoundary();
await WindowsLoginTests.RunDisabledAsync();
await FreshCrlAdmissionTests.RunAsync();
await CandidateUpdaterTrustTests.RunAsync();
ControlApiServiceTests.Run();
ProdStandbyTests.Run();
await UpdateAdminApiTests.RunAsync();
await MachineInventoryTests.RunAsync();



static void Check(bool value, string message)

{

    if (!value) throw new InvalidOperationException(message);

}

static HttpRequestMessage Create(string token, string key, object body, bool reason = true)

{

    var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs") { Content = JsonContent.Create(body) };

    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

    request.Headers.Add("Idempotency-Key", key);

    if (reason) request.Headers.Add("X-Action-Reason", "test de laboratoire");

    return request;

}

static HttpRequestMessage Plan(string? token, string key, object body)
{
    var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/engine/providers/plan") { Content = JsonContent.Create(body) };
    if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
    request.Headers.Add("Idempotency-Key", key);
    request.Headers.Add("X-Action-Reason", "planification de laboratoire");
    return request;
}

static void CheckProviderPlanContract()
{
    var actor = new Principal("admin", "admin", "org-lab");
    var target = new SessionTarget("hub-a", 3, new string('a', 32));
    var certificate = new string('b', 64);
    var sessions = new EffectiveSessions("LAB_ONLY", "org-lab", "42", [new("hub-a", 3, target.Generation, "connected", certificate)]);
    var doc = System.Text.Encoding.UTF8.GetBytes("fixture only");
    var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(doc));
    System.Text.Json.JsonElement Element(string value) => System.Text.Json.JsonDocument.Parse(value).RootElement.Clone();
    var grant = new EffectiveL3Grant("LAB_ONLY", "org-lab", "hub-a", 3, certificate, "42", target.Generation, hash,
        Convert.ToBase64String(doc), Convert.ToBase64String(new byte[64]),
        [Element("""{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}""")],
        [Element("""{"suffix":"internal.example","servers":["10.2.0.53"]}""")]);
    var intent = new ProviderPlanInput("wg-lab", "wireguard", "L3", ["10.2.0.0/24"], ["internal.example"]);
    var legacy = System.Text.Json.JsonSerializer.Serialize(new { Organization = actor.Organization, input = new { intent.ProviderId, intent.Protocol, intent.Layer, intent.Routes, intent.DnsSuffixes }, reasonHash = "HASH" });
    var current = System.Text.Json.JsonSerializer.Serialize(new { Organization = actor.Organization, input = intent, reasonHash = "HASH" });
    Check(legacy == current, "empreinte de requête historique sans cible préservée");
    var key = Guid.NewGuid(); var reasonHash = new string('c', 64); var correlation = Guid.NewGuid().ToString("N");
    InternalProviderPlan? Prepare(Principal a, ProviderPlanInput i, SessionTarget? t, EffectiveSessions? s, EffectiveL3Grant? g) => ProviderPlanContract.Prepare(a, i, t, s, g, key, reasonHash, correlation);
    var result = Prepare(actor, intent, target, sessions, grant);
    Check(result is not null && result.PolicyRevision == 42 && result.Routes[0].NextHop == "10.1.0.1" && result.Dns[0].Servers[0] == "10.2.0.53", "contrat : contexte explicite conservé");
    var wire = System.Text.Json.JsonSerializer.Serialize(result, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
    using (var json = System.Text.Json.JsonDocument.Parse(wire)) {
        Check(json.RootElement.EnumerateObject().Count() == 14 && json.RootElement.GetProperty("correlationId").GetString() == correlation && json.RootElement.GetProperty("routes")[0].GetProperty("next_hop").GetString() == "10.1.0.1" && json.RootElement.GetProperty("policyRevision").GetUInt64() == 42 && json.RootElement.GetProperty("layer").GetString() == "l3", "contrat JSON moteur exact");
    }
    foreach (var invalid in new string?[] { null, "", new string('a', 31), new string('a', 33), new string('A', 32), new string('g', 32), new string('a', 30) + "\r\n", new string('é', 32), Guid.NewGuid().ToString("D") })
        Check(ProviderPlanContract.Prepare(actor, intent, target, sessions, grant, key, reasonHash, invalid!) is null, "corrélation invalide refusée");
    Check(Prepare(actor with { Role = "auditor" }, intent, target, sessions, grant) is null, "RBAC fermé");
    Check(Prepare(actor, intent, null, sessions, grant) is null && Prepare(actor, intent, target, null, grant) is null && Prepare(actor, intent, target, sessions, null) is null, "aucun contexte déduit");
    Check(Prepare(actor with { Organization = "org-other" }, intent, target, sessions, grant) is null, "organisation liée");
    Check(Prepare(actor, intent, target with { Generation = new string('d', 32) }, sessions, grant) is null, "génération liée");
    Check(Prepare(actor, intent, target, sessions with { Revision = "43" }, grant) is null, "révision liée");
    Check(Prepare(actor, intent, target, sessions, grant with { CertificateSha256 = new string('d', 64) }) is null, "certificat lié");
    Check(Prepare(actor, intent, target, sessions with { Sessions = [sessions.Sessions[0], sessions.Sessions[0]] }, grant) is null, "session ambiguë refusée");
    Check(Prepare(actor, intent with { Routes = [] }, target, sessions, grant) is null && Prepare(actor, intent with { DnsSuffixes = ["other.example"] }, target, sessions, grant) is null, "droits non inventés");
    foreach (var protocol in new[] { "wireguard", "openvpn", "ikev2", "sstp" })
        Check(Prepare(actor, intent with { Protocol = protocol, Layer = "L2" }, target, sessions, grant) is null, "L2 refusé pour fournisseur L3");
    Check(Prepare(actor, intent, target, sessions, grant with { PolicySha256 = new string('d', 64) }) is null, "empreinte document liée");
    Check(Prepare(actor, intent, target, sessions, grant with { Routes = [Element("""{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1","extra":true}""")] }) is null, "route inattendue refusée");
    Check(Prepare(actor, intent, target, sessions, grant with { Dns = [Element("""{"suffix":"internal.example","servers":[]}""")] }) is null, "DNS incomplet refusé");
    Check(ProviderPlanContract.Prepare(actor, intent, target, sessions, grant, Guid.Empty, reasonHash, correlation) is null && ProviderPlanContract.Prepare(actor, intent, target, sessions, grant, key, "invalid", correlation) is null, "clé et motif haché requis");
}

if (args.Contains("--real-engine-plan")) { await RealEnginePlanTests.RunAsync(); return; }

CheckProviderPlanContract();



var admin = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

var auditor = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

var path = Path.Combine(Path.GetTempPath(), "kvp-audit-" + Guid.NewGuid().ToString("N") + ".jsonl");

var sessionPath = path + ".sessions";
var otherSessionPath = path + ".other-sessions";
var testClock = new MutableClock();
const string webOrigin = "http://127.0.0.1:5173";
var sessionApi = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", sessionPath, 0, WebOrigin: webOrigin), testClock);
var otherSessionApi = ControlApi.Build([], new LabSettings(admin, auditor, "org-other", otherSessionPath, 0, WebOrigin: webOrigin), testClock);
try {
    await sessionApi.StartAsync(); await otherSessionApi.StartAsync();
    using var browser = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = new Uri(sessionApi.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
    using var otherBrowser = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = new Uri(otherSessionApi.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
    async Task<(string Cookie, string Csrf)> Login(string token) {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin-session/login");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token); request.Headers.Add("Origin", webOrigin); request.Headers.Add("X-KVPN-Login", "1");
        using var response = await browser.SendAsync(request);
        Check(response.StatusCode == HttpStatusCode.OK, "ouverture de session");
        var setCookie = response.Headers.GetValues("Set-Cookie").Single();
        Check(setCookie.Contains("httponly", StringComparison.OrdinalIgnoreCase) && setCookie.Contains("samesite=strict", StringComparison.OrdinalIgnoreCase), "cookie protégé");
        using var json = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return (setCookie.Split(';')[0], json.RootElement.GetProperty("csrf").GetString()!);
    }
    HttpRequestMessage CookieRequest(HttpMethod method, string url, string cookie, string? csrf = null, string? origin = webOrigin) {
        var req = new HttpRequestMessage(method, url); req.Headers.Add("Cookie", cookie);
        if (origin is not null) req.Headers.Add("Origin", origin);
        if (csrf is not null) req.Headers.Add("X-KVPN-CSRF", csrf);
        return req;
    }
    using (var invalidLogin = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin-session/login")) {
        invalidLogin.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin); invalidLogin.Headers.Add("Origin", "http://attacker.invalid"); invalidLogin.Headers.Add("X-KVPN-Login", "1");
        Check((await browser.SendAsync(invalidLogin)).StatusCode == HttpStatusCode.Forbidden, "origine de connexion refusée");
    }
    var a = await Login(admin);
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Get, "/api/v1/capabilities", a.Cookie))).StatusCode == HttpStatusCode.OK, "session authentifiée");
    Check((await otherBrowser.SendAsync(CookieRequest(HttpMethod.Get, "/api/v1/capabilities", a.Cookie))).StatusCode == HttpStatusCode.Unauthorized, "cookie isolé entre organisations");
    foreach (var item in new[] { (Csrf: (string?)null, Origin: webOrigin), (Csrf: (string?)a.Csrf, Origin: "http://attacker.invalid"), (Csrf: (string?)a.Csrf, Origin: webOrigin) }) {
        using var planRequest = CookieRequest(HttpMethod.Post, "/api/v1/engine/providers/plan", a.Cookie, item.Csrf, item.Origin);
        planRequest.Content = JsonContent.Create(new { providerId = "quic", protocol = "quic", layer = "L3", routes = Array.Empty<string>(), dnsSuffixes = Array.Empty<string>() });
        planRequest.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D")); planRequest.Headers.Add("X-Action-Reason", "test plan");
        var planResponse = await browser.SendAsync(planRequest);
        Check(planResponse.StatusCode == (item.Csrf == a.Csrf && item.Origin == webOrigin ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.Forbidden), "origine et CSRF de planification");
    }
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Post, "/api/v1/admin-session/logout", a.Cookie))).StatusCode == HttpStatusCode.Forbidden, "CSRF absent refusé");
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Post, "/api/v1/admin-session/logout", a.Cookie, a.Csrf, "http://attacker.invalid"))).StatusCode == HttpStatusCode.Forbidden, "origine CSRF refusée");
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Post, "/api/v1/admin-session/logout", a.Cookie, "incorrect"))).StatusCode == HttpStatusCode.Forbidden, "CSRF incorrect refusé");
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Post, "/api/v1/admin-session/logout", a.Cookie, a.Csrf))).StatusCode == HttpStatusCode.NoContent, "logout");
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Get, "/api/v1/capabilities", a.Cookie))).StatusCode == HttpStatusCode.Unauthorized, "cookie révoqué");
    var b = await Login(auditor);
    using (var denied = CookieRequest(HttpMethod.Post, "/api/v1/hubs", b.Cookie, b.Csrf)) {
        denied.Content = JsonContent.Create(new { id = "h", name = "h" });
        Check((await browser.SendAsync(denied)).StatusCode == HttpStatusCode.Forbidden, "RBAC auditeur conservé");
    }
    testClock.Now = testClock.Now.AddMinutes(16);
    Check((await browser.SendAsync(CookieRequest(HttpMethod.Get, "/api/v1/capabilities", b.Cookie))).StatusCode == HttpStatusCode.Unauthorized, "expiration ferme");
    using var sessionLog = new StreamReader(new FileStream(sessionPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
    var log = await sessionLog.ReadToEndAsync();
    Check(!log.Contains(a.Cookie) && !log.Contains(a.Csrf) && !log.Contains(admin), "audit sans secret de session");
} finally {
    await sessionApi.StopAsync(); await sessionApi.DisposeAsync(); await otherSessionApi.StopAsync(); await otherSessionApi.DisposeAsync();
    File.Delete(sessionPath); File.Delete(otherSessionPath);
}
Check(!LabSettings.ValidWebOrigin("http://example.com") && !LabSettings.ValidWebOrigin("http://127.0.0.1:5173/path"), "origine non sûre refusée");
try { new LabSettings(Convert.ToBase64String(new byte[32]), auditor, "org-lab", path, 0).Validate(); throw new Exception("identité faible acceptée"); }
catch (InvalidOperationException) { }

try

{

    new LabSettings("", "", "", "", 0).Validate();

    throw new InvalidOperationException("configuration vide acceptée");

}

catch (InvalidOperationException e) when (e.Message.StartsWith("LAB_ONLY", StringComparison.Ordinal)) { }

// Faux moteur HTTP sur loopback : authentification, contrat, isolement et erreurs.

var engineToken = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
var controlToken = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
var planKey = Guid.NewGuid().ToString("D");
var targetedPlanKey = Guid.NewGuid().ToString("D");
var connectKey = "11111111-2222-4333-8444-555555555555";
var planInput = new { providerId = "quic", protocol = "quic", layer = "L3", routes = new[] { "10.1.0.0/16" }, dnsSuffixes = Array.Empty<string>() };
var engineRequests = 0;
var enginePosts = 0;
var planningReads = 0;
var providerPlanPosts = 0;
string? lastPlanCorrelation = null;
var fakePlanCandidate = false;
var fakePlanMalformed503 = false;

var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);

listener.Start();

var enginePort = ((IPEndPoint)listener.LocalEndpoint).Port;

string engineBody = """{"version":2,"mode":"LAB_ONLY","organization":"org-lab","engineState":"available","hubs":[{"id":"hub-a","ports":[{"id":1,"state":"connected"}],"counters":{"received":"2","receivedBytes":"120","forwarded":"1","forwardedBytes":"60","dropped":"1","rateLimited":"0","macFlaps":"0"}}],"sessions":[{"hubId":"hub-a","portId":1,"state":"connected"}]}""";
string providerBody = """{"version":1,"mode":"LAB_ONLY","organization":"org-lab","source":"engine","fallback":false,"quicObservedSessions":1,"providers":[{"id":"quic","state":"unavailable","l2":true,"l3":true},{"id":"ikev2","state":"unsupported","l2":false,"l3":false},{"id":"openvpn","state":"unsupported","l2":false,"l3":false},{"id":"sstp","state":"unsupported","l2":false,"l3":false},{"id":"wireguard","state":"unsupported","l2":false,"l3":false}]}""";
var planningExpiry = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
string planningBody = System.Text.Json.JsonSerializer.Serialize(new { version = 1, mode = "LAB_ONLY", organization = "org-lab", source = "engine", policyRevision = "3", policyExpiresAt = planningExpiry, policySha256 = new string('a', 64), ownershipSnapshot = "unavailable", candidate = "unavailable", fallback = false });
string authorityBody = ProviderAuthorityTests.Body(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
bool authorityNoStore = true;
string runtimeBody = ProviderAuthorityTests.RuntimeBody(DateTimeOffset.UtcNow.ToUnixTimeSeconds());

var engineStatus = "200 OK";
var enrollmentCalls = 0;
var enrollmentStatus = "200 OK";
var enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"applied","revision":3}""";
using var certKey = System.Security.Cryptography.RSA.Create(2048);
var certRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=LAB_ONLY", certKey, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
using var cert = certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
var certDer = cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert);
var certBase64 = Convert.ToBase64String(certDer);
var thumb = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(certDer)).ToLowerInvariant();
Check(!string.Equals(ControlApiServiceConfig.DirectoryPath, ControlApiServiceConfig.V212Directory, StringComparison.OrdinalIgnoreCase), "configuration V2-12 distincte");
Check(!string.Equals(ControlApiServiceConfig.AuditPath, ControlApiServiceConfig.V212AuditPath, StringComparison.OrdinalIgnoreCase), "audit V2-12 distinct");
Check(!string.Equals(UpdateStoreBootstrap.V212Root, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "KermariaVPN", "DEV", "Update"), StringComparison.OrdinalIgnoreCase), "stockage V2-12 distinct");
var machineConfig = new MachineEndpointSettings("LAB_ONLY", "198.18.10.1,198.18.20.1", 4433, thumb, thumb);
machineConfig.Validate(new LabSettings(admin, auditor, "org-lab", path, 0, enginePort, engineToken, controlToken));
var rc2PrivateMachineConfig = machineConfig with { Addresses = "198.18.30.1" };
rc2PrivateMachineConfig.Validate(new LabSettings(admin, auditor, "org-lab", path, 0, enginePort, engineToken, controlToken));
rc2PrivateMachineConfig.Validate(new LabSettings(admin, auditor, "org-lab", path, 0));
Check(rc2PrivateMachineConfig.ParseAddresses().Single().ToString() == "198.18.30.1", "adresse du listener RC2 privé");
var v212MachineConfig = machineConfig with { Addresses = "10.253.10.1,10.253.20.1" };
v212MachineConfig.Validate(new LabSettings(admin, auditor, "org-lab", path, 0));
Check(v212MachineConfig.ParseAddresses().Select(x => x.ToString()).SequenceEqual(new[] { "10.253.10.1", "10.253.20.1" }), "adresses explicites V2-12");
foreach (var invalid in new[] {
    machineConfig with { Mode = "" }, machineConfig with { Addresses = "127.0.0.1" },
    machineConfig with { Addresses = "198.18.10.1,198.18.10.1" }, machineConfig with { Port = 0 },
    machineConfig with { Addresses = "198.18.30.2" }, machineConfig with { Addresses = "10.253.10.2" }, machineConfig with { Addresses = "0.0.0.0" }, machineConfig with { Addresses = "8.8.8.8" },
    machineConfig with { ServerCertificateSha256 = thumb.ToUpperInvariant() } }) {
    try { invalid.Validate(new LabSettings(admin, auditor, "org-lab", path, 0, enginePort, engineToken, controlToken)); throw new Exception("configuration machine acceptée"); }
    catch (InvalidOperationException) { }
}
Check(!MachineEndpoint.ValidateChain(cert, cert, null, "1.3.6.1.5.5.7.3.2"), "certificat client sans EKU et CA épinglée refusé");
var targetGeneration = new string('a', 32);
var effectiveGeneration = targetGeneration;
string? effectiveThumbprint = thumb;
var effectiveOrganization = "org-lab";
var effectiveRevision = "3";
var l3Document = System.Text.Encoding.UTF8.GetBytes("{\"version\":2,\"lab_only\":true}");
var l3Digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(l3Document)).ToLowerInvariant();
bool badL3Digest = false;
bool oversizedL3 = false;
bool duplicateEffective = false;
bool duplicateEffectiveProperty = false;
bool duplicateL3Property = false;

using var engineStop = new CancellationTokenSource();

var engineTask = Task.Run(async () =>

{

    while (!engineStop.IsCancellationRequested)

    {

        System.Net.Sockets.TcpClient socket;

        try { socket = await listener.AcceptTcpClientAsync(engineStop.Token); }

        catch (OperationCanceledException) { break; }
        catch (ObjectDisposedException) when (engineStop.IsCancellationRequested) { break; }

        using (socket)

        {
            Interlocked.Increment(ref engineRequests);

            var stream = socket.GetStream();

            using var reader = new StreamReader(stream, System.Text.Encoding.ASCII, leaveOpen: true);

            var request = await reader.ReadLineAsync();
            if (request?.StartsWith("POST ", StringComparison.Ordinal) == true) Interlocked.Increment(ref enginePosts);

            var headers = new List<string>();

            string? line;

            while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync())) headers.Add(line);

            var authorized = request == "GET /internal/v1/status?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + engineToken);
            var providerAuthorized = request == "GET /internal/v1/providers?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + engineToken);
            var planningAuthorized = request == "GET /internal/v1/provider-planning-evidence?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            var authorityAuthorized = request == "GET /internal/v1/provider-authority?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            var runtimeAuthorized = request == "GET /internal/v1/provider-runtime?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);

            if (planningAuthorized) Interlocked.Increment(ref planningReads);
            var isTargets = request == "GET /internal/v1/session-targets?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            var isEffective = request == "GET /internal/v1/effective-sessions?organization=org-lab HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            var isEffectiveL3 = request == $"GET /internal/v1/effective-l3?organization=org-lab&hubId=hub-a&portId=1&certificateSha256={thumb}&revision=3&generation={targetGeneration} HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            var isProviderPlan = request == "POST /internal/v1/providers/plan HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            if (isProviderPlan) {
                var length = int.Parse(headers.Single(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)).Split(':')[1].Trim());
                var incoming = new char[length]; await reader.ReadBlockAsync(incoming, 0, length);
                using var parsed = System.Text.Json.JsonDocument.Parse(new string(incoming));
                var root = parsed.RootElement;
                Check(root.GetProperty("organization").GetString() == "org-lab" && root.GetProperty("hubId").GetString() == "hub-a" && root.GetProperty("generation").GetString() == targetGeneration && root.GetProperty("layer").GetString() == "l3" && root.GetProperty("reasonHash").GetString()!.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f'), "plan interne lié à la session et au motif haché");
                lastPlanCorrelation = root.GetProperty("correlationId").GetString();
                Check(root.EnumerateObject().Count() == 14 && ProviderPlanContract.ValidCorrelationId(lastPlanCorrelation), "corrélation interne canonique");
                Interlocked.Increment(ref providerPlanPosts);
            }
            var isDisconnect = request == "POST /internal/v1/sessions/disconnect HTTP/1.1" && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            var isEnrollment = (request == "POST /internal/v1/enrollments HTTP/1.1" || request == "POST /internal/v1/enrollments/apply HTTP/1.1") && headers.Any(h => h == "Authorization: Bearer " + controlToken);
            if (isEnrollment) {
                var length = int.Parse(headers.Single(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)).Split(':')[1].Trim());
                var incoming = new char[length]; await reader.ReadBlockAsync(incoming, 0, length);
                using var json = System.Text.Json.JsonDocument.Parse(new string(incoming));
                var root = json.RootElement;
                Check(root.GetProperty("organization").GetString() == "org-lab" && root.GetProperty("vlanId").GetUInt16() == 1 && root.GetProperty("certificateDerBase64").GetString() == certBase64 && root.GetProperty("certificateThumbprint").GetString() == thumb && (root.GetProperty("acl").GetArrayLength() == 0 || root.GetProperty("acl")[0].GetProperty("fromPort").GetUInt32() == 1) && Guid.TryParse(root.GetProperty("idempotencyKey").GetString(), out _) && root.GetProperty("reasonHash").GetString()!.Length == 64, "contrat interne d'enrôlement");
                Interlocked.Increment(ref enrollmentCalls);
            }
            if (isDisconnect) {
                var length = int.Parse(headers.Single(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)).Split(':')[1].Trim());
                var incoming = new char[length]; await reader.ReadBlockAsync(incoming, 0, length);
                Check(new string(incoming).Contains("1-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "génération transmise au moteur");
            }
            var body = authorized ? engineBody : providerAuthorized ? providerBody : planningAuthorized ? planningBody : isTargets ? System.Text.Json.JsonSerializer.Serialize(new { mode = "LAB_ONLY", organization = "org-lab", sessions = new[] { new { hubId = "hub-a", portId = 1, generation = targetGeneration } } }) : isEffective ? System.Text.Json.JsonSerializer.Serialize(new { mode = "LAB_ONLY", organization = effectiveOrganization, revision = effectiveRevision, sessions = new[] { new { hubId = "hub-a", portId = 1, generation = effectiveGeneration, state = "connected", certificateThumbprint = effectiveThumbprint } } }) : isEffectiveL3 ? System.Text.Json.JsonSerializer.Serialize(new { mode = "LAB_ONLY", organization = "org-lab", hubId = "hub-a", portId = 1, certificateSha256 = thumb, revision = "3", generation = targetGeneration, policySha256 = badL3Digest ? new string('0', 64) : l3Digest, policyDocumentBase64 = Convert.ToBase64String(l3Document), policySignatureBase64 = Convert.ToBase64String(new byte[64]), routes = Array.Empty<object>(), dns = Array.Empty<object>() }) : isDisconnect ? """{"mode":"LAB_ONLY","organization":"org-lab","id":"hub-a","result":"disconnected"}""" : isEnrollment ? enrollmentBody : "";
            if (isProviderPlan) body = fakePlanCandidate || fakePlanMalformed503 ? """{"mode":"LAB_ONLY","organization":"org-other","result":"candidate","fallback":true}""" : "";
            if (authorityAuthorized) body = authorityBody;
            if (runtimeAuthorized) body = runtimeBody;
            var status = isProviderPlan ? (fakePlanCandidate ? "200 OK" : "503 Service Unavailable") : authorized || providerAuthorized || planningAuthorized ? engineStatus : isEnrollment ? enrollmentStatus : isTargets || isEffective || isEffectiveL3 || isDisconnect ? "200 OK" : "401 Unauthorized";
            if (authorityAuthorized) status = "200 OK";
            if (runtimeAuthorized) status = "200 OK";

            if (isEffective && duplicateEffective)
                body = System.Text.Json.JsonSerializer.Serialize(new { mode = "LAB_ONLY", organization = "org-lab", revision = "3", sessions = Enumerable.Repeat(new { hubId = "hub-a", portId = 1, generation = targetGeneration, state = "connected", certificateThumbprint = thumb }, 2).ToArray() });
            if (isEffective && duplicateEffectiveProperty) body = body.Replace("\"organization\":\"org-lab\"", "\"organization\":\"org-lab\",\"Organization\":\"org-other\"");
            if (isEffectiveL3 && duplicateL3Property) body = body.Replace("\"generation\":", "\"Generation\":\"" + new string('b', 32) + "\",\"generation\":");
            if (isEffectiveL3 && oversizedL3) body = new string('x', 270000);
            var bytes = System.Text.Encoding.UTF8.GetBytes(body);
            var cacheHeader = (authorityAuthorized || runtimeAuthorized) && authorityNoStore ? "Cache-Control: no-store\r\n" : "";
            var head = System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\n{cacheHeader}Content-Type: application/json\r\n{(isEffectiveL3 && oversizedL3 ? "" : $"Content-Length: {bytes.Length}\r\n")}Connection: close\r\n\r\n");

            try { await stream.WriteAsync(head); await stream.WriteAsync(bytes); }
            catch (IOException) when (isEffectiveL3 && oversizedL3) { }

        }

    }

});

var intentPath = path + ".intent";
var intentKey = Guid.NewGuid();
using (var state = new LabState(intentPath)) {
    var principal = new Principal("a", "admin", "org-lab");
    Check(state.BeginEnrollment(principal, intentKey, "fingerprint", "client-a", "c", "hub-a", 1, thumb) == 200, "intention persistée");
    Check(state.ObserveEnrollment(principal, intentKey, new("LAB_ONLY", "org-lab", "client-a", "applied", 3), "c"), "observation persistée");
    Check(state.Enrollments("org-other").Length == 0, "isolation des organisations");
}
using (var state = new LabState(intentPath)) {
    Check(state.Enrollments("org-lab") is [{ ClientId: "client-a", HubId: "hub-a", PortId: 1, State: "applied", Revision: 3 }] && state.Enrollments("org-lab")[0].CertificateThumbprint == thumb, "liste, identité et observation reprises après redémarrage");
    Check(state.Enrollments("org-other").Length == 0, "isolation après redémarrage");
    Check(state.BeginEnrollment(new Principal("a", "admin", "org-lab"), intentKey, "fingerprint", "client-a", "c") == 200, "reprise après redémarrage");
    Check(state.BeginEnrollment(new Principal("a", "admin", "org-lab"), intentKey, "changed", "client-a", "c") == 409, "conflit après redémarrage");
    Check(state.CheckEnrollment(new Principal("a", "admin", "org-lab"), intentKey, "fingerprint", "client-a", "c") == 200, "confirmation après redémarrage");
    Check(state.CheckEnrollment(new Principal("a", "admin", "org-lab"), intentKey, "changed", "client-a", "c") == 409, "confirmation modifiée après redémarrage refusée");
}
File.Delete(intentPath);
var legacyPath = path + ".legacy";
using (var state = new LabState(legacyPath)) Check(state.BeginEnrollment(new("a", "admin", "org-lab"), intentKey, "fingerprint", "client-a", "c") == 200, "ancien format");
using (var state = new LabState(legacyPath)) {
    Check(state.Enrollments("org-lab").Length == 0, "ancien format sans hub ni port non inventé");
    Check(state.CheckEnrollment(new("a", "admin", "org-lab"), intentKey, "fingerprint", "client-a", "c", "hub-a", 1) == 200, "indexation au rejeu identique");
}
using (var state = new LabState(legacyPath)) {
    Check(state.Enrollments("org-lab") is [{ HubId: "hub-a", PortId: 1, State: "requested", CertificateThumbprint: null }], "ancien index repris sans identité inventée");
    Check(state.CheckEnrollment(new("a", "admin", "org-lab"), intentKey, "fingerprint", "client-a", "c", "hub-a", 1, thumb) == 200, "empreinte indexée après rejeu identique");
}
using (var state = new LabState(legacyPath)) Check(state.Enrollments("org-lab")[0].CertificateThumbprint == thumb, "identité indexée reprise après redémarrage");
File.Delete(legacyPath);

using (var engine = new EngineStatusClient(new LabSettings(admin, auditor, "org-lab", path, 0, enginePort, engineToken)))

{

    Check((await engine.Read("org-lab", default))?.Sessions.Length == 1, "état réel lisible");
    Check(LabAuthorization.Allows(new Principal("a", "admin", "org-lab"), "simulate.hub.create"), "permission admin");
    Check(!LabAuthorization.Allows(new Principal("a", "auditor", "org-lab"), "simulate.hub.create") &&
        !LabAuthorization.Allows(new Principal("x", "unknown", "org-lab"), "observe") &&
        !LabAuthorization.Allows(new Principal("a", "admin", "org-lab"), "unknown"), "permissions fermées par défaut");
    var engineAudit = path + ".engine";
    var linkedApi = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", engineAudit, 0, enginePort, engineToken, controlToken, WebOrigin: webOrigin));
    try
    {
        await linkedApi.StartAsync();
        var address = linkedApi.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        using var linkedClient = new HttpClient { BaseAddress = new Uri(address) };
        var l3Path = $"/api/v1/engine/effective-l3?hubId=hub-a&portId=1&certificateSha256={thumb}&revision=3&generation={targetGeneration}";
        async Task<HttpStatusCode> L3(string? who, string pathValue = "") {
            using var request = new HttpRequestMessage(HttpMethod.Get, pathValue.Length == 0 ? l3Path : pathValue);
            if (who is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", who);
            using var response = await linkedClient.SendAsync(request);
            return response.StatusCode;
        }
        Check(await L3(null) == HttpStatusCode.Unauthorized, "L3 effectif refuse sans identité");
        Check(await L3(auditor) == HttpStatusCode.Forbidden, "L3 effectif réservé à l'administrateur");
        Check(await L3(admin) == HttpStatusCode.OK, "L3 effectif relayé depuis le moteur simulé");
        const string planningEvidencePath = "/api/v1/engine/provider-planning-evidence";
        const string authorityPath = "/api/v1/engine/provider-authority";
        const string runtimePath = "/api/v1/engine/provider-runtime";
        Check(await L3(null, runtimePath) == HttpStatusCode.Unauthorized, "runtime sans identité refusé");
        Check(await L3(auditor, runtimePath) == HttpStatusCode.Forbidden, "runtime réservé à l'administrateur");
        Check(await L3(admin, runtimePath + "?organization=org-other") == HttpStatusCode.BadRequest, "runtime organisation cliente refusée");
        runtimeBody = ProviderAuthorityTests.RuntimeBody(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Check(await L3(admin, runtimePath) == HttpStatusCode.OK, "runtime HOLD doublé observé via API");
        Check(LabAuthorization.Allows(new("a", "admin", "org-lab"), "engine.provider.runtime.read") &&
            !LabAuthorization.Allows(new("a", "auditor", "org-lab"), "engine.provider.runtime.read") &&
            !LabAuthorization.Allows(new("a", "unknown", "org-lab"), "engine.provider.runtime.read"), "permission runtime dédiée, refus par défaut");
        var postsBeforeRuntime = enginePosts;
        var runtimeCorrelations = new HashSet<string>();
        for (var i = 0; i < 2; i++) {
            using var req = new HttpRequestMessage(HttpMethod.Get, runtimePath);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using var res = await linkedClient.SendAsync(req);
            var evidence = await res.Content.ReadFromJsonAsync<ProviderRuntimeEvidence>();
            var correlation = res.Headers.GetValues("X-Correlation-ID").Single();
            Check(res.StatusCode == HttpStatusCode.OK && res.Headers.CacheControl?.NoStore == true &&
                evidence?.Runs[0].Phase == "held" && ProviderPlanContract.ValidCorrelationId(correlation) && runtimeCorrelations.Add(correlation),
                "GET répété sans effet, capture HOLD exacte et corrélation propre à chaque lecture");
        }
        Check(enginePosts == postsBeforeRuntime, "supervision strictement en lecture seule");
        runtimeBody = runtimeBody.Replace("\"held\"", "\"quarantine\"").Replace("\"backendPid\":123", "\"backendPid\":null")
            .Replace("\"stopReason\":null", "\"stopReason\":\"cleanup_unconfirmed\"");
        using (var req = new HttpRequestMessage(HttpMethod.Get, runtimePath)) {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using var res = await linkedClient.SendAsync(req);
            var evidence = await res.Content.ReadFromJsonAsync<ProviderRuntimeEvidence>();
            Check(res.StatusCode == HttpStatusCode.OK && evidence?.Runs[0] is { Phase: "quarantine", StopReason: "cleanup_unconfirmed", Activation: "unavailable" },
                "Quarantine relayée sans normalisation en stopped");
        }
        authorityNoStore = false;
        Check(await L3(admin, runtimePath) == HttpStatusCode.ServiceUnavailable, "runtime moteur sans no-store refusé");
        authorityNoStore = true;
        runtimeBody = ProviderAuthorityTests.RuntimeBody(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        runtimeBody = runtimeBody.Replace("\"held\"", "\"connected\"");
        Check(await L3(admin, runtimePath) == HttpStatusCode.ServiceUnavailable, "runtime faux Connected refusé via API");
        using (var req = new HttpRequestMessage(HttpMethod.Get, runtimePath)) {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using var res = await linkedClient.SendAsync(req);
            using var json = System.Text.Json.JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            Check(res.StatusCode == HttpStatusCode.ServiceUnavailable && res.Headers.CacheControl?.NoStore == true &&
                ProviderPlanContract.ValidCorrelationId(res.Headers.GetValues("X-Correlation-ID").Single()) &&
                json.RootElement.GetProperty("reason").GetString() == "provider_runtime_unavailable" &&
                json.RootElement.GetProperty("result").GetString() == "unavailable" && !json.RootElement.GetProperty("fallback").GetBoolean(),
                "503 structuré sans fallback ni Connected");
        }
        runtimeBody = ProviderAuthorityTests.RuntimeBody(1);
        Check(await L3(admin, runtimePath) == HttpStatusCode.ServiceUnavailable, "status runtime périmé refusé via API");
        using (var runtimeAuditReader = new StreamReader(new FileStream(engineAudit, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))) {
            var runtimeAudit = (await runtimeAuditReader.ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => System.Text.Json.JsonSerializer.Deserialize<AuditEvent>(line)!).Where(e => e.Action == "engine.provider.runtime.read").ToArray();
            Check(runtimeCorrelations.All(correlation => runtimeAudit.Any(e => e.CorrelationId == correlation && e.Result == "intent") &&
                runtimeAudit.Any(e => e.CorrelationId == correlation && e.Result == "observed")) &&
                runtimeAudit.Any(e => e.Result == "unavailable") && runtimeAudit.Any(e => e.Result == "forbidden") && runtimeAudit.Any(e => e.Result == "invalid_request"),
                "audit runtime corrélé : intentions, observations, indisponibilité et refus");
        }
        Check(await L3(null, authorityPath) == HttpStatusCode.Unauthorized, "autorité moteur sans identité refusée");
        Check(await L3(auditor, authorityPath) == HttpStatusCode.Forbidden, "autorité moteur réservée à l'administrateur");
        Check(await L3(admin, authorityPath + "?organization=org-other") == HttpStatusCode.BadRequest, "autorité : organisation issue du principal seulement");
        authorityBody = ProviderAuthorityTests.Body(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        using (var authorityRequest = new HttpRequestMessage(HttpMethod.Get, authorityPath)) {
            authorityRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using var response = await linkedClient.SendAsync(authorityRequest);
            var evidence = await response.Content.ReadFromJsonAsync<ProviderAuthorityEvidence>();
            Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true &&
                evidence?.Inventory.Ports[0].Session == "admitted" && evidence.Activation == "unavailable", "inventaire moteur doublé relayé sans autoriser Connected");
        }
        authorityNoStore = false;
        Check(await L3(admin, authorityPath) == HttpStatusCode.ServiceUnavailable, "absence de no-store moteur refusée");
        authorityNoStore = true;
        foreach (var bad in new[] { ProviderAuthorityTests.Body(1), "{}", authorityBody.Replace("org-lab", "org-other"), authorityBody.Replace("\"unavailable\"", "\"connected\"") }) {
            authorityBody = bad;
            Check(await L3(admin, authorityPath) == HttpStatusCode.ServiceUnavailable, "autorité périmée, incohérente ou faussement active refusée");
        }
        authorityBody = ProviderAuthorityTests.Body(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Check(await L3(null, planningEvidencePath) == HttpStatusCode.Unauthorized, "preuves de planification sans identité refusées");
        Check(await L3(auditor, planningEvidencePath) == HttpStatusCode.Forbidden, "preuves de planification réservées à l'administrateur");
        Check(await L3(admin, planningEvidencePath + "?organization=org-other") == HttpStatusCode.BadRequest, "organisation cliente refusée");
        using (var evidenceRequest = new HttpRequestMessage(HttpMethod.Get, planningEvidencePath)) {
            evidenceRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using var response = await linkedClient.SendAsync(evidenceRequest);
            var evidence = await response.Content.ReadFromJsonAsync<ProviderPlanningEvidence>();
            Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true && evidence?.Organization == "org-lab" && evidence.PolicyRevision == "3" && evidence.OwnershipSnapshot == "unavailable" && evidence.Candidate == "unavailable" && evidence.Fallback == false, "métadonnées moteur doublé sans candidat");
            var expiration = DateTimeOffset.FromUnixTimeSeconds(long.Parse(planningExpiry, System.Globalization.CultureInfo.InvariantCulture));
            Check(evidence!.IsCurrent(expiration.AddSeconds(-1)) && !evidence.IsCurrent(expiration), "preuve refusée à l'instant exact d'expiration");
        }
        var originalPlanningBody = planningBody;
        foreach (var bad in new[] {
            originalPlanningBody.Replace("org-lab", "org-other"),
            originalPlanningBody.Replace("\"policyRevision\":\"3\"", "\"policyRevision\":\"03\""),
            originalPlanningBody.Replace("\"policyExpiresAt\":\"" + planningExpiry + "\"", "\"policyExpiresAt\":\"1\""),
            originalPlanningBody.Replace("\"policyExpiresAt\":\"" + planningExpiry + "\"", "\"policyExpiresAt\":\"0" + planningExpiry + "\""),
            originalPlanningBody.Replace("\"policyExpiresAt\":\"" + planningExpiry + "\",", ""),
            originalPlanningBody.Replace("\"policySha256\":\"" + new string('a', 64), "\"policySha256\":\"" + new string('Z', 64)),
            originalPlanningBody.Replace("\"candidate\":\"unavailable\"", "\"candidate\":\"ready\""),
            originalPlanningBody.Replace("\"ownershipSnapshot\":\"unavailable\"", "\"ownershipSnapshot\":\"complete\""),
            originalPlanningBody.Replace("\"fallback\":false", "\"fallback\":true"),
            originalPlanningBody.Replace("\"fallback\":false", "\"fallback\":false,\"Fallback\":false"),
            new string('x', 5000) }) {
            planningBody = bad;
            Check(await L3(admin, planningEvidencePath) == HttpStatusCode.ServiceUnavailable, "preuves moteur incohérentes refusées");
        }
        planningBody = originalPlanningBody;
        Check(await engine.ReadProviderPlanningEvidence("org-lab", default) is null, "jeton de contrôle requis pour le pont");
        // The policy expires after the engine response is parsed but before the API returns it.
        var expirationAudit = path + ".planning-expiry";
        var boundary = DateTimeOffset.FromUnixTimeSeconds(long.Parse(planningExpiry, System.Globalization.CultureInfo.InvariantCulture));
        var expiryApi = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", expirationAudit, 0, enginePort, engineToken, controlToken), new BoundaryClock(boundary));
        try {
            await expiryApi.StartAsync();
            using var expiryClient = new HttpClient { BaseAddress = new Uri(expiryApi.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
            expiryClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            Check((await expiryClient.GetAsync(planningEvidencePath)).StatusCode == HttpStatusCode.ServiceUnavailable, "expiration entre lecture moteur et réponse API refusée");
        } finally { await expiryApi.StopAsync(); await expiryApi.DisposeAsync(); File.Delete(expirationAudit); }
        const string effectiveSessionsPath = "/api/v1/engine/effective-sessions";
        Check(await L3(null, effectiveSessionsPath) == HttpStatusCode.Unauthorized, "sessions effectives refusées sans identité");
        Check(await L3(auditor, effectiveSessionsPath) == HttpStatusCode.Forbidden, "sessions effectives réservées à l'administrateur");
        using (var sessionRequest = new HttpRequestMessage(HttpMethod.Get, effectiveSessionsPath))
        {
            sessionRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            using var response = await linkedClient.SendAsync(sessionRequest);
            var listing = await response.Content.ReadFromJsonAsync<EffectiveSessions>();
            Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true &&
                listing?.Organization == "org-lab" && listing.Revision == "3" &&
                listing.Sessions is [{ HubId: "hub-a", PortId: 1, CertificateThumbprint: not null }],
                "sessions effectives authentifiées non relayées ou mises en cache");
        }
        effectiveThumbprint = null;
        Check(await L3(admin, effectiveSessionsPath) == HttpStatusCode.ServiceUnavailable,
            "session sans certificat authentifié refusée par l'API");
        effectiveThumbprint = thumb;
        effectiveRevision = "0";
        Check(await L3(admin, effectiveSessionsPath) == HttpStatusCode.ServiceUnavailable,
            "révision effective nulle refusée par l'API");
        effectiveRevision = "3";
        badL3Digest = true;
        Check(await L3(admin) == HttpStatusCode.ServiceUnavailable, "empreinte de politique L3 divergente refusée");
        badL3Digest = false;
        oversizedL3 = true;
        Check(await L3(admin) == HttpStatusCode.ServiceUnavailable, "flux L3 sans taille déclarée plafonné avant désérialisation");
        oversizedL3 = false;
        using (var machineEngine = new EngineStatusClient(new LabSettings(admin, auditor, "org-lab", engineAudit, 0, enginePort, engineToken, controlToken))) {
            async Task<int> Resolve(string candidateThumb, string generation) => (await MachineEndpoint.ResolveGrant(machineEngine, "org-lab", "hub-a", 1, generation, candidateThumb, default)).Status;
            Check(await Resolve(thumb, targetGeneration) == 200, "machine : droit issu de la session moteur simulée");
            Check(await Resolve(new string('f', 64), targetGeneration) == 403, "machine : autre certificat refusé");
            Check(await Resolve(thumb, new string('b', 32)) == 403, "machine : génération périmée refusée");
            effectiveRevision = "4";
            Check(await Resolve(thumb, targetGeneration) == 503, "machine : révision différente refusée par le moteur simulé");
            effectiveRevision = "0";
            Check(await Resolve(thumb, targetGeneration) == 503, "machine : révision nulle refusée");
            effectiveRevision = "3"; effectiveOrganization = "org-other";
            Check(await Resolve(thumb, targetGeneration) == 503, "machine : autre organisation refusée");
            effectiveOrganization = "org-lab";
            duplicateEffective = true;
            Check(await Resolve(thumb, targetGeneration) == 503, "machine : sessions dupliquées refusées");
            duplicateEffective = false;
        }
        Check((await linkedClient.GetAsync("/machine/v1/effective-l3")).StatusCode == HttpStatusCode.NotFound,
            "endpoint machine interdit sur le listener administrateur loopback");
        Check(await L3(admin, l3Path.Replace(thumb, new string('A', 64))) == HttpStatusCode.BadRequest,
            "empreinte client non canonique refusée");
        HttpRequestMessage Enrollment(string who, object body, string key = "841a568f-bec0-4924-badd-94c5fa0b8caa", bool confirm = false) {
            var req = new HttpRequestMessage(HttpMethod.Post, confirm ? "/api/v1/enrollments/confirm" : "/api/v1/enrollments") { Content = JsonContent.Create(body) };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", who);
            req.Headers.Add("Idempotency-Key", key); req.Headers.Add("X-Action-Reason", "essai laboratoire"); return req;
        }
        var publicEnrollmentBody = new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = new[] { new { fromPort = 1, toPort = 2 } } };
        Check((await linkedClient.SendAsync(Enrollment(auditor, publicEnrollmentBody))).StatusCode == HttpStatusCode.Forbidden, "enrôlement interdit à l'auditeur");
        Check((await linkedClient.SendAsync(Plan(null, Guid.NewGuid().ToString("D"), planInput))).StatusCode == HttpStatusCode.Unauthorized, "planification sans identité refusée");
        Check((await linkedClient.SendAsync(Plan(auditor, Guid.NewGuid().ToString("D"), planInput))).StatusCode == HttpStatusCode.Forbidden, "planification refusée à l'auditeur");
        Check((await linkedClient.SendAsync(Plan(admin, "bad", planInput))).StatusCode == HttpStatusCode.BadRequest, "clé invalide refusée");
        Check((await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), new { providerId = "quic", protocol = "quic", layer = "L3", routes = Array.Empty<string>(), dnsSuffixes = Array.Empty<string>(), organization = "org-other" }))).StatusCode == HttpStatusCode.BadRequest, "organisation fournie par le client refusée");
        using (var duplicatePlan = Plan(admin, Guid.NewGuid().ToString("D"), planInput)) {
            duplicatePlan.Content = new StringContent("""{"providerId":"quic","protocol":"quic","Protocol":"wireguard","layer":"L3","routes":[],"dnsSuffixes":[]}""", System.Text.Encoding.UTF8, "application/json");
            Check((await linkedClient.SendAsync(duplicatePlan)).StatusCode == HttpStatusCode.BadRequest, "protocole ambigu refusé");
        }
        HttpRequestMessage Connect(string? who, string key, object body) {
            var req = Plan(who, key, body); req.RequestUri = new Uri("/api/v1/engine/providers/connect", UriKind.Relative); return req;
        }
        Check((await linkedClient.SendAsync(Connect(null, Guid.NewGuid().ToString("D"), planInput))).StatusCode == HttpStatusCode.Unauthorized, "connexion sans identité refusée");
        Check((await linkedClient.SendAsync(Connect(auditor, Guid.NewGuid().ToString("D"), planInput))).StatusCode == HttpStatusCode.Forbidden, "connexion interdite à l'auditeur");
        var targetedPlan = new { providerId = "quic", protocol = "quic", layer = "L3", routes = Array.Empty<string>(), dnsSuffixes = Array.Empty<string>(), target = new { hubId = "hub-a", portId = 1, generation = targetGeneration } };
        var postsBeforeTarget = Volatile.Read(ref providerPlanPosts);
        using var correlatedRequest = Plan(admin, targetedPlanKey, targetedPlan);
        var spoofedCorrelation = new string('f', 32);
        correlatedRequest.Headers.Add("X-Correlation-ID", spoofedCorrelation);
        using var correlatedResponse = await linkedClient.SendAsync(correlatedRequest);
        Check(correlatedResponse.StatusCode == HttpStatusCode.ServiceUnavailable, "plan avec contexte transmis au moteur double");
        var responseCorrelation = correlatedResponse.Headers.GetValues("X-Correlation-ID").Single();
        Check(responseCorrelation == lastPlanCorrelation && responseCorrelation != spoofedCorrelation, "corrélation serveur transmise sans accepter le header client");
        using (var correlationReader = new StreamReader(new FileStream(engineAudit, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))) {
            var correlatedAudit = (await correlationReader.ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => System.Text.Json.JsonSerializer.Deserialize<AuditEvent>(line)!);
            Check(correlatedAudit.Count(e => e.CorrelationId == responseCorrelation && e.Action == "engine.provider.plan" && e.Result is "intent" or "engine_refused_unavailable") == 2, "corrélation exacte intention et résultat audit");
        }
        Check((await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), new { targetedPlan.providerId, targetedPlan.protocol, targetedPlan.layer, targetedPlan.routes, targetedPlan.dnsSuffixes, targetedPlan.target, correlationId = spoofedCorrelation }))).StatusCode == HttpStatusCode.BadRequest, "corrélation JSON publique refusée");
        Check(Volatile.Read(ref providerPlanPosts) == postsBeforeTarget + 1, "POST interne effectivement envoyé");
        fakePlanCandidate = true;
        var fakeCandidate = await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), targetedPlan));
        Check(fakeCandidate.StatusCode == HttpStatusCode.ServiceUnavailable && !(await fakeCandidate.Content.ReadAsStringAsync()).Contains("candidate"), "candidat incohérent interdit");
        fakePlanCandidate = false;
        fakePlanMalformed503 = true;
        Check((await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), targetedPlan))).StatusCode == HttpStatusCode.ServiceUnavailable, "réponse 503 incohérente échoue fermée");
        fakePlanMalformed503 = false;
        using (var inconsistentReader = new StreamReader(new FileStream(engineAudit, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))) {
            Check((await inconsistentReader.ReadToEndAsync()).Contains("engine_response_untrusted"), "réponse incohérente auditée");
        }
        var beforeAmbiguous = Volatile.Read(ref providerPlanPosts);
        duplicateEffectiveProperty = true;
        Check((await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), targetedPlan))).StatusCode == HttpStatusCode.ServiceUnavailable, "session JSON ambiguë refusée");
        duplicateEffectiveProperty = false; duplicateL3Property = true;
        Check((await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), targetedPlan))).StatusCode == HttpStatusCode.ServiceUnavailable, "droits JSON ambigus refusés");
        duplicateL3Property = false;
        Check(Volatile.Read(ref providerPlanPosts) == beforeAmbiguous, "aucun POST après réponse ambiguë");
        var beforeBadTarget = Volatile.Read(ref providerPlanPosts);
        var wrongTarget = new { targetedPlan.providerId, targetedPlan.protocol, targetedPlan.layer, targetedPlan.routes, targetedPlan.dnsSuffixes, target = new { hubId = "hub-a", portId = 1, generation = new string('b', 32) } };
        Check((await linkedClient.SendAsync(Plan(admin, Guid.NewGuid().ToString("D"), wrongTarget))).StatusCode == HttpStatusCode.ServiceUnavailable && Volatile.Read(ref providerPlanPosts) == beforeBadTarget, "génération divergente ne transmet rien");
        using (var duplicateTarget = Plan(admin, Guid.NewGuid().ToString("D"), targetedPlan)) {
            duplicateTarget.Content = new StringContent("""{"providerId":"quic","protocol":"quic","layer":"L3","routes":[],"dnsSuffixes":[],"target":{"hubId":"hub-a","portId":1,"generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}""", System.Text.Encoding.UTF8, "application/json");
            Check((await linkedClient.SendAsync(duplicateTarget)).StatusCode == HttpStatusCode.BadRequest, "cible ambiguë refusée");
        }
        var requestCountBeforePlan = Volatile.Read(ref engineRequests);
        var unavailableConnect = await linkedClient.SendAsync(Connect(admin, connectKey, planInput));
        var connectBody = await unavailableConnect.Content.ReadAsStringAsync();
        Check(unavailableConnect.StatusCode == HttpStatusCode.ServiceUnavailable && connectBody.Contains("\"provider_activation_unavailable\"") && connectBody.Contains("\"fallback\":false") && !connectBody.Contains("connected"), "connexion sans activation ni fallback");
        Check((await linkedClient.SendAsync(Connect(admin, connectKey, planInput))).StatusCode == HttpStatusCode.ServiceUnavailable, "rejeu identique de connexion");
        Check((await linkedClient.SendAsync(Plan(admin, connectKey, planInput))).StatusCode == HttpStatusCode.Conflict, "clé de connexion interdite pour planifier");
        var unavailablePlan = await linkedClient.SendAsync(Plan(admin, planKey, planInput));
        var unavailableBody = await unavailablePlan.Content.ReadAsStringAsync();
        Check(unavailablePlan.StatusCode == HttpStatusCode.ServiceUnavailable && unavailableBody.Contains("\"result\":\"unavailable\"") && unavailableBody.Contains("\"organization\":\"org-lab\"") && unavailableBody.Contains("\"fallback\":false") && !unavailableBody.Contains("ready"), "absence des droits et du planificateur ferme la planification");
        Check((await linkedClient.SendAsync(Plan(admin, planKey, planInput))).StatusCode == HttpStatusCode.ServiceUnavailable, "rejeu identique reste indisponible");
        Check((await linkedClient.SendAsync(Plan(admin, planKey, new { providerId = "other", protocol = "quic", layer = "L3", routes = new[] { "10.1.0.0/16" }, dnsSuffixes = Array.Empty<string>() }))).StatusCode == HttpStatusCode.Conflict, "rejeu divergent refusé");
        Check((await linkedClient.SendAsync(Create(admin, planKey, new { id = "plan-key-collision", name = "test" }))).StatusCode == HttpStatusCode.Conflict, "clé de planification interdite pour une mutation de hub");
        Check(Volatile.Read(ref engineRequests) == requestCountBeforePlan, "aucun appel moteur ou effet sur les sessions");
        using (var planReader = new StreamReader(new FileStream(engineAudit, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))) {
            var planAudit = await planReader.ReadToEndAsync();
            Check(planAudit.Contains("engine.provider.plan") && planAudit.Contains("unavailable") && planAudit.Contains("replay_conflict") && !planAudit.Contains("planification de laboratoire") && !planAudit.Contains("10.1.0.0/16"), "audit durable sans motif ou routes en clair");
        }
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = new string('0', 64), certificateDerBase64 = certBase64, acl = new[] { new { fromPort = 1, toPort = 2 } } }))).StatusCode == HttpStatusCode.BadRequest, "empreinte divergente refusée");
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = Array.Empty<object>(), organization = "autre" }))).StatusCode == HttpStatusCode.BadRequest, "organisation injectée refusée");
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64 }))).StatusCode == HttpStatusCode.BadRequest, "champ ACL absent refusé");
        var pfx = Convert.ToBase64String(cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx));
        try { using var bad = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(pfx)); throw new InvalidOperationException("PFX accepté par le chargeur DER"); }
        catch (System.Security.Cryptography.CryptographicException) { }
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = pfx, acl = new[] { new { fromPort = 1, toPort = 2 } } }))).StatusCode == HttpStatusCode.BadRequest, "PFX refusé à l'enrôlement");
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 0, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = new[] { new { fromPort = 1, toPort = 2 } } }))).StatusCode == HttpStatusCode.BadRequest, "VLAN zéro refusé avant le moteur");
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 4095, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = new[] { new { fromPort = 1, toPort = 2 } } }))).StatusCode == HttpStatusCode.BadRequest, "VLAN réservé refusé avant le moteur");
        using (var list = new HttpRequestMessage(HttpMethod.Get, "/api/v1/enrollments")) {
            list.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            Check((await linkedClient.SendAsync(list)).StatusCode == HttpStatusCode.OK, "liste initiale accessible");
        }
        Check((await linkedClient.GetAsync("/api/v1/enrollments")).StatusCode == HttpStatusCode.Unauthorized, "liste refusée sans authentification");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"requested","revision":2}""";
        var enrolled = await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody));
        Check(enrolled.StatusCode == HttpStatusCode.OK && (await enrolled.Content.ReadAsStringAsync()).Contains("requested"), "demande moteur sans application présumée");
        Check((await linkedClient.SendAsync(Enrollment(admin, new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-b", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = new[] { new { fromPort = 1, toPort = 2 } } }))).StatusCode == HttpStatusCode.Conflict && enrollmentCalls == 1, "anti-rejeu avant transfert");
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody))).StatusCode == HttpStatusCode.OK && enrollmentCalls == 2, "reprise moteur idempotente");
        Check((await linkedClient.SendAsync(Enrollment(auditor, publicEnrollmentBody, confirm:true))).StatusCode == HttpStatusCode.Forbidden, "confirmation refusée à l'auditeur");
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody, Guid.NewGuid().ToString(), true))).StatusCode == HttpStatusCode.Conflict, "confirmation sans intention initiale refusée");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"applied","revision":2}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody, confirm:true))).StatusCode == HttpStatusCode.ServiceUnavailable, "confirmation sans nouvelle révision refusée");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"applied","revision":3}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody))).StatusCode == HttpStatusCode.ServiceUnavailable, "création ne peut déclarer la politique appliquée");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"requested","revision":2,"Revision":3}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody))).StatusCode == HttpStatusCode.ServiceUnavailable, "réponse moteur ambiguë refusée");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"applied","revision":3}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody, confirm:true))).StatusCode == HttpStatusCode.OK, "confirmation moteur appliquée");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"requested","revision":2}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody))).StatusCode == HttpStatusCode.OK, "rejeu de demande accepté sans effacer la confirmation");
        using (var list = new HttpRequestMessage(HttpMethod.Get, "/api/v1/enrollments")) {
            list.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
            var body = await (await linkedClient.SendAsync(list)).Content.ReadAsStringAsync();
            Check(body.Contains("\"clientId\":\"client-a\"") && body.Contains("\"lastConfirmedState\":\"applied\"") && body.Contains("\"portSession\":\"connected\"") && body.Contains("\"clientSession\":\"connected\"") && !body.Contains(certBase64) && !body.Contains(thumb), "auditeur : identité et génération concordantes sans exposition du certificat");
        }
        async Task<string> AuditorList() {
            using var list = new HttpRequestMessage(HttpMethod.Get, "/api/v1/enrollments");
            list.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
            return await (await linkedClient.SendAsync(list)).Content.ReadAsStringAsync();
        }
        effectiveThumbprint = new string('f', 64);
        var mismatched = await AuditorList();
        Check(mismatched.Contains("\"portSession\":\"connected\"") && mismatched.Contains("\"clientSession\":\"not_observed\""), "certificat différent : port seul");
        effectiveThumbprint = thumb; effectiveGeneration = new string('b', 32);
        Check((await AuditorList()).Contains("\"clientSession\":\"unavailable\""), "génération périmée refusée");
        effectiveGeneration = targetGeneration; effectiveThumbprint = null;
        Check((await AuditorList()).Contains("\"clientSession\":\"unavailable\""), "identité absente non attribuée");
        effectiveThumbprint = new string('A', 64);
        Check((await AuditorList()).Contains("\"clientSession\":\"unavailable\""), "empreinte moteur non canonique refusée");
        effectiveThumbprint = thumb; effectiveOrganization = "org-other";
        Check((await AuditorList()).Contains("\"clientSession\":\"unavailable\""), "identité inter-organisation refusée");
        effectiveOrganization = "org-lab";
        engineStatus = "503 Service Unavailable";
        using (var list = new HttpRequestMessage(HttpMethod.Get, "/api/v1/enrollments")) {
            list.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
            var body = await (await linkedClient.SendAsync(list)).Content.ReadAsStringAsync();
            Check(body.Contains("\"engineState\":\"unavailable\"") && body.Contains("\"portSession\":\"unavailable\"") && body.Contains("\"clientSession\":\"unavailable\"") && body.Contains("\"lastConfirmedState\":\"applied\""), "moteur absent : historique conservé et session indisponible");
        }
        engineStatus = "200 OK";
        enrollmentStatus = "409 Conflict";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody, confirm:true))).StatusCode == HttpStatusCode.Conflict, "politique non appliquée reste en attente");
        enrollmentStatus = "200 OK";
        var emptyAcl = new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = Array.Empty<object>() };
        var isolatedKey = Guid.NewGuid().ToString();
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"requested","revision":0}""";
        enrollmentStatus = "202 Accepted";
        var isolated = await linkedClient.SendAsync(Enrollment(admin, emptyAcl, isolatedKey));
        Check((int)isolated.StatusCode == 202 && (await isolated.Content.ReadAsStringAsync()).Contains("requested"), "proposition ACL vide transmise au moteur");
        enrollmentStatus = "409 Conflict";
        Check((await linkedClient.SendAsync(Enrollment(admin, emptyAcl, isolatedKey))).StatusCode == HttpStatusCode.Conflict, "refus moteur simulé pour hub non vide transmis");
        enrollmentStatus = "200 OK";
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"applied","revision":3}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, emptyAcl, isolatedKey))).StatusCode == HttpStatusCode.ServiceUnavailable, "proposition ACL vide ne peut se déclarer appliquée");
        Check((await linkedClient.SendAsync(Enrollment(admin, emptyAcl, isolatedKey, true))).StatusCode == HttpStatusCode.OK, "application seulement après confirmation moteur");
        var caRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=LAB-CA", certKey, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension(true, false, 0, true));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        var caPublic = Convert.ToBase64String(ca.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Cert));
        HttpRequestMessage ValidateCa(string who, string value) { var r = new HttpRequestMessage(HttpMethod.Post, "/api/v1/enrollments/validate-ca") { Content = JsonContent.Create(new { certificateDerBase64 = value }) }; r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", who); return r; }
        Check((await linkedClient.SendAsync(ValidateCa(admin, caPublic))).StatusCode == HttpStatusCode.OK, "CA publique acceptée");
        Check((await linkedClient.SendAsync(ValidateCa(admin, certBase64))).StatusCode == HttpStatusCode.BadRequest, "certificat non CA refusé");
        Check((await linkedClient.SendAsync(ValidateCa(admin, Convert.ToBase64String(ca.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx))))).StatusCode == HttpStatusCode.BadRequest, "PFX CA refusé");
        Check((await linkedClient.SendAsync(ValidateCa(auditor, caPublic))).StatusCode == HttpStatusCode.Forbidden, "CA refusée à l'auditeur");
        using var auditReader = new StreamReader(new FileStream(engineAudit, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
        using (var malformedCa = new HttpRequestMessage(HttpMethod.Post, "/api/v1/enrollments/validate-ca") { Content = new StringContent("{", System.Text.Encoding.UTF8, "application/json") }) {
            malformedCa.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
            Check((await linkedClient.SendAsync(malformedCa)).StatusCode == HttpStatusCode.BadRequest, "JSON CA invalide refusé");
        }
        var caAudit = await auditReader.ReadToEndAsync();
        Check(caAudit.Contains("\"Action\":\"enrollment.ca.validate\"") && caAudit.Contains("\"Result\":\"attempt\"") && caAudit.Contains("\"Result\":\"valid\"") && caAudit.Contains("\"Result\":\"invalid_certificate\"") && caAudit.Contains("\"Result\":\"forbidden\"") && caAudit.Contains("\"Result\":\"invalid_json\""), "audit de validation CA borné");
        Check(!caAudit.Contains(caPublic) && !caAudit.Contains(certBase64) && !caAudit.Contains(admin) && !caAudit.Contains(auditor), "aucun certificat ou jeton dans audit CA");
        var poisonPath = path + ".poison";
        using (var poisonState = new LabState(poisonPath)) {
            var poisonField = typeof(LabState).GetField("poisoned", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
            var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
            context.Items["principal"] = new Principal("lab-admin", "admin", "org-lab"); context.Items["correlation"] = "test";
            context.Request.ContentType = "application/json";
            context.Request.Body = new PoisonOnReadStream(System.Text.Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(new { certificateDerBase64 = caPublic })), () => poisonField.SetValue(poisonState, true));
            var failed = await ControlApi.ValidateCa(context, poisonState);
            Check((failed as Microsoft.AspNetCore.Http.IStatusCodeHttpResult)?.StatusCode == 503, "audit résultat indisponible interdit la réponse CA");
        }
        File.Delete(poisonPath);
        auditReader.Dispose();
        enrollmentStatus = "202 Accepted";
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"requested","revision":0}""";
        var pending = await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody));
        Check((int)pending.StatusCode == 202 && (await pending.Content.ReadAsStringAsync()).Contains("requested"), "202 conserve l'état demandé");
        enrollmentBody = """{"mode":"LAB_ONLY","organization":"org-lab","clientId":"client-a","state":"applied","revision":3}""";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody))).StatusCode == HttpStatusCode.ServiceUnavailable, "202 appliqué incohérent refusé");
        enrollmentStatus = "404 Not Found";
        Check((await linkedClient.SendAsync(Enrollment(admin, publicEnrollmentBody))).StatusCode == HttpStatusCode.ServiceUnavailable, "endpoint absent signalé indisponible");
        enrollmentStatus = "200 OK";
        linkedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
        var auditorCapabilities = await linkedClient.GetStringAsync("/api/v1/capabilities");
        Check(auditorCapabilities.Contains("\"role\":\"auditor\"") && auditorCapabilities.Contains("\"observe\"") && !auditorCapabilities.Contains("engine.session.disconnect") && auditorCapabilities.Contains("\"engineControlConfigured\":true"), "permissions auditeur et configuration distinctes");
        Check((await linkedClient.GetAsync("/api/v1/engine/session-targets")).StatusCode == HttpStatusCode.Forbidden, "cibles refusées à l'auditeur");
        var deny = new HttpRequestMessage(HttpMethod.Post, "/api/v1/engine/sessions/disconnect") { Content = JsonContent.Create(new { hubId = "hub-a", portId = 1, generation = new string('a', 32) }) };
        deny.Headers.Add("Idempotency-Key", "391a568f-bec0-4924-badd-94c5fa0b8caa"); deny.Headers.Add("X-Action-Reason", "test lab");
        Check((await linkedClient.SendAsync(deny)).StatusCode == HttpStatusCode.Forbidden, "déconnexion refusée à l'auditeur");
        linkedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", admin);
        var adminCapabilities = await linkedClient.GetStringAsync("/api/v1/capabilities");
        Check(adminCapabilities.Contains("\"role\":\"admin\"") && adminCapabilities.Contains("engine.session.disconnect") && adminCapabilities.Contains("\"organization\":\"org-lab\""), "permissions administrateur liées à son organisation");
        Check((await linkedClient.GetStringAsync("/api/v1/engine/session-targets")).Contains(new string('a', 32)), "cibles visibles à l'administrateur");
        var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/engine/sessions/disconnect") { Content = JsonContent.Create(new { hubId = "hub-a", portId = 1, generation = new string('a', 32),reason="Déconnexion de contrôle — motif utilisateur" }) };
        request.Headers.Add("Idempotency-Key", "391a568f-bec0-4924-badd-94c5fa0b8caa");
        Check((await linkedClient.SendAsync(request)).StatusCode == HttpStatusCode.OK, "déconnexion transmise au moteur");
        linkedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
        var observed = await linkedClient.GetStringAsync("/api/v1/engine/status");
        Check(observed.Contains("hub-a") && observed.Contains("connected") && observed.Contains("\"received\":\"2\""), "restitution de l'observation via API");
        var inventory = await linkedClient.GetStringAsync("/api/v1/engine/providers");
        Check(inventory.Contains("\"quicObservedSessions\":1") && inventory.Contains("\"fallback\":false") && inventory.Contains("\"unsupported\"") && !inventory.Contains("connected"), "inventaire authentifié sans état connecté");
        var postsBeforeWeb = Volatile.Read(ref enginePosts);
        var readsBeforeWeb = Volatile.Read(ref planningReads);
        var node = new System.Diagnostics.ProcessStartInfo("node") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        node.ArgumentList.Add("--experimental-transform-types");
        node.ArgumentList.Add(Path.GetFullPath("server/web/tests/inventory-integration.mjs"));
        node.Environment["KVP_TEST_API"] = linkedClient.BaseAddress!.ToString();
        node.Environment["KVP_TEST_TOKEN"] = admin;
        node.Environment["KVP_TEST_AUDITOR"] = auditor;
        node.Environment["KVP_TEST_ORIGIN"] = webOrigin;
        using (var web = System.Diagnostics.Process.Start(node) ?? throw new Exception("Node indisponible")) {
            var output = web.StandardOutput.ReadToEndAsync(); var error = web.StandardError.ReadToEndAsync();
            using var webDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try { await web.WaitForExitAsync(webDeadline.Token); }
            catch (OperationCanceledException) { web.Kill(entireProcessTree: true); throw; }
            Check(web.ExitCode == 0, "Web → API → moteur double : " + await error);
            Console.WriteLine(await output);
        }
        Check(Volatile.Read(ref enginePosts) == postsBeforeWeb, "parcours Web : aucun POST au moteur");
        Check(Volatile.Read(ref planningReads) > readsBeforeWeb, "parcours Web : lecture authentifiée du double moteur");
        linkedClient.DefaultRequestHeaders.Authorization = null;
        Check((await linkedClient.GetAsync("/api/v1/engine/providers")).StatusCode == HttpStatusCode.Unauthorized, "inventaire sans authentification refusé");
        linkedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
        var originalProviders = providerBody;
        foreach (var invalidProviders in new[] {
            originalProviders.Replace("org-lab", "org-other"),
            originalProviders.Replace("\"fallback\":false", "\"fallback\":true"),
            originalProviders.Replace("\"state\":\"unavailable\"", "\"state\":\"connected\""),
            originalProviders.Replace("\"id\":\"sstp\"", "\"id\":\"ikev2\""),
            originalProviders.Replace("\"id\":\"sstp\",\"state\":\"unsupported\",\"l2\":false", "\"id\":\"sstp\",\"state\":\"unsupported\",\"l2\":true"),
            originalProviders.Replace("\"fallback\":false", "\"fallback\":false,\"fallback\":false"),
            originalProviders.Replace("\"fallback\":false", "\"fallback\":false,\"Fallback\":true"),
            originalProviders.Replace("\"quicObservedSessions\":1", "\"quicObservedSessions\":999") }) {
            providerBody = invalidProviders;
            Check((await linkedClient.GetAsync("/api/v1/engine/providers")).StatusCode == HttpStatusCode.ServiceUnavailable, "inventaire moteur incohérent refusé");
        }
        providerBody = originalProviders;
        Check((await linkedClient.GetStringAsync("/api/v1/sessions")).Contains("hub-a"), "sessions observées via API");
        var hubsObserved = await linkedClient.GetStringAsync("/api/v1/engine/hubs");
        var portsObserved = await linkedClient.GetStringAsync("/api/v1/engine/ports");
        var counts = await linkedClient.GetStringAsync("/api/v1/engine/statistics");
        Check(hubsObserved.Contains("hub-a") && hubsObserved.Contains("org-lab") && hubsObserved.Contains("engine"), "hubs observés et source");
        Check(portsObserved.Contains("hub-a") && portsObserved.Contains("connected"), "ports observés");
        Check(counts.Contains("\"hubs\":1") && counts.Contains("\"ports\":1") && counts.Contains("\"connectedPorts\":1") && counts.Contains("\"sessions\":1") && counts.Contains("engine_snapshot"), "comptes de l'instantané");
        var originalBody = engineBody;
        engineBody = engineBody.Replace("org-lab", "org-other");
        var isolatedList = await linkedClient.GetStringAsync("/api/v1/enrollments");
        Check(isolatedList.Contains("\"portSession\":\"unavailable\"") && !isolatedList.Contains("\"portSession\":\"connected\""), "instantané d'une autre organisation refusé pour la liste");
        foreach (var route in new[] { "/api/v1/engine/hubs", "/api/v1/engine/ports", "/api/v1/engine/statistics", "/api/v1/sessions" })
            Check((await linkedClient.GetAsync(route)).StatusCode == HttpStatusCode.ServiceUnavailable, "réponse inter-organisation: " + route);
        engineBody = originalBody.Replace("\"received\":\"2\"", "\"received\":\"02\"");
        Check((await linkedClient.GetAsync("/api/v1/engine/status")).StatusCode == HttpStatusCode.ServiceUnavailable, "compteur non canonique refusé");
        engineBody = originalBody.Replace("\"rateLimited\":\"0\"", "\"rateLimited\":\"2\"");
        Check((await linkedClient.GetAsync("/api/v1/engine/status")).StatusCode == HttpStatusCode.ServiceUnavailable, "sous-compteur incohérent refusé");
        engineBody = originalBody.Replace("\"macFlaps\":\"0\"", "\"macFlaps\":\"2\"");
        Check((await linkedClient.GetAsync("/api/v1/engine/statistics")).StatusCode == HttpStatusCode.ServiceUnavailable, "flapping incohérent refusé");
        engineBody = originalBody.Replace("\"version\":2", "\"version\":1");
        Check((await linkedClient.GetAsync("/api/v1/engine/status")).StatusCode == HttpStatusCode.ServiceUnavailable, "ancienne version refusée");
        engineBody = originalBody;
        engineStatus = "403 Forbidden";
        foreach (var route in new[] { "/api/v1/engine/hubs", "/api/v1/engine/ports", "/api/v1/engine/statistics", "/api/v1/sessions" })
            Check((await linkedClient.GetAsync(route)).StatusCode == HttpStatusCode.ServiceUnavailable, "lecture moteur indisponible: " + route);
        Check((await linkedClient.GetAsync("/api/v1/engine/status")).StatusCode == HttpStatusCode.ServiceUnavailable, "refus moteur sans faux état");
        Check(await L3(admin, planningEvidencePath) == HttpStatusCode.ServiceUnavailable, "preuves indisponibles si moteur refuse");
        engineStatus = "200 OK";
    }
    finally
    {
        await linkedApi.StopAsync(); await linkedApi.DisposeAsync();
    }
    var restartedApi = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", engineAudit, 0, enginePort, engineToken, controlToken));
    try {
        await restartedApi.StartAsync();
        using var restartedClient = new HttpClient { BaseAddress = new Uri(restartedApi.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
        restartedClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
        var restartedList = await restartedClient.GetStringAsync("/api/v1/enrollments");
        Check(restartedList.Contains("\"clientId\":\"client-a\"") && restartedList.Contains("\"lastConfirmedState\":\"applied\"") && restartedList.Contains("\"portSession\":\"connected\"") && !restartedList.Contains(certBase64), "confirmation conservée après rejeu et redémarrage de l'API");
        restartedClient.DefaultRequestHeaders.Authorization = null;
        using (var restartConnect = Plan(admin, connectKey, planInput)) {
            restartConnect.RequestUri = new Uri("/api/v1/engine/providers/connect", UriKind.Relative);
            Check((await restartedClient.SendAsync(restartConnect)).StatusCode == HttpStatusCode.ServiceUnavailable, "rejeu connexion après redémarrage");
        }
        using (var changedConnect = Plan(admin, connectKey, new { providerId = "other", protocol = "wireguard", layer = "L3", routes = Array.Empty<string>(), dnsSuffixes = Array.Empty<string>() })) {
            changedConnect.RequestUri = new Uri("/api/v1/engine/providers/connect", UriKind.Relative);
            Check((await restartedClient.SendAsync(changedConnect)).StatusCode == HttpStatusCode.Conflict, "rejeu connexion divergent refusé après redémarrage");
        }
        Check((await restartedClient.SendAsync(Plan(admin, connectKey, planInput))).StatusCode == HttpStatusCode.Conflict, "collision entre actions après redémarrage");
        var restartTarget = new { providerId = "quic", protocol = "quic", layer = "L3", routes = Array.Empty<string>(), dnsSuffixes = Array.Empty<string>(), target = new { hubId = "hub-a", portId = 1, generation = targetGeneration } };
        var restartChanged = new { restartTarget.providerId, restartTarget.protocol, restartTarget.layer, restartTarget.routes, restartTarget.dnsSuffixes, target = new { hubId = "hub-a", portId = 1, generation = new string('b', 32) } };
        Check((await restartedClient.SendAsync(Plan(admin, targetedPlanKey, restartTarget))).StatusCode == HttpStatusCode.ServiceUnavailable, "plan ciblé identique après redémarrage");
        Check((await restartedClient.SendAsync(Plan(admin, targetedPlanKey, restartChanged))).StatusCode == HttpStatusCode.Conflict, "cible modifiée après redémarrage refusée");
        Check((await restartedClient.SendAsync(Plan(admin, planKey, planInput))).StatusCode == HttpStatusCode.ServiceUnavailable, "rejeu identique après redémarrage");
        Check((await restartedClient.SendAsync(Plan(admin, planKey, new { providerId = "other", protocol = "quic", layer = "L3", routes = new[] { "10.1.0.0/16" }, dnsSuffixes = Array.Empty<string>() }))).StatusCode == HttpStatusCode.Conflict, "rejeu divergent refusé après redémarrage");
    } finally {
        await restartedApi.StopAsync(); await restartedApi.DisposeAsync();
        if (File.Exists(engineAudit)) File.Delete(engineAudit);
    }

    var validBody = engineBody;
    engineBody = engineBody.Replace("\"sessions\":[{\"hubId\":\"hub-a\",\"portId\":1,\"state\":\"connected\"}]", "\"sessions\":[]");
    Check(await engine.Read("org-lab", default) is null, "port connecté sans session refusé");
    engineBody = validBody.Replace("org-lab", "autre");

    Check(await engine.Read("org-lab", default) is null, "réponse inter-organisation refusée");

    engineBody = engineBody.Replace("autre", "org-lab").Replace("\"version\":2", "\"version\":3");

    Check(await engine.Read("org-lab", default) is null, "version inconnue refusée");

    engineStatus = "403 Forbidden";

    Check(await engine.Read("org-lab", default) is null, "refus moteur indisponible");

}

engineStop.Cancel(); listener.Stop(); await engineTask;

var app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", path, 0));

var disposed = false;

try

{

    await app.StartAsync();

    var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;

    using var client = new HttpClient { BaseAddress = new Uri(addresses.Addresses.Single()) };

    Check((await client.GetAsync("/api/v1/health")).StatusCode == HttpStatusCode.Unauthorized, "accès anonyme");
    Check((await client.GetAsync("/api/v1/capabilities")).StatusCode == HttpStatusCode.Unauthorized, "permissions non accessibles anonymement");
    foreach (var route in new[] { "/api/v1/engine/hubs", "/api/v1/engine/ports", "/api/v1/engine/statistics", "/api/v1/sessions" })
        Check((await client.GetAsync(route)).StatusCode == HttpStatusCode.Unauthorized, "observation anonyme refusée: " + route);

    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", admin);
    var noEngineCapabilities = await client.GetStringAsync("/api/v1/capabilities");
    Check(noEngineCapabilities.Contains("\"engineReadConfigured\":false") && noEngineCapabilities.Contains("\"engineControlConfigured\":false") && noEngineCapabilities.Contains("engine.hub.create"), "droit et absence de configuration distincts");

    var health = await (await client.GetAsync("/api/v1/health")).Content.ReadAsStringAsync();

    Check(health.Contains("LAB_ONLY") && health.Contains("unavailable"), "état moteur");
    Check((await client.GetAsync("/api/v1/engine/status")).StatusCode == HttpStatusCode.ServiceUnavailable, "instantané indisponible");
    Check((await client.GetAsync("/api/v1/sessions")).StatusCode == HttpStatusCode.ServiceUnavailable, "sessions indisponibles");
    var noEngineEnrollment = new HttpRequestMessage(HttpMethod.Post, "/api/v1/enrollments") { Content = JsonContent.Create(new { hubId = "hub-a", portId = 1, vlanId = 1, clientId = "client-a", mac = "02:00:00:00:00:01", certificateThumbprint = thumb, certificateDerBase64 = certBase64, acl = new[] { new { fromPort = 1, toPort = 2 } } }) };
    noEngineEnrollment.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
    noEngineEnrollment.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString()); noEngineEnrollment.Headers.Add("X-Action-Reason", "essai laboratoire");
    Check((await client.SendAsync(noEngineEnrollment)).StatusCode == HttpStatusCode.ServiceUnavailable, "enrôlement indisponible sans moteur");


    static HttpRequestMessage CreateEngine(string token, object body, bool delete = false)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, delete ? "/api/v1/engine/hubs/delete" : "/api/v1/engine/hubs") { Content = JsonContent.Create(body) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        request.Headers.Add("X-Action-Reason", "test de laboratoire");
        return request;
    }
    Check((await client.SendAsync(CreateEngine(auditor, new { id = "engine-a", name = "Hub" }))).StatusCode == HttpStatusCode.Forbidden, "commande moteur interdite à l’auditeur");
    Check((await client.SendAsync(CreateEngine(admin, new { id = "engine-a", name = "Hub", organization = "autre" }))).StatusCode == HttpStatusCode.BadRequest, "injection organisation de la commande refusée");
    Check((await client.SendAsync(CreateEngine(admin, new { id = "engine-a", name = "Hub" }))).StatusCode == HttpStatusCode.ServiceUnavailable, "commande indisponible sans contrôle moteur");

    Check((await client.SendAsync(CreateEngine(auditor, new { id = "engine-a", name = "engine-a" }, true))).StatusCode == HttpStatusCode.Forbidden, "suppression interdite à l’auditeur");
    Check((await client.SendAsync(CreateEngine(admin, new { id = "engine-a", name = "engine-a", organization = "autre" }, true))).StatusCode == HttpStatusCode.BadRequest, "suppression : organisation injectée refusée");
    Check((await client.SendAsync(CreateEngine(admin, new { id = "engine-a", name = "engine-a" }, true))).StatusCode == HttpStatusCode.ServiceUnavailable, "suppression sans moteur indisponible");

    var key = Guid.NewGuid().ToString();

    Check((await client.SendAsync(Create(auditor, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.Forbidden, "rôle auditeur");

    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }, false))).StatusCode == HttpStatusCode.BadRequest, "motif obligatoire");

    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A", organization = "autre" }))).StatusCode == HttpStatusCode.BadRequest, "injection organisation");

    using (var nullBody = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs")

    {

        Content = new StringContent("null", System.Text.Encoding.UTF8, "application/json")

    })

    {

        nullBody.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);

        nullBody.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());

        nullBody.Headers.Add("X-Action-Reason", "test de laboratoire");

        Check((await client.SendAsync(nullBody)).StatusCode == HttpStatusCode.BadRequest, "corps nul refusé");

    }

    using (var textBody = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs")

    {

        Content = new StringContent("id=hub-a", System.Text.Encoding.UTF8, "text/plain")

    })

    {

        textBody.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);

        Check((await client.SendAsync(textBody)).StatusCode == HttpStatusCode.UnsupportedMediaType, "contenu non JSON refusé");

    }

    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.Created, "création");

    Check((await client.GetAsync("/api/v1/hubs/hub-a")).StatusCode == HttpStatusCode.OK, "détail du hub");

    Check((await client.GetAsync("/api/v1/hubs/other")).StatusCode == HttpStatusCode.NotFound, "hub absent");

    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.OK, "idempotence");

    Check((await client.SendAsync(Create(admin, key, new { id = "hub-b", name = "Hub B" }))).StatusCode == HttpStatusCode.Conflict, "anti-rejeu");

    var hubs = await (await client.GetAsync("/api/v1/hubs")).Content.ReadAsStringAsync();

    Check(hubs.Contains("hub-a") && !hubs.Contains("hub-b") && hubs.Contains("org-lab"), "isolation des données");

    var audit = await client.GetStringAsync("/api/v1/audit");

    Check(audit.Contains("forbidden") && audit.Contains("invalid_json") && audit.Contains("invalid_request") &&

        audit.Contains("invalid_content_type") &&

        audit.Contains("accepted") && audit.Contains("idempotent_replay") && audit.Contains("replay_conflict"), "audit");

    Check(!audit.Contains(admin) && !audit.Contains(auditor), "secret dans audit");

    await app.StopAsync();

    await app.DisposeAsync();

    disposed = true;

    app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", path, 0));

    disposed = false;

    await app.StartAsync();

    var afterRestart = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();

    using var client2 = new HttpClient { BaseAddress = new Uri(afterRestart) };

    Check((await client2.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.OK, "idempotence après redémarrage");

    Check((await client2.SendAsync(Create(admin, key, new { id = "hub-b", name = "Hub B" }))).StatusCode == HttpStatusCode.Conflict, "anti-rejeu après redémarrage");

    await app.StopAsync();

    await app.DisposeAsync();

    disposed = true;

    await File.AppendAllTextAsync(path, "{invalid json" + Environment.NewLine);

    try

    {

        ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", path, 0));

        throw new InvalidOperationException("journal corrompu accepté");

    }

    catch (System.Text.Json.JsonException) { }

    Console.WriteLine("LAB_ONLY : tests HTTP authentification, rôle, organisation, idempotence persistante et audit réussis.");

}

finally

{

    if (!disposed)

    {

        await app.StopAsync();

        await app.DisposeAsync();

    }

    if (File.Exists(path)) File.Delete(path);

}

sealed class PoisonOnReadStream(byte[] data, Action poison) : MemoryStream(data)
{
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        poison();
        return base.ReadAsync(buffer, cancellationToken);
    }
}

sealed class MutableClock : TimeProvider
{
    public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => Now;
}

sealed class BoundaryClock(DateTimeOffset boundary) : TimeProvider
{
    private int calls;
    public override DateTimeOffset GetUtcNow() => Interlocked.Increment(ref calls) == 1 ? boundary.AddSeconds(-1) : boundary;
}
