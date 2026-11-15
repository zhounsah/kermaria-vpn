using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.ManagedAdapters;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using System.Text.Json;

static void Check(bool result, string name) { if (!result) throw new Exception(name); }
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var now = DateTimeOffset.UtcNow;
X509Certificate2 Make(string cn, string? dns = null, string? ip = null)
{
    var request = new CertificateRequest("CN=" + cn, key, HashAlgorithmName.SHA256);
    if (dns is not null || ip is not null) {
        var san = new SubjectAlternativeNameBuilder();
        if (dns is not null) san.AddDnsName(dns);
        if (ip is not null) san.AddIpAddress(IPAddress.Parse(ip));
        request.CertificateExtensions.Add(san.Build());
    }
    return request.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(2));
}
var settings = new MachineEndpointSettings("LAB_ONLY", "198.18.10.1", 5089, new string('a', 64), new string('b', 64), ServerDnsName: "KVP-MCTRL-LAB.lab.home.bzh");
var lab = new LabSettings("", "", "org-test", "audit", 5088);
settings.Validate(lab);
using var good = Make("else.example.test", "kvp-mctrl-lab.lab.home.bzh");
using var wrong = Make("KVP-MCTRL-LAB.lab.home.bzh", "other.lab.home.bzh");
using var ipOnly = Make("KVP-MCTRL-LAB.lab.home.bzh", ip: "198.18.10.1");
using var cnOnly = Make("KVP-MCTRL-LAB.lab.home.bzh");
using var wildcard = Make("KVP-MCTRL-LAB.lab.home.bzh", "*.lab.home.bzh");
Check(MachineEndpoint.HasServerIdentity(good, settings), "SAN DNS exact refusé");
foreach (var certificate in new[] { wrong, ipOnly, cnOnly, wildcard }) Check(!MachineEndpoint.HasServerIdentity(certificate, settings), "Identité non exacte admise");
var legacy = settings with { ServerDnsName = null };
Check(MachineEndpoint.HasServerIdentity(ipOnly, legacy), "SAN IP legacy refusé");
Check(!MachineEndpoint.HasServerIdentity(good, legacy), "SAN IP absent admis en legacy");
foreach (string invalid in new[] { "198.18.10.1", "*.lab.home.bzh", "localhost", "host.lab.home.bzh.", "-x.lab", "x..lab", "x_.lab", "x.lab/evil", " x.lab", "127.1", "x.123" }) {
    try { (settings with { ServerDnsName = invalid }).Validate(lab); throw new Exception("DNS invalide admis: " + invalid); }
    catch (InvalidOperationException) { }
}
var dir = Path.Combine(AppContext.BaseDirectory, "machine-dns-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
var root = Path.Combine(dir, "managed"); Directory.CreateDirectory(root);
using var state = new LabState(Path.Combine(dir, "audit.jsonl"));
var authority = new ManagedAdapterEndpoint(root, _ => { }, _ => { });
var id = Guid.NewGuid(); authority.Enroll("org-test", "pc-01", id, new string('c', 64), now.AddHours(1), now);
authority.WithEnrollment("org-test", "pc-01", now, (journal, scope) => journal.AcceptConfiguration(new DesiredConfiguration(1, scope, 10, [], [], null, new ManagedPermissions(true, true, false, false, false), null)));
foreach (var (testSettings, expectedHost) in new[] {
    (settings with { Addresses = "198.18.10.1,198.18.20.1" }, "kvp-mctrl-lab.lab.home.bzh"), (legacy, "198.18.10.1") })
{
    var builder = WebApplication.CreateBuilder(); builder.WebHost.UseUrls("http://127.0.0.1:0");
    var app = builder.Build();
    app.Use(async (context, next) => { context.Items["principal"] = new Principal("admin", "admin", "org-test"); context.Items["correlation"] = "test"; await next(); });
    ManagedAdapterAdminEndpoints.Map(app, authority, state, TimeProvider.System, testSettings);
    await app.StartAsync();
    try {
        using var http = new HttpClient { BaseAddress = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
        using var response = await http.GetAsync("/api/v1/managed-adapters/pc-01/enrollment-file");
        Check(response.StatusCode == HttpStatusCode.OK, "Export refusé");
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Check(new Uri(doc.RootElement.GetProperty("endpoint").GetString()!).Host == expectedHost, "URI d'export incorrecte");
    } finally { await app.StopAsync(); await app.DisposeAsync(); }
}
Console.WriteLine("PASS fixtures locales: SAN DNS exact, SAN erroné/IP/CN/wildcard, validation FQDN, legacy IP et export WSS DNS/IP.");
