using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;

internal static class AdminHttpsSettingsTests
{
    internal static void Run()
    {
        var network = new AdminHttpsSettings("192.168.50.25", 5090, new string('A', 64), "https://server.fixture.invalid:5090", "172.16.90.0/24");
        var settings = new LabSettings(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            "fixture", Path.Combine(Path.GetTempPath(), "fixture.jsonl"), 5090, WebOrigin:"http://127.0.0.1:5090", DeploymentScope:"PREPRODUCTION_CANDIDATE",
            AllowedWindowsAdminGroupSid:"S-1-5-21-111-222-333-512", AdminHttps:network);
        settings.Validate();
        static void Check(bool value, string name) { if (!value) throw new Exception(name); }
        void Refuse(AdminHttpsSettings candidate)
        {
            try { (settings with { AdminHttps = candidate }).Validate(); }
            catch (InvalidDataException) { return; }
            throw new Exception("Configuration HTTPS dangereuse admise");
        }
        foreach (string address in new[] { "0.0.0.0", "127.0.0.1", "::", "203.0.113.1" }) Refuse(network with { Address = address });
        foreach (string subnet in new[] { "0.0.0.0/0", "::/0", "172.16.90.1/24", "172.16.90.0/33", "203.0.113.0/24" }) Refuse(network with { AllowedClientSubnet = subnet });
        foreach (string origin in new[] { "http://server.fixture.invalid:5090", "https://server.fixture.invalid:5091", "https://user@server.fixture.invalid:5090", "https://server.fixture.invalid:5090/path" }) Refuse(network with { WebOrigin = origin });
        Refuse(network with { CertificateSha256 = "" });
        try { (settings with { AllowedWindowsAdminGroupSid = null }).Validate(); throw new Exception("Groupe absent admis"); }
        catch (InvalidDataException) { }
        var context = new DefaultHttpContext();
        context.Connection.LocalIpAddress = IPAddress.Parse(network.Address); context.Connection.LocalPort = network.Port;
        context.Connection.RemoteIpAddress = IPAddress.Parse("172.16.90.1"); context.Request.Scheme = "https"; context.Request.Host = new HostString("server.fixture.invalid", 5090);
        Check(network.IsListener(context) && network.Allows(context), "MGMT refusé");
        Check(settings.ExpectedWebOrigin(context) == network.WebOrigin, "Origine distante différente");
        context.Connection.RemoteIpAddress = IPAddress.Parse("::ffff:172.16.90.254"); Check(network.Allows(context), "IPv4 mappée refusée");
        context.Connection.RemoteIpAddress = IPAddress.Parse("172.16.91.1"); Check(!network.Allows(context), "Hors MGMT admis");
        context.Connection.RemoteIpAddress = IPAddress.Parse("172.16.90.1"); context.Request.Scheme="http"; Check(!network.Allows(context), "HTTP admis");
        context.Request.Scheme="https"; context.Request.Host = new HostString("foreign.fixture.invalid", 5090); Check(!network.Allows(context), "Host étranger admis");
        context.Connection.LocalIpAddress = IPAddress.Loopback; Check(!network.IsListener(context), "Loopback confondu");
        Check(settings.ExpectedWebOrigin(context) == settings.WebOrigin, "Origine loopback modifiée");
        Console.WriteLine("Administration HTTPS : réseau MGMT, TLS, Host, origine et refus vérifiés sur contextes de fixture.");
    }
}
