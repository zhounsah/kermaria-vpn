using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

// Ces essais HTTP utilisent uniquement des jetons et un serveur local de fixture.
// Ils ne constituent pas une authentification Windows ou une preuve Negotiate native.
internal static class WindowsLoginTests
{
    internal static void RunAuthorizationBoundary()
    {
        const string groupSid = "S-1-5-21-111-222-333-512";
        const string otherGroupSid = "S-1-5-21-111-222-334-512";
        const string userSid = "S-1-5-21-111-222-333-1101";
        const string organization = "fixture-org";
        var observed = new List<string>();
        bool MemberOfExpectedGroup(string sid) { observed.Add(sid); return sid == groupSid; }
        static void Check(bool value, string message) { if (!value) throw new InvalidOperationException(message); }

        var admitted = WindowsAdminLogin.AuthorizeFixtureBoundary(true, userSid, groupSid, organization, MemberOfExpectedGroup);
        Check(admitted == new Principal(userSid, "admin", organization), "Identité membre non admise avec rôle et organisation attendus");
        Check(observed.SequenceEqual(new[] { groupSid }), "SID autorisé non transmis exactement au contrôle d'appartenance");

        observed.Clear();
        var denied = WindowsAdminLogin.AuthorizeFixtureBoundary(true, userSid, otherGroupSid, organization, MemberOfExpectedGroup);
        Check(denied is null && observed.SequenceEqual(new[] { otherGroupSid }),
            "Autre domaine accepté ou SID configuré non transmis exactement au contrôle d'appartenance");

        observed.Clear();
        Check(WindowsAdminLogin.AuthorizeFixtureBoundary(false, userSid, groupSid, organization, MemberOfExpectedGroup) is null && observed.Count == 0,
            "Identité non authentifiée admise ou contrôle d'appartenance invoqué");
        foreach (string? missing in new string?[] { null, "" })
        {
            observed.Clear();
            Check(WindowsAdminLogin.AuthorizeFixtureBoundary(true, missing, groupSid, organization, MemberOfExpectedGroup) is null && observed.Count == 0,
                "Identité absente admise ou contrôle d'appartenance invoqué");
        }
        observed.Clear();
        Check(WindowsAdminLogin.AuthorizeFixtureBoundary(true, userSid, "S-1-5-32-544", organization, MemberOfExpectedGroup) is null && observed.Count == 0,
            "Groupe invalide accepté ou contrôle d'appartenance invoqué");
        Console.WriteLine("Frontière Windows : rôle, SID exact et refus vérifiés avec callback de fixture.");
    }

    internal static async Task RunDisabledAsync()
    {
        static void Check(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }

        const string origin = "http://127.0.0.1:5173";
        var root = Path.Combine(Path.GetTempPath(), "kvp-windows-login-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        string Token() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var admin = Token();
        var auditor = Token();
        var settings = new LabSettings(admin, auditor, "fixture-org", Path.Combine(root, "audit.jsonl"), 0,
            WebOrigin: origin, DeploymentScope: "PREPRODUCTION_CANDIDATE");
        const string domainAdmins = "S-1-5-21-111-222-333-512";
        foreach (var invalid in new[] { "", "S-1-5-32-544", "S-1-1-0", "S-1-5-21-111-222-333-513",
            "S-1-5-21-111-222-334-512-1", "S-1-5-21-0111-222-333-512", "S-1-5-21-4294967296-222-333-512",
            "s-1-5-21-111-222-333-512", "S-1-5-21-111-222-333-512 ", "S-1-5-21-111-222-333-512\n" })
        {
            Check(!WindowsAdminLogin.ValidDomainAdminSid(invalid), "SID invalide accepté : " + invalid);
            try { (settings with { AllowedWindowsAdminGroupSid = invalid }).Validate(); }
            catch (InvalidOperationException) { continue; }
            throw new InvalidOperationException("Configuration SID invalide acceptée : " + invalid);
        }
        Check(WindowsAdminLogin.ValidDomainAdminSid(domainAdmins), "SID Admins du domaine valide refusé");
        (settings with { AllowedWindowsAdminGroupSid = domainAdmins }).Validate();
        try { (settings with { DeploymentScope = "LAB_ONLY", AllowedWindowsAdminGroupSid = domainAdmins }).Validate(); throw new Exception("SID Windows accepté hors candidat"); }
        catch (InvalidOperationException) { }
        var forgedPrincipal = new ClaimsPrincipal(new ClaimsIdentity(new[] {
            new Claim(ClaimTypes.Name, "fixture-admin"), new Claim(ClaimTypes.GroupSid, domainAdmins),
            new Claim(ClaimTypes.Role, domainAdmins) }, "fixture"));
        Check(WindowsAdminLogin.Authorize(forgedPrincipal, domainAdmins, "fixture-org") is null,
            "Claims synthétiques acceptés comme identité Windows");
        const string userSid = "S-1-5-21-111-222-333-1001";
        const string otherDomainAdmins = "S-1-5-21-111-222-334-512";
        var seen = "";
        bool Member(string sid) { seen = sid; return sid == domainAdmins; }
        var admitted = WindowsAdminLogin.AuthorizeFixtureBoundary(true, userSid, domainAdmins, "fixture-org", Member);
        Check(admitted is { Name: userSid, Role: "admin", Organization: "fixture-org" } && seen == domainAdmins,
            "Identité membre ou rôle administrateur invalide");
        seen = "";
        Check(WindowsAdminLogin.AuthorizeFixtureBoundary(true, userSid, otherDomainAdmins, "fixture-org", Member) is null && seen == otherDomainAdmins,
            "Mauvais groupe de domaine accepté");
        seen = "";
        Check(WindowsAdminLogin.AuthorizeFixtureBoundary(false, userSid, domainAdmins, "fixture-org", Member) is null && seen == "" &&
            WindowsAdminLogin.AuthorizeFixtureBoundary(true, null, domainAdmins, "fixture-org", Member) is null && seen == "",
            "Identité non authentifiée ou sans SID acceptée");
        var app = ControlApi.Build([], settings);
        try
        {
            await app.StartAsync();
            using var http = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single())
            };

            using (var metadata = await http.GetAsync("/deployment.json")) {
                Check(metadata.StatusCode == HttpStatusCode.OK, "Mode avant connexion indisponible");
                using var body = JsonDocument.Parse(await metadata.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("mode").GetString() == "PREPRODUCTION_CANDIDATE" &&
                    !body.RootElement.GetProperty("windowsAuthentication").GetBoolean(), "Mode ou méthode de connexion inventé");
                Check(body.RootElement.EnumerateObject().Count() == 3, "Métadonnées publiques excessives");
            }
            using (var mutation = await http.PostAsync("/deployment.json", null))
                Check(mutation.StatusCode == HttpStatusCode.MethodNotAllowed, "Métadonnées publiques modifiables");

            foreach (var forged in new[] { false, true })
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin-session/windows-login");
                request.Headers.Add("Origin", origin);
                request.Headers.Add("X-KVPN-Login", "1");
                if (forged)
                {
                    request.Headers.Add("X-Remote-User", "fixture-admin");
                    request.Headers.Add("X-Remote-Groups", "S-1-5-21-111-222-333-512");
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
                }
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == HttpStatusCode.NotFound,
                    "Authentification Windows désactivée : accès inattendu");
                Check(!response.Headers.Contains("Set-Cookie"), "Session créée alors que Windows est désactivé");
            }

            async Task<(string Cookie, string Csrf)> Login(string token)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin-session/login");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.Add("Origin", origin);
                request.Headers.Add("X-KVPN-Login", "1");
                using var response = await http.SendAsync(request);
                Check(response.StatusCode == HttpStatusCode.OK, "Connexion existante indisponible");
                var cookie = response.Headers.GetValues("Set-Cookie").Single();
                Check(cookie.StartsWith("kvpn_admin_session=", StringComparison.Ordinal) &&
                    cookie.Contains("httponly", StringComparison.OrdinalIgnoreCase) &&
                    cookie.Contains("samesite=strict", StringComparison.OrdinalIgnoreCase), "Cookie de session insuffisamment protégé");
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                Check(body.RootElement.GetProperty("mode").GetString() == "PREPRODUCTION_CANDIDATE" &&
                    body.RootElement.GetProperty("expiresAt").GetDateTimeOffset() > DateTimeOffset.UtcNow,
                    "Portée ou expiration de session invalide");
                return (cookie.Split(';')[0], body.RootElement.GetProperty("csrf").GetString()!);
            }

            async Task<HttpStatusCode> CreateHub((string Cookie, string Csrf) session, string? csrf, string requestOrigin)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs")
                { Content = JsonContent.Create(new { id = "fixture-hub", name = "Fixture" }) };
                request.Headers.Add("Cookie", session.Cookie);
                request.Headers.Add("Origin", requestOrigin);
                request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D"));
                request.Headers.Add("X-Action-Reason", "fixture locale");
                if (csrf is not null) request.Headers.Add("X-KVPN-CSRF", csrf);
                using var response = await http.SendAsync(request);
                return response.StatusCode;
            }

            var adminSession = await Login(admin);
            var auditorSession = await Login(auditor);
            Check(!string.IsNullOrEmpty(adminSession.Csrf), "CSRF absent");
            Check(await CreateHub(adminSession, null, origin) == HttpStatusCode.Forbidden, "CSRF absent accepté");
            Check(await CreateHub(adminSession, auditorSession.Csrf, origin) == HttpStatusCode.Forbidden, "CSRF d'une autre session accepté");
            Check(await CreateHub(adminSession, adminSession.Csrf, "http://attacker.invalid") == HttpStatusCode.Forbidden, "Origine étrangère acceptée");
            Check(await CreateHub(auditorSession, auditorSession.Csrf, origin) == HttpStatusCode.Forbidden, "Mutation autorisée à l'auditeur");
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
            Directory.Delete(root, true);
        }
        Console.WriteLine("Windows facultatif : refus désactivé et protections de session existantes vérifiés sur fixture HTTP locale.");
        await RunChallengeAsync();
    }

    private static async Task RunChallengeAsync()
    {
        const string origin = "http://127.0.0.1:5173";
        var root = Path.Combine(Path.GetTempPath(), "kvp-windows-challenge-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var settings = new LabSettings(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), "fixture-org", Path.Combine(root, "audit.jsonl"), 0,
            WebOrigin: origin, DeploymentScope: "PREPRODUCTION_CANDIDATE", AllowedWindowsAdminGroupSid: "S-1-5-21-111-222-333-512");
        var app = ControlApi.Build([], settings);
        try
        {
            await app.StartAsync();
            using var http = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false }) {
                BaseAddress = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
            foreach (var scenario in new[] { "challenge", "missing-origin", "wrong-origin", "missing-header", "wrong-header", "wrong-method" })
            {
                using var request = new HttpRequestMessage(scenario == "wrong-method" ? HttpMethod.Get : HttpMethod.Post,
                    "/api/v1/admin-session/windows-login");
                if (scenario != "missing-origin") request.Headers.Add("Origin", scenario == "wrong-origin" ? "http://attacker.invalid" : origin);
                if (scenario != "missing-header") request.Headers.Add("X-KVPN-Login", scenario == "wrong-header" ? "0" : "1");
                using var response = await http.SendAsync(request);
                var expected = scenario == "challenge" ? HttpStatusCode.Unauthorized : HttpStatusCode.Forbidden;
                if (response.StatusCode != expected || response.Headers.Contains("Set-Cookie") ||
                    (scenario == "challenge" && !response.Headers.WwwAuthenticate.Any(h => h.Scheme.Equals("Negotiate", StringComparison.OrdinalIgnoreCase))))
                    throw new InvalidOperationException("Challenge Windows ou protection de connexion invalide : " + scenario + " / " + response.StatusCode);
            }
        }
        finally { await app.StopAsync(); await app.DisposeAsync(); Directory.Delete(root, true); }
        Console.WriteLine("Windows activé : challenge anonyme et protections de connexion vérifiés sur HTTP local.");
    }
}
