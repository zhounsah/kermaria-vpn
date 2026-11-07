using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

public static class UpdateEnrollmentApiTests
{
    public static async Task RunAsync()
    {
        static void Check(bool okay, string message) { if (!okay) throw new Exception(message); }
        var directory = Path.Combine(Path.GetTempPath(), "kvp-enrollment-api-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var admin = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var auditor = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=Fixture", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri("urn:kermaria:update:LAB_ONLY:org-lab:client-a"));
        csr.CertificateExtensions.Add(san.Build());
        csr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        var requestId = Guid.NewGuid();
        var body = new { clientId = "client-a", requestId, csrDerBase64 = Convert.ToBase64String(csr.CreateSigningRequest()) };
        var app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", Path.Combine(directory, "audit.jsonl"), 0));
        try
        {
            await app.StartAsync();
            var baseUri = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single());
            using var http = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = baseUri };
            async Task<HttpResponseMessage> Post(string token, Guid idempotency, object payload)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/updates/enrollments/requests") { Content = JsonContent.Create(payload) };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.Add("Idempotency-Key", idempotency.ToString("D"));
                request.Headers.Add("X-Action-Reason", "qualification LAB");
                return await http.SendAsync(request);
            }
            var operation = Guid.NewGuid();
            using (var anonymous = await http.PostAsJsonAsync("/api/v1/updates/enrollments/requests", body))
                Check(anonymous.StatusCode == HttpStatusCode.Unauthorized, "Demande anonyme admise");
            using (var denied = await Post(auditor, Guid.NewGuid(), body))
                Check(denied.StatusCode == HttpStatusCode.Forbidden, "Auditeur autorisé à muter");
            using (var created = await Post(admin, operation, body))
                Check(created.StatusCode == HttpStatusCode.Created, "CSR administrateur refusée");
            using (var replay = await Post(admin, operation, body))
                Check(replay.StatusCode == HttpStatusCode.OK, "Rejeu identique non reconnu");
            using (var conflict = await Post(admin, operation, new { clientId = "client-b", requestId, body.csrDerBase64 }))
                Check(conflict.StatusCode == HttpStatusCode.Conflict, "Collision d'idempotence admise");
            using (var approve = new HttpRequestMessage(HttpMethod.Post, $"/api/v1/updates/enrollments/{requestId:D}/approve")
            { Content = JsonContent.Create(new { certificateDerBase64 = "AA==" }) })
            {
                approve.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
                approve.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D"));
                approve.Headers.Add("X-Action-Reason", "qualification LAB");
                using var unavailable = await http.SendAsync(approve);
                Check(unavailable.StatusCode == HttpStatusCode.ServiceUnavailable, "Approbation sans CA ou listener annoncée disponible");
            }
            using (var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/updates/enrollments"))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
                using var list = await http.SendAsync(request);
                Check(list.StatusCode == HttpStatusCode.OK && (await list.Content.ReadAsStringAsync()).Contains(requestId.ToString("D"), StringComparison.OrdinalIgnoreCase), "Liste absente pour l'auditeur");
            }
            using (var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/updates/enrollments/audit"))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
                using var audit = await http.SendAsync(request);
                var content = await audit.Content.ReadAsStringAsync();
                Check(audit.StatusCode == HttpStatusCode.OK && content.Contains("request") && !content.Contains(body.csrDerBase64), "Audit absent ou CSR divulguée");
            }
        }
        finally { await app.StopAsync(); await app.DisposeAsync(); Directory.Delete(directory, true); }
        Console.WriteLine("API enrôlement : rôle, demande CSR, rejeu, lecture et audit vérifiés sur boucle locale.");
    }
}
