using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.ManagedAdapters;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
const string oid = "1.2.3.4.5";
var dir = Path.Combine(AppContext.BaseDirectory, "rotation-test-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(dir);
var managedDir = Path.Combine(dir, "managed"); Directory.CreateDirectory(managedDir);
var now = DateTimeOffset.UtcNow;
var identity = new EnrollmentCertificateIdentityPolicy(oid, "example.test");
var actor = new Principal("test-admin", "admin", "org-test");
using var state = new LabState(Path.Combine(dir, "audit.jsonl"), validateUpdateClientCertificate: _ => true, enrollmentIdentityPolicy: identity);
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var csr = new CertificateRequest("CN=pc-01.example.test", key, HashAlgorithmName.SHA256);
var requestId = Guid.NewGuid();
state.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", "pc-01", requestId, csr.CreateSigningRequest(), now);
byte[] MakeCert(string dns, string eku = "1.3.6.1.5.5.7.3.2")
{
    var req = new CertificateRequest("CN=pc-01.example.test", key, HashAlgorithmName.SHA256);
    var san = new SubjectAlternativeNameBuilder(); san.AddDnsName(dns); req.CertificateExtensions.Add(san.Build());
    var writer = new AsnWriter(AsnEncodingRules.DER); writer.PushSequence(); writer.WriteObjectIdentifier(oid); writer.WriteInteger(1); writer.WriteInteger(0); writer.PopSequence();
    req.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.311.21.7", writer.Encode(), false));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(eku) }, false));
    using var cert = req.CreateSelfSigned(now.AddMinutes(-1), now.AddHours(4)); return cert.RawData;
}
var good = MakeCert("pc-01.example.test");
state.UpdateEnrollments.Approve(actor, Guid.NewGuid(), "reason", requestId, good, now);
var oldPin = new string('a', 64); var enrollment = Guid.NewGuid();
var authority = new ManagedAdapterEndpoint(managedDir, _ => { }, _ => { }); // Test-only, in-process storage fixture.
authority.Enroll("org-test", "pc-01", enrollment, oldPin, now.AddHours(1), now);
authority.WithEnrollment("org-test", "pc-01", now, (journal, scope) => journal.AcceptConfiguration(new DesiredConfiguration(
    1, scope, 10, [], [], null, new ManagedPermissions(true, true, false, false, false), null)));
var operationId = Guid.NewGuid();
authority.WithEnrollment("org-test", "pc-01", now, (journal, scope) => journal.Begin(new ManagedOperation(
    1, scope, operationId, 10, OperationKind.ApplyConfiguration, null, null, false, now.AddMinutes(5)), now));
var settings = new MachineEndpointSettings("LAB_ONLY", "198.18.10.1", 5089, new string('a', 64), new string('b', 64), AdcsEnrollment: new(oid, "example.test"));
var builder = WebApplication.CreateBuilder(); builder.WebHost.UseUrls("http://127.0.0.1:0");
var app = builder.Build();
app.Use(async (context, next) => { context.Items["principal"] = context.Request.Headers["X-Test-Role"] == "auditor" ? actor with { Role = "auditor" } : actor; context.Items["correlation"] = "test"; await next(); });
bool validate = true; int calls = 0;
ManagedAdapterAdminEndpoints.Map(app, authority, state, TimeProvider.System, settings, (cert, token) => { calls++; return Task.FromResult(validate); });
await app.StartAsync();
try
{
    using var http = new HttpClient { BaseAddress = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
    object Body(byte[] cert, string? expected = null, Guid? eid = null, Guid? request = null, DateTimeOffset? expiry = null) => new {
        enrollment_id = eid ?? enrollment, certificate_request_id = request ?? requestId, expected_current_pin = expected ?? oldPin,
        certificate_der_base64 = Convert.ToBase64String(cert), expires_at = expiry ?? now.AddHours(2) };
    async Task<HttpStatusCode> Put(object body, string role = "admin") { using var req = new HttpRequestMessage(HttpMethod.Put, "/api/v1/managed-adapters/pc-01/certificate") { Content = JsonContent.Create(body) }; req.Headers.Add("X-Test-Role", role); using var response = await http.SendAsync(req); return response.StatusCode; }
    Check(await Put(Body(good), "auditor") == HttpStatusCode.Forbidden, "auditeur admis");
    Check(await Put(Body(MakeCert("other.example.test"))) == HttpStatusCode.Forbidden, "SAN incorrect admis");
    Check(await Put(Body(MakeCert("pc-01.example.test", "1.3.6.1.5.5.7.3.1"))) == HttpStatusCode.Forbidden, "EKU incorrect admis");
    Check(await Put(Body(good, expiry: now.AddHours(8))) == HttpStatusCode.Forbidden, "expiration excessive admise");
    validate = false; Check(await Put(Body(good)) == HttpStatusCode.Forbidden, "chaîne/CRL refusée admise"); validate = true;
    Check(await Put(Body(good, request: Guid.NewGuid())) == HttpStatusCode.Forbidden, "approbation absente admise");
    Check(await Put(Body(good, expected: new string('b', 64))) == HttpStatusCode.Conflict, "CAS périmé admis");
    Check(await Put(Body(good, eid: Guid.NewGuid())) == HttpStatusCode.Conflict, "enrôlement étranger admis");
    Check(await Put(Body(good)) == HttpStatusCode.OK, "rotation refusée");
    var binding = authority.ExportBinding("org-test", "pc-01", now);
    Check(binding.Enrollment.Scope.EnrollmentId == enrollment && binding.Enrollment.Generation == 2 && binding.CertificateSha256 == Convert.ToHexStringLower(SHA256.HashData(good)), "binding incorrect");
    Check(authority.WithEnrollment("org-test", "pc-01", now, (j, _) => j.Read().Desired?.Revision) == 10, "révision perdue");
    Check(authority.WithEnrollment("org-test", "pc-01", now, (j, _) => j.Read().Operations.Any(o => o.Operation.Id == operationId && o.Result.Status == OperationStatus.Pending)), "ordre perdu");
    try {
        authority.WithEnrollment("org-test", "pc-01", now, (j, scope) => j.AcceptConfiguration(new DesiredConfiguration(
            1, scope, 9, [], [], null, new ManagedPermissions(true, true, false, false, false), null)));
        throw new Exception("retour arrière de configuration admis");
    } catch (InvalidDataException) { }
    Check(await Put(Body(good)) == HttpStatusCode.Conflict, "ancien pin accepté après rotation");
    Check(calls >= 6, "callback non exercé");
    Console.WriteLine("PASS boucle locale avec certificats et validation simulés: rôle, SAN, EKU, expiration, chaîne/CRL refus, approbation, CAS, scope, génération et révision 10.");
}
finally { await app.StopAsync(); await app.DisposeAsync(); }
