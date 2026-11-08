using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

internal static class PreproductionCandidateTests
{
    internal static void Run()
    {
        static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
        string dir = Path.Combine(Path.GetTempPath(), "kvp-candidate-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        string update = Path.Combine(dir, "update"); Directory.CreateDirectory(update); Directory.CreateDirectory(Path.Combine(update, "store"));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var hash = new string('a',64);
        var server = new MachineEndpointSettings("PREPRODUCTION_CANDIDATE", "10.254.213.1", 5443, hash, hash, "http://10.254.213.1:18080/root.crl", dir);
        string token() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var cfg = new ControlApiServiceConfig("kermaria-control-service-v1", "PREPRODUCTION_CANDIDATE", "preprod-v213", 5090,
            token(), token(), "", null, "", "", true, server, hash, update);
        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        try {
            string path = Path.Combine(dir, "service.json"); File.WriteAllText(path, JsonSerializer.Serialize(cfg, json));
            var loaded = ControlApiServiceConfig.LoadFile(path, "PREPRODUCTION_CANDIDATE", _ => { }, _ => { });
            Check(loaded.Settings(Path.Combine(dir, "audit.jsonl")).DeploymentScope == "PREPRODUCTION_CANDIDATE", "Portée candidate perdue");
            Check(loaded.AllowedWindowsAdminGroupSid is null, "Authentification Windows activée par défaut");
            const string adminGroupSid = "S-1-5-21-111-222-333-512";
            File.WriteAllText(path, JsonSerializer.Serialize(cfg with { AllowedWindowsAdminGroupSid = adminGroupSid }, json));
            var windowsConfig = ControlApiServiceConfig.LoadFile(path, "PREPRODUCTION_CANDIDATE", _ => { }, _ => { });
            Check(windowsConfig.Settings(Path.Combine(dir, "audit.jsonl")).AllowedWindowsAdminGroupSid == adminGroupSid,
                "SID de groupe non transmis exactement aux paramètres");
            var https = new AdminHttpsSettings("10.254.213.1", 5090, hash, "https://server.fixture.invalid:5090", "172.16.90.0/24");
            File.WriteAllText(path, JsonSerializer.Serialize(cfg with { AllowedWindowsAdminGroupSid = adminGroupSid, AdminHttps = https }, json));
            var networkConfig = ControlApiServiceConfig.LoadFile(path, "PREPRODUCTION_CANDIDATE", _ => { }, _ => { });
            Check(networkConfig.Settings(Path.Combine(dir, "audit.jsonl")).AdminHttps == https, "Configuration HTTPS perdue à la lecture");
            foreach (var invalidSid in new[] { "", "S-1-5-32-544", "S-1-5-21-111-222-333-513", "S-1-5-21-111-222-333-512-1" }) {
                File.WriteAllText(path, JsonSerializer.Serialize(cfg with { AllowedWindowsAdminGroupSid = invalidSid }, json));
                try { _ = ControlApiServiceConfig.LoadFile(path, "PREPRODUCTION_CANDIDATE", _ => { }, _ => { }); throw new Exception("Configuration SID invalide acceptée"); }
                catch (InvalidOperationException) { }
            }
            File.WriteAllText(path, JsonSerializer.Serialize(cfg, json));
            try { (server with { FreshCrlUrl = null, FreshCrlStateDirectory = null }).Validate(loaded.Settings(Path.Combine(dir, "audit.jsonl"))); throw new Exception("CRL fraîche absente acceptée"); } catch (InvalidOperationException) { }
            try { (server with { FreshCrlUrl = "https://example.invalid/crl" }).Validate(loaded.Settings(Path.Combine(dir, "audit.jsonl"))); throw new Exception("URL CRL non prise en charge acceptée"); } catch (InvalidOperationException) { }
            try { (server with { FreshCrlStateDirectory = "relative" }).Validate(loaded.Settings(Path.Combine(dir, "audit.jsonl"))); throw new Exception("Chemin CRL relatif accepté"); } catch (InvalidOperationException) { }
            try { _ = ControlApiServiceConfig.LoadFile(path, "LAB_ONLY", _ => { }, _ => { }); throw new Exception("Profil candidat accepté en LAB"); } catch (InvalidDataException) { }
            try { _ = (server with { Addresses = "8.8.8.8" }).ParseAddresses(); throw new Exception("Adresse publique acceptée"); } catch (InvalidOperationException) { }
            string spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            File.WriteAllText(Path.Combine(update, "update-config.json"), JsonSerializer.Serialize(new UpdateBootstrapConfig("kermaria-update-store-v1", "PREPRODUCTION_CANDIDATE", "preprod-v213", spki, spki), json));
            using (var store = UpdateStoreBootstrap.Open(update, "preprod-v213", true, _ => { }, _ => { }, expectedMode: "PREPRODUCTION_CANDIDATE")) {
                Check(store.Inventory is not null && store.Inventory.Read("preprod-v213").Length == 0, "Inventaire initial non disponible");
            }
            Check(File.Exists(Path.Combine(update, "store", "machine-inventory.v1.json")), "Inventaire initial non persisté");
            using (var reopened = UpdateStoreBootstrap.Open(update, "preprod-v213", false, _ => { }, _ => { }, expectedMode: "PREPRODUCTION_CANDIDATE"))
                Check(reopened.Inventory is not null && reopened.Inventory.Read("preprod-v213").Length == 0, "Inventaire non repris");
            try { using var wrong = UpdateStoreBootstrap.Open(update, "preprod-v213", false, _ => { }, _ => { }); throw new Exception("Stockage candidat accepté en LAB"); } catch (InvalidDataException) { }
            var csr = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder(); san.AddUri(new Uri("urn:kermaria:update:PREPRODUCTION_CANDIDATE:preprod-v213:c1"));
            csr.CertificateExtensions.Add(san.Build()); csr.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
            using var cert = csr.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
            Check(UpdateEnrollmentStore.HasExactIdentity(cert, "preprod-v213", "c1", "PREPRODUCTION_CANDIDATE"), "Identité candidate refusée");
            Check(!UpdateEnrollmentStore.HasExactIdentity(cert, "preprod-v213", "c1", "LAB_ONLY"), "Identité candidate acceptée en LAB");
            var actor = new Principal("admin", "admin", "preprod-v213"); var requestId = Guid.NewGuid();
            string auditDirectory = Path.Combine(dir, "audit"); Directory.CreateDirectory(auditDirectory);
            string auditPath = Path.Combine(auditDirectory, "api-audit.jsonl");
            ControlApiServiceConfig.PrepareCandidateAudit(auditPath, _ => { }, _ => { });
            using (var audit = new LabState(auditPath, _ => { }, _ => true, "PREPRODUCTION_CANDIDATE")) {
                Check(audit.Audit(null, "candidate.storage.initialize", "", "accepted", Guid.NewGuid().ToString("N")), "Audit d'initialisation absent");
                Check(audit.UpdateEnrollments.Request(actor, Guid.NewGuid(), "reason", "c1", requestId, csr.CreateSigningRequest(), DateTimeOffset.UtcNow).Created, "CSR non journalisée");
            }
            Check(File.Exists(auditPath + ".update-enrollments.jsonl"), "Journal d'enrôlement absent");
            using (var reopenedAudit = new LabState(auditPath, _ => { }, _ => true, "PREPRODUCTION_CANDIDATE")) {
                Check(reopenedAudit.UpdateEnrollments.Read("preprod-v213").Single().State == "requested", "Demande CSR non reprise");
                Check(reopenedAudit.UpdateEnrollments.ReadAudit("preprod-v213").Length == 1, "Audit CSR non repris");
            }
            var auditBeforeReprepare = File.ReadAllText(auditPath);
            ControlApiServiceConfig.PrepareCandidateAudit(auditPath, _ => { }, _ => { });
            Check(File.ReadAllText(auditPath) == auditBeforeReprepare, "Audit existant écrasé");
            Check(File.ReadAllText(auditPath).Contains("candidate.storage.initialize"), "Audit d'initialisation non persisté");
            using (var enrollments = new UpdateEnrollmentStore(Path.Combine(dir, "candidate-enroll.jsonl"), _ => true, deploymentScope: "PREPRODUCTION_CANDIDATE")) {
                var at = DateTimeOffset.UtcNow;
                Check(enrollments.Request(actor, Guid.NewGuid(), "reason", "c1", requestId, csr.CreateSigningRequest(), at).Created, "CSR candidate refusée");
                Check(enrollments.Approve(actor, Guid.NewGuid(), "reason", requestId, cert.RawData, at).Created, "Certificat candidat refusé");
            }
            using (var labEnrollments = new UpdateEnrollmentStore(Path.Combine(dir, "lab-enroll.jsonl"), _ => true)) {
                try { labEnrollments.Request(actor, Guid.NewGuid(), "reason", "c1", Guid.NewGuid(), csr.CreateSigningRequest(), DateTimeOffset.UtcNow); throw new Exception("CSR candidate acceptée en LAB"); }
                catch (InvalidDataException) { }
            }
            using(var minimal=new UpdateEnrollmentStore(Path.Combine(dir,"minimal-candidate.jsonl"),_=>true,deploymentScope:"PREPRODUCTION_CANDIDATE")) {
                var request=new CertificateRequest("CN=c1",key,HashAlgorithmName.SHA256);
                var names=new SubjectAlternativeNameBuilder();names.AddUri(new Uri("urn:kermaria:update:PREPRODUCTION_CANDIDATE:preprod-v213:c1"));request.CertificateExtensions.Add(names.Build());
                var id=Guid.NewGuid();Check(minimal.Request(actor,Guid.NewGuid(),"reason","c1",id,request.CreateSigningRequest(),DateTimeOffset.UtcNow).Created,"CSR minimal candidat refusé");
                using var withoutEku=request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddHours(1));
                try{minimal.Approve(actor,Guid.NewGuid(),"reason",id,withoutEku.RawData,DateTimeOffset.UtcNow);throw new Exception("Certificat sans EKU client accepté");}catch(InvalidDataException){}
            }
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Profil candidat : chemins, portée, listener privé et identité séparés sur fixtures.");
    }
}
