using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

// Outil administratif local : le certificat P-256 et sa clé restent dans LocalMachine\My.
bool candidate=Environment.GetEnvironmentVariable("KVPN_CANDIDATE_UPDATE_SIGNER")=="PREPRODUCTION_CANDIDATE";
bool lab=Environment.GetEnvironmentVariable("KVPN_LAB_UPDATE_SIGNER")=="LAB_ONLY";
if(candidate==lab || !OperatingSystem.IsWindows())throw new InvalidOperationException("Un périmètre Windows explicite unique est requis.");
string? auditPath=candidate?Environment.GetEnvironmentVariable("KVPN_CANDIDATE_SIGNER_AUDIT"):null;
if(candidate) {
    if(auditPath is null || !Path.IsPathFullyQualified(auditPath))throw new InvalidOperationException("Audit candidat protégé requis.");
    UpdateStoreBootstrap.ValidateSigningAuditPath(auditPath);
}
if (args.Length < 3 || args[1].Length != 64 || !args[1].All(Uri.IsHexDigit)) throw new ArgumentException("Arguments ou empreinte publique invalides.");
using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
var certificates = store.Certificates;
try {
    var matches = certificates.Cast<X509Certificate2>().Where(c => c.GetCertHashString(HashAlgorithmName.SHA256).Equals(args[1], StringComparison.OrdinalIgnoreCase)).ToArray();
    if (matches.Length != 1 || !matches[0].HasPrivateKey) throw new InvalidDataException("Certificat signataire absent ou ambigu.");
    using var key = matches[0].GetECDsaPrivateKey() ?? throw new InvalidDataException("Clé ECDSA indisponible.");
    if(candidate && (key is not ECDsaCng cng || !cng.Key.IsMachineKey || cng.Key.ExportPolicy!=CngExportPolicies.None))throw new InvalidDataException("Clé candidate machine non exportable requise.");
    if (key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw new InvalidDataException("Clé P-256 requise.");
    var json = new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true };
    byte[] output;
    if (args[0] == "public" && args.Length == 3) {
        output = JsonSerializer.SerializeToUtf8Bytes(new { spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()) }, json);
    } else if (args[0] == "package" && args.Length == 4) {
        if (!Path.IsPathFullyQualified(args[2])) throw new InvalidDataException("Chemin MSI absolu requis.");
        using var file = new FileStream(args[2], FileMode.Open, FileAccess.Read, FileShare.Read);
        output = JsonSerializer.SerializeToUtf8Bytes(LabSigningOperations.SignPackage(key, file), json);
    } else if ((args[0] is "catalog" or "policy" or "groups") && args.Length == 5) {
        if (!LabSettings.ValidId(args[2]) || !Path.IsPathFullyQualified(args[3])) throw new InvalidDataException("Organisation ou chemin invalide.");
        using var input = new FileStream(args[3], FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 131072) throw new InvalidDataException("Document invalide.");
        using var copy = new MemoryStream(); input.CopyTo(copy); var bytes = copy.ToArray();
        var envelope = LabSigningOperations.SignDocument(key, args[0], args[2], bytes, DateTimeOffset.UtcNow);
        output = JsonSerializer.SerializeToUtf8Bytes(envelope, json);
    } else throw new ArgumentException("Usage : public EMPREINTE SORTIE | package EMPREINTE MSI SORTIE | catalog|policy|groups EMPREINTE ORGANISATION JSON SORTIE");
    var outputPath = args[^1];
    if (!Path.IsPathFullyQualified(outputPath)) throw new InvalidDataException("Chemin de sortie absolu requis.");
    using var destination = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
    destination.Write(output); destination.Flush(true);
    if(candidate) {
        var line=JsonSerializer.Serialize(new {utc=DateTimeOffset.UtcNow,scope="PREPRODUCTION_CANDIDATE",action="metadata."+args[0],certificateSha256=args[1],outputSha256=Convert.ToHexString(SHA256.HashData(output)),actor=System.Security.Principal.WindowsIdentity.GetCurrent().User?.Value});
        using var audit=new FileStream(auditPath!,FileMode.Append,FileAccess.Write,FileShare.Read,4096,FileOptions.WriteThrough);
        byte[] encoded=System.Text.Encoding.UTF8.GetBytes(line+"\n");audit.Write(encoded);audit.Flush(true);
    }
    Console.WriteLine("Document public écrit ; aucune clé privée exportée.");
} finally { foreach (var certificate in certificates.Cast<X509Certificate2>()) certificate.Dispose(); }
